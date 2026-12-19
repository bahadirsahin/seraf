//! Master-key rotation (`Store::rekey`): what blocks it, what it did, and the
//! re-encryption of the variable values. See ADR 0015 and the M3 design.
//!
//! Nothing in this module logs or prints a value, a key or a passphrase. Plaintext
//! lives in [`Zeroizing`](zeroize::Zeroizing) buffers inside `crypto`, one value at a time.

use std::fmt;
use std::path::Path;

use rusqlite::{Connection, Transaction, params};
use seraf_core::{
    EnvironmentName, FileName, IdentityName, RepositorySlug, Scope, ValueFormat, VariableName,
};

use crate::aad::{VariableContext, variable_context_for};
use crate::crypto::{MasterKey, open_value, reseal_value};
use crate::error::StoreError;
use crate::recovery::RecoveryKeyId;

/// Why a rekey cannot go ahead. Every text ends with the next step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RekeyBlocker {
    /// The access data is not verified, and a rekey would give it new MACs.
    AccessNotVerified,
    /// A stored value does not decrypt.
    Value {
        /// The variable in words: `NAME (environment E of repository R, version V)`.
        description: String,
        /// The command that deletes the variable; `None` when the stored names are not valid,
        /// in which case the row cannot be addressed and only a backup helps.
        remove: Option<String>,
    },
    /// The note of a variable does not decrypt.
    Note {
        /// The variable in words: `NAME (environment E of repository R)`.
        description: String,
        /// The command that removes the note; `None` when the stored names are not valid, in
        /// which case the row cannot be addressed and only a backup helps.
        clear: Option<String>,
    },
    /// An operator account's credentials do not decrypt.
    Credential {
        /// The account, escaped if the stored name is not a valid username.
        username: String,
        /// Whether `serafd user reset` can address the account (the stored name is valid).
        resettable: bool,
    },
    /// A CA key does not decrypt.
    CaKey {
        /// The CA's number.
        ca_id: u32,
    },
    /// The stored CAs break a rule of the CA set: a retired CA holds a key, or an active or
    /// next CA holds none, or the states are wrong.
    CaSet,
    /// The webhook settings do not decrypt.
    Webhook,
    /// The database's volume has too little free space for the write-ahead log.
    NoSpace {
        /// Bytes the rekey needs.
        needed: u64,
        /// Bytes free.
        available: u64,
    },
    /// The master key id cannot be increased.
    MasterKeyIdExhausted,
    /// The new recovery key is the one already installed.
    RecoveryKeyReused,
}

const MIB: u64 = 1 << 20;

impl fmt::Display for RekeyBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessNotVerified => f.write_str(
                "the access data failed its integrity check and a rekey would give it new MACs: run `serafd access verify`, then `serafd access accept` or `serafd access reset`, then `serafd rekey` again",
            ),
            Self::Value {
                description,
                remove: Some(remove),
            } => write!(
                f,
                "the value of {description} does not decrypt, so nothing was changed: delete it with `{remove}`, set it again, then run `serafd rekey` again"
            ),
            Self::Value {
                description,
                remove: None,
            } => write!(
                f,
                "the value of {description} does not decrypt and its stored names are not valid, so nothing was changed: restore the database from a backup, then run `serafd rekey` again"
            ),
            Self::Note {
                description,
                clear: Some(clear),
            } => write!(
                f,
                "the note of {description} does not decrypt, so nothing was changed: remove it with `{clear}`, then run `serafd rekey` again"
            ),
            Self::Note {
                description,
                clear: None,
            } => write!(
                f,
                "the note of {description} does not decrypt and its stored names are not valid, so nothing was changed: restore the database from a backup, then run `serafd rekey` again"
            ),
            Self::Credential {
                username,
                resettable: true,
            } => write!(
                f,
                "the credentials of UI user {username} do not decrypt, so nothing was changed: run `serafd user reset {username}`, then `serafd rekey` again"
            ),
            Self::Credential {
                username,
                resettable: false,
            } => write!(
                f,
                "the credentials of UI user {username} do not decrypt and the stored name is not valid, so nothing was changed: restore the database from a backup, then run `serafd rekey` again"
            ),
            Self::CaKey { ca_id } => write!(
                f,
                "the key of CA {ca_id} does not decrypt, so nothing was changed: see `serafd status`; restore the database from a backup if the CA is damaged"
            ),
            Self::Webhook => f.write_str(
                "the webhook settings do not decrypt, so nothing was changed: run `serafd webhook clear --yes`, then `serafd webhook set` and type the URL to create them again, then run `serafd rekey` again",
            ),
            Self::NoSpace { needed, available } => write!(
                f,
                "the rekey needs about {} MiB free on the database's volume and {} MiB are free: free space, then run `serafd rekey` again",
                needed.div_ceil(MIB),
                available / MIB
            ),
            Self::CaSet => f.write_str(
                "the stored CAs break a rule of the CA set (a retired CA holds no key, an active or next CA holds one), so nothing was changed: run `serafd ca show` to see the CAs, then either run `serafd ca replace` (it makes a new CA, and every runner must enroll again) or restore the database from a backup, and run `serafd rekey` again; after a leak, run `serafd ca replace` once more after that rekey, so the CA key is not left sealed under the leaked master key",
            ),
            Self::RecoveryKeyReused => f.write_str(
                "the new recovery key is the current one: generate a new recovery key, then run `serafd rekey` again",
            ),
            Self::MasterKeyIdExhausted => f.write_str(
                "the master key id cannot be increased, so no further rekey is possible: run `serafd init` on a new volume, then set the values again",
            ),
        }
    }
}

/// What a rekey would do, found without any secret. The values and keys it reads are
/// decrypted with the current master key and thrown away.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyPlan {
    /// The current master key id; the new one is this plus 1.
    pub master_key_id: u32,
    /// Stored value versions that will be re-encrypted.
    pub values: u32,
    /// Notes of variables that will be re-encrypted.
    pub notes: u32,
    /// Encrypted credential blobs of UI users (passwords and TOTP keys).
    pub credentials: u32,
    /// CA keys that will be re-sealed.
    pub ca_keys: u32,
    /// The current access generation (0 when there is no access data).
    pub generation: u64,
    /// Enrollment tokens that were never used and will be deleted.
    pub unused_tokens: u32,
    /// The identities those tokens belong to, sorted, without repeats.
    pub token_identities: Vec<IdentityName>,
    /// UI users who will be signed out and get new recovery codes at their next sign-in.
    pub users_signed_out: Vec<String>,
    /// The database file's size in bytes (0 for an in-memory database).
    pub database_bytes: u64,
    /// Free bytes on the database's volume, if known.
    pub free_bytes: Option<u64>,
    /// What stops the rekey. Empty when it can go ahead.
    pub blockers: Vec<RekeyBlocker>,
}

impl RekeyPlan {
    /// Whether nothing stops the rekey.
    #[must_use]
    pub fn can_proceed(&self) -> bool {
        self.blockers.is_empty()
    }
}

/// What a finished rekey did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyOutcome {
    /// The master key id before.
    pub previous_master_key_id: u32,
    /// The master key id now.
    pub master_key_id: u32,
    /// The replaced recovery key, if there was a readable one.
    pub previous_recovery_key: Option<RecoveryKeyId>,
    /// The new recovery key.
    pub recovery_key: RecoveryKeyId,
    /// Whether the new passphrase equals the current one.
    pub passphrase_kept: bool,
    /// Value versions re-encrypted.
    pub values: u32,
    /// Notes re-encrypted.
    pub notes: u32,
    /// Credential blobs re-encrypted.
    pub credentials: u32,
    /// CA keys re-sealed.
    pub ca_keys: u32,
    /// The access generation now (0 when there is no access data).
    pub generation: u64,
    /// The identities whose unused enrollment tokens were deleted; create new ones.
    pub tokens_deleted: Vec<IdentityName>,
    /// UI users who are signed out and get new recovery codes at their next sign-in.
    pub users_signed_out: Vec<String>,
    /// Recovery-code hashes deleted.
    pub recovery_codes_deleted: u32,
}

/// The points of a rekey where a fault can be injected, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// After the access data was rewritten.
    Access,
    /// After this many value versions were re-encrypted (0 is before the first).
    Values(u32),
    /// After the notes of variables were re-encrypted.
    Notes,
    /// After the operator credentials were rewritten.
    Credentials,
    /// After the keystore and recovery rows were rewritten.
    Keystore,
    /// Right before the commit.
    Commit,
}

/// A fault to inject into the next rekey, for tests.
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RekeyFault {
    /// After the access data was rewritten.
    AfterAccess,
    /// After this many value versions were re-encrypted.
    AfterValues(u32),
    /// After the notes of variables were re-encrypted.
    AfterNotes,
    /// After the operator credentials were rewritten.
    AfterCredentials,
    /// After the keystore and recovery rows were rewritten.
    AfterKeystore,
    /// Right before the commit.
    BeforeCommit,
}

#[cfg(any(test, feature = "test-util"))]
impl RekeyFault {
    pub(crate) fn hits(self, stage: Stage) -> bool {
        match (self, stage) {
            (Self::AfterAccess, Stage::Access)
            | (Self::AfterNotes, Stage::Notes)
            | (Self::AfterCredentials, Stage::Credentials)
            | (Self::AfterKeystore, Stage::Keystore)
            | (Self::BeforeCommit, Stage::Commit) => true,
            (Self::AfterValues(k), Stage::Values(done)) => k == done,
            _ => false,
        }
    }
}

/// Called at every [`Stage`]; an `Err` aborts the rekey and rolls everything back.
pub(crate) type Hook<'a> = &'a dyn Fn(Stage) -> Result<(), StoreError>;

/// One stored value version, with the text that names it.
struct ValueRow {
    variable_id: i64,
    version: u32,
    blob: Vec<u8>,
    /// `None` when the stored columns do not form a valid context.
    context: Option<Vec<u8>>,
    description: String,
    remove: Option<String>,
}

impl ValueRow {
    fn blocker(&self) -> RekeyBlocker {
        RekeyBlocker::Value {
            description: self.description.clone(),
            remove: self.remove.clone(),
        }
    }
}

const ROW_SQL: &str = "SELECT v.scope, v.repository_id, v.environment_id, v.name, v.secured, \
        r.slug, e.name, vv.value_blob, vv.format, vv.file_name \
     FROM variable_versions vv \
     JOIN variables v ON v.id = vv.variable_id \
     LEFT JOIN repositories r ON r.id = v.repository_id \
     LEFT JOIN environments e ON e.id = v.environment_id \
     WHERE vv.variable_id = ?1 AND vv.version = ?2";

/// The primary keys of every stored value version. Only keys are held in memory.
fn value_keys(conn: &Connection) -> Result<Vec<(i64, u32)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT variable_id, version FROM variable_versions ORDER BY variable_id, version",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (id, version) = row?;
        out.push((
            id,
            u32::try_from(version).map_err(|_| StoreError::Integrity)?,
        ));
    }
    Ok(out)
}

pub(crate) fn scope_of(tag: i64) -> Option<Scope> {
    match tag {
        1 => Some(Scope::Global),
        2 => Some(Scope::Repository),
        3 => Some(Scope::Environment),
        _ => None,
    }
}

/// Reads one value version and builds its context from the stored columns, through
/// [`variable_context`], the same function the write path uses.
#[allow(clippy::too_many_lines, reason = "one row, read and described")]
fn value_row(conn: &Connection, variable_id: i64, version: u32) -> Result<ValueRow, StoreError> {
    #[allow(clippy::type_complexity)]
    let raw: (
        i64,
        Option<i64>,
        Option<i64>,
        String,
        i64,
        Option<String>,
        Option<String>,
        Vec<u8>,
        i64,
        Option<String>,
    ) = conn.query_row(ROW_SQL, params![variable_id, version], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get_ref(7)?.as_blob()?.to_vec(),
            r.get(8)?,
            r.get(9)?,
        ))
    })?;
    let (
        scope_tag,
        repository_id,
        environment_id,
        name,
        secured,
        slug,
        env_name,
        blob,
        format,
        file_name,
    ) = raw;
    let scope = scope_of(scope_tag);
    let slug_text = slug.clone().unwrap_or_default();
    let env_text = env_name.clone().unwrap_or_default();
    // Names read from the database are untrusted. Only names that parse are printed as they
    // are and put in a command; anything else is shown escaped, with no command.
    let valid = VariableName::new(&name).is_ok()
        && match scope {
            Some(Scope::Global) => true,
            Some(Scope::Repository) => RepositorySlug::new(&slug_text).is_ok(),
            Some(Scope::Environment) => {
                RepositorySlug::new(&slug_text).is_ok() && EnvironmentName::new(&env_text).is_ok()
            }
            None => false,
        };
    let (description, remove) = if valid {
        let (place, remove) = match scope {
            Some(Scope::Repository) => (
                format!("repository {slug_text}"),
                format!("serafd var rm --repo {slug_text} {name}"),
            ),
            Some(Scope::Environment) => (
                format!("environment {env_text} of repository {slug_text}"),
                format!("serafd var rm --repo {slug_text} --env {env_text} {name}"),
            ),
            _ => (
                "global".to_owned(),
                format!("serafd var rm --global {name}"),
            ),
        };
        (format!("{name} ({place}, version {version})"), Some(remove))
    } else {
        (
            format!(
                "{name:?} (scope {scope_tag}, repository {slug_text:?}, environment {env_text:?}, version {version})"
            ),
            None,
        )
    };
    let context = (|| {
        let scope = scope?;
        let name = VariableName::new(&name).ok()?;
        // Each version is bound to its own format and file name (ADR 0026); a stored pair that
        // is not valid builds no context, like any other invalid column.
        let format = ValueFormat::from_code(u8::try_from(format).ok()?)?;
        let file_name = file_name
            .map(|n| FileName::from_stored(&n))
            .transpose()
            .ok()?;
        variable_context_for(
            &VariableContext {
                scope,
                repository_id: u64::try_from(repository_id.unwrap_or(0)).ok()?,
                environment_id: u64::try_from(environment_id.unwrap_or(0)).ok()?,
                repository_slug: &slug_text,
                environment_name: &env_text,
                secured: match secured {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
                version,
                name: &name,
            },
            format,
            file_name.as_ref().map(FileName::as_str),
        )
        .ok()
    })();
    Ok(ValueRow {
        variable_id,
        version,
        blob,
        context,
        description,
        remove,
    })
}

/// Decrypts every stored value version under `mk` and throws the plaintext away.
/// Returns how many there are and which do not decrypt.
pub(crate) fn check_values(
    conn: &Connection,
    mk: &MasterKey,
) -> Result<(u32, Vec<RekeyBlocker>), StoreError> {
    let mut count = 0_u32;
    let mut blockers = Vec::new();
    for (id, version) in value_keys(conn)? {
        let row = value_row(conn, id, version)?;
        let ok = row
            .context
            .as_ref()
            .is_some_and(|ctx| open_value(mk, ctx, &row.blob).is_ok());
        if ok {
            count = count.checked_add(1).ok_or(StoreError::Integrity)?;
        } else {
            blockers.push(row.blocker());
        }
    }
    Ok((count, blockers))
}

/// Re-encrypts every stored value version from `old` to `new`, each under a fresh data key,
/// one row at a time. A value that does not decrypt stops the rekey with
/// [`StoreError::RekeyRefused`]; the caller's transaction then rolls back.
pub(crate) fn reencrypt_values(
    tx: &Transaction<'_>,
    old: &MasterKey,
    new: &MasterKey,
    hook: Hook<'_>,
) -> Result<u32, StoreError> {
    let mut done = 0_u32;
    hook(Stage::Values(done))?;
    for (id, version) in value_keys(tx)? {
        let row = value_row(tx, id, version)?;
        let Some(context) = &row.context else {
            return Err(StoreError::RekeyRefused(row.blocker()));
        };
        let fresh = match reseal_value(old, new, context, &row.blob) {
            Ok(fresh) => fresh,
            Err(StoreError::Random) => return Err(StoreError::Random),
            Err(_) => return Err(StoreError::RekeyRefused(row.blocker())),
        };
        let changed = tx.execute(
            "UPDATE variable_versions SET value_blob = ?1 WHERE variable_id = ?2 AND version = ?3",
            params![fresh, row.variable_id, row.version],
        )?;
        if changed != 1 {
            return Err(StoreError::Integrity);
        }
        done = done.checked_add(1).ok_or(StoreError::Integrity)?;
        hook(Stage::Values(done))?;
    }
    Ok(done)
}

/// Free bytes for an unprivileged writer on the volume holding `dir`, if it can be read.
#[allow(clippy::useless_conversion)] // the field types differ per platform
pub(crate) fn free_space(dir: &Path) -> Option<u64> {
    let stat = nix::sys::statvfs::statvfs(dir).ok()?;
    u64::from(stat.blocks_available()).checked_mul(u64::from(stat.fragment_size()))
}

/// The database file behind `conn`, if it is a file.
pub(crate) fn db_file(conn: &Connection) -> Option<std::path::PathBuf> {
    conn.path()
        .filter(|p| !p.is_empty())
        .map(std::path::PathBuf::from)
}

/// The size of the database file and the free space on its volume.
pub(crate) fn disk_numbers(conn: &Connection) -> (u64, Option<u64>) {
    let Some(path) = db_file(conn) else {
        return (0, None);
    };
    let size = std::fs::metadata(&path).map_or(0, |m| m.len());
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    (size, free_space(dir.unwrap_or(Path::new("."))))
}

/// What a rekey needs free: the write-ahead log grows to about the size of the database.
pub(crate) fn space_needed(database_bytes: u64) -> u64 {
    database_bytes.saturating_add(MIB)
}

/// A [`RekeyBlocker::NoSpace`] if the volume is known to be too small.
pub(crate) fn space_blocker(database_bytes: u64, free: Option<u64>) -> Option<RekeyBlocker> {
    let needed = space_needed(database_bytes);
    free.filter(|f| *f < needed)
        .map(|available| RekeyBlocker::NoSpace { needed, available })
}

/// The recovery key id stored now, if the row reads.
pub(crate) fn stored_recovery_id(conn: &Connection) -> Option<RecoveryKeyId> {
    crate::keystore::RecoveryRecord::load(conn)
        .ok()
        .flatten()
        .map(|r| r.key_id())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn every_blocker_says_what_to_do_next() {
        let all = [
            RekeyBlocker::AccessNotVerified,
            RekeyBlocker::Value {
                description: "X (global, version 1)".to_owned(),
                remove: Some("serafd var rm --global X".to_owned()),
            },
            RekeyBlocker::Value {
                description: "\"X\\n\" (scope 9, version 1)".to_owned(),
                remove: None,
            },
            RekeyBlocker::Note {
                description: "X (repository web-app)".to_owned(),
                clear: Some("serafd var note clear --repo web-app X".to_owned()),
            },
            RekeyBlocker::Note {
                description: "\"X\\n\" (scope 9)".to_owned(),
                clear: None,
            },
            RekeyBlocker::RecoveryKeyReused,
            RekeyBlocker::Credential {
                username: "alice".to_owned(),
                resettable: true,
            },
            RekeyBlocker::Credential {
                username: "\"a\\u{1b}\"".to_owned(),
                resettable: false,
            },
            RekeyBlocker::CaKey { ca_id: 1 },
            RekeyBlocker::CaSet,
            RekeyBlocker::Webhook,
            RekeyBlocker::NoSpace {
                needed: 5 * MIB,
                available: MIB,
            },
            RekeyBlocker::MasterKeyIdExhausted,
        ];
        // The match fails to compile when a variant is added without a case above.
        for b in &all {
            match b {
                RekeyBlocker::AccessNotVerified
                | RekeyBlocker::Value { .. }
                | RekeyBlocker::Note { .. }
                | RekeyBlocker::Credential { .. }
                | RekeyBlocker::CaKey { .. }
                | RekeyBlocker::CaSet
                | RekeyBlocker::Webhook
                | RekeyBlocker::NoSpace { .. }
                | RekeyBlocker::RecoveryKeyReused
                | RekeyBlocker::MasterKeyIdExhausted => {}
            }
            let text = b.to_string();
            assert!(text.contains("`serafd"), "no command in: {text}");
            assert!(
                text.contains(", then ") || text.contains(": see") || text.contains("; restore"),
                "no next step in: {text}"
            );
        }
    }

    #[test]
    fn the_space_text_rounds_the_need_up_and_the_free_space_down() {
        let text = RekeyBlocker::NoSpace {
            needed: 3 * MIB + 1,
            available: 2 * MIB - 1,
        }
        .to_string();
        assert!(text.contains("about 4 MiB free"), "{text}");
        assert!(text.contains("1 MiB are free"), "{text}");
    }

    #[test]
    fn space_blocker_only_fires_when_the_volume_is_known_to_be_too_small() {
        assert_eq!(space_blocker(10, None), None);
        assert_eq!(space_blocker(10, Some(space_needed(10))), None);
        assert!(space_blocker(10, Some(space_needed(10) - 1)).is_some());
    }

    #[test]
    fn free_space_reads_the_current_volume() {
        assert!(free_space(Path::new(".")).is_some_and(|f| f > 0));
    }
}
