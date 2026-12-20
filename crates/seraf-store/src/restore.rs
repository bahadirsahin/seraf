//! Offline restore of a backup into an empty target (ADR 0022).
//!
//! The input is untrusted: it is streamed to a private staging file, opened
//! read-only and immutable with SQLite's defensive settings, and checked (header,
//! application id, version, integrity, foreign keys, the exact schema of its own
//! version, keystore rows) before anything is read from it. It is never migrated.
//! The access data's set MAC is then cleared so the runner API stays closed until an
//! operator reviews and accepts the restored data.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, OptionalExtension};

use crate::audit::{self, AuditOutcome, action};
use crate::backup::{
    Facts, StoreCounts, create_private_new, random_name, read_facts, remove_leftovers, sync_dir,
    sync_file,
};
use crate::db::{self, APPLICATION_ID, MIGRATIONS};
use crate::error::StoreError;
use crate::kdf::KdfParams;
use crate::keystore::{KeystoreRecord, RecoveryRecord};
use crate::recovery::RecoveryKeyId;

const RESTORE_PREFIX: &str = ".seraf-restore-";
const TMP_SUFFIX: &str = ".tmp";
/// The first 16 bytes of every SQLite database file.
const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// What a restore did and what the operator does next. Holds no secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreSummary {
    /// The schema version of the restored database; it is migrated when `serve` opens it.
    pub schema_version: usize,
    /// The id of the master key.
    pub master_key_id: u32,
    /// The id of the recovery key the store opens with, if it has one.
    pub recovery_key: Option<RecoveryKeyId>,
    /// When the passphrase was last set, Unix seconds.
    pub passphrase_set_at: i64,
    /// The generation of the access data in the backup; `None` if it had none.
    pub generation: Option<u64>,
    /// When the access data last changed, Unix seconds.
    pub access_changed_at: Option<i64>,
    /// When the newest audit entry was written, Unix seconds.
    pub newest_audit_at: Option<i64>,
    /// Row counts.
    pub counts: StoreCounts,
    /// Size of the restored file in bytes.
    pub bytes: u64,
    /// Whether the access data must be reviewed and accepted before the runner API opens.
    pub access_review_required: bool,
}

/// What [`validate`] learned.
pub(crate) struct Validated {
    pub version: usize,
    pub master_key_id: u32,
    pub recovery_key: Option<RecoveryKeyId>,
}

/// Removes its files when dropped; used for staging files and temporary targets.
struct Cleanup(Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn sibling(db: &Path, suffix: &str) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn exists(path: &Path) -> Result<bool, StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

const SIBLINGS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Allows a target that does not exist, is an empty file, or is an uninitialized
/// Seraf database. Everything else, including any other application's SQLite file and
/// any target with a `-wal`, `-shm` or `-journal` next to it (a live or crashed
/// process), is [`StoreError::RestoreTargetNotEmpty`]. Nothing is written or removed.
fn check_target(db: &Path) -> Result<(), StoreError> {
    let refuse = || StoreError::RestoreTargetNotEmpty(db.to_path_buf());
    for suffix in SIBLINGS {
        if exists(&sibling(db, suffix))? {
            return Err(refuse());
        }
    }
    let meta = match std::fs::symlink_metadata(db) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Err(refuse());
    }
    if meta.len() == 0 {
        return Ok(());
    }
    // Read-only and immutable: no hot journal is rolled back and no WAL is checkpointed.
    let conn = db::open_readonly_immutable(db).map_err(|_| refuse())?;
    let uninitialized = (|| -> rusqlite::Result<bool> {
        let app: i64 = conn.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let objects: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
        if app == 0 && version == 0 {
            return Ok(objects == 0);
        }
        let known = usize::try_from(version).is_ok_and(|v| (1..=MIGRATIONS.len()).contains(&v));
        if app != APPLICATION_ID || !known {
            return Ok(false);
        }
        let has_keystore: i64 = conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'keystore'",
            [],
            |r| r.get(0),
        )?;
        if has_keystore == 0 {
            return Ok(false);
        }
        let any: bool =
            conn.query_row("SELECT EXISTS (SELECT 1 FROM keystore)", [], |r| r.get(0))?;
        Ok(!any)
    })();
    match uninitialized {
        Ok(true) => Ok(()),
        _ => Err(refuse()),
    }
}

/// Removes leftovers of earlier restores (`.seraf-restore-*`: staging files and
/// half-written targets, which are full database copies) from `dir`, including SQLite
/// journals. `serve` calls this at start-up; `restore` calls it first. Best effort.
pub fn clean_stale_restores(dir: &Path) {
    remove_leftovers(dir, RESTORE_PREFIX, &[TMP_SUFFIX, ".restore"], None);
}

/// Refuses internal SQLite tables that Seraf never creates or that were crafted:
/// planner statistics (Seraf never runs `ANALYZE`) and a `sqlite_sequence` that is not
/// the standard table or names the wrong tables or impossible values.
fn check_internal_tables(conn: &Connection) -> Result<(), StoreError> {
    let damaged = |_: rusqlite::Error| {
        StoreError::BackupInvalid("SQLite cannot read it, so it is damaged or truncated")
    };
    let stats: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name IN \
             ('sqlite_stat1', 'sqlite_stat2', 'sqlite_stat3', 'sqlite_stat4')",
            [],
            |r| r.get(0),
        )
        .map_err(damaged)?;
    if stats != 0 {
        return Err(StoreError::BackupInvalid(
            "it holds planner statistics, which serafd never creates",
        ));
    }
    let sql: Option<Option<String>> = conn
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name = 'sqlite_sequence'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(damaged)?;
    let Some(sql) = sql else {
        return Ok(());
    };
    if sql.as_deref() != Some("CREATE TABLE sqlite_sequence(name,seq)") {
        return Err(StoreError::BackupInvalid(
            "its sequence table is not the standard one",
        ));
    }
    let bad_seq = StoreError::BackupInvalid("its sequence table holds impossible values");
    let auto: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_schema WHERE type = 'table' \
                 AND sql LIKE '%AUTOINCREMENT%'",
            )
            .map_err(damaged)?;
        let rows = stmt.query_map([], |r| r.get(0)).map_err(damaged)?;
        rows.collect::<Result<_, _>>().map_err(damaged)?
    };
    let entries: Vec<(String, i64)> = {
        let mut stmt = conn
            .prepare("SELECT name, seq FROM sqlite_sequence")
            .map_err(damaged)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|_| bad_seq_error())?;
        rows.collect::<Result<_, _>>()
            .map_err(|_| bad_seq_error())?
    };
    let mut seen: Vec<&str> = Vec::new();
    for (table, seq) in &entries {
        if !auto.contains(table) || seen.contains(&table.as_str()) {
            return Err(bad_seq);
        }
        seen.push(table);
        // Ids are small; a sequence near the top of the range would break the next insert.
        // It never lies below the largest id, but may lie above it after deletes.
        let highest: i64 = conn
            .query_row(
                &format!(
                    "SELECT coalesce(max(rowid), 0) FROM \"{}\"",
                    table.replace('"', "\"\"")
                ),
                [],
                |r| r.get(0),
            )
            .map_err(damaged)?;
        if *seq < highest || *seq > i64::from(u32::MAX) {
            return Err(bad_seq);
        }
    }
    Ok(())
}

fn bad_seq_error() -> StoreError {
    StoreError::BackupInvalid("its sequence table holds impossible values")
}

/// Streams `input` into a new private staging file in `dir` and checks its header.
fn stage(input: &mut impl Read, dir: &Path) -> Result<PathBuf, StoreError> {
    let path = random_name(dir, RESTORE_PREFIX, TMP_SUFFIX)?;
    let mut file = create_private_new(&path)?;
    let result = (|| -> Result<(), StoreError> {
        std::io::copy(input, &mut file)?;
        file.sync_all()?;
        let mut header = [0_u8; 16];
        let mut reader = std::fs::File::open(&path)?;
        if reader.read_exact(&mut header).is_err() || &header != SQLITE_HEADER {
            return Err(StoreError::BackupInvalid("it is not a SQLite database"));
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

/// Checks everything that can be checked without a key and returns the schema version.
///
/// `conn` must be opened with [`db::open_readonly_immutable`].
pub(crate) fn validate(conn: &Connection) -> Result<Validated, StoreError> {
    let damaged = |_: rusqlite::Error| {
        StoreError::BackupInvalid("SQLite cannot read it, so it is damaged or truncated")
    };
    let app_id: i64 = conn
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(damaged)?;
    if app_id != APPLICATION_ID {
        return Err(StoreError::BackupInvalid("it is not a Seraf database"));
    }
    let found: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(damaged)?;
    let version = usize::try_from(found)
        .ok()
        .filter(|v| *v >= 1)
        .ok_or(StoreError::BackupInvalid("its schema version is invalid"))?;
    if version > MIGRATIONS.len() {
        return Err(StoreError::BackupTooNew {
            found,
            supported: MIGRATIONS.len(),
        });
    }

    let mut integrity: Vec<String> = Vec::new();
    {
        let mut stmt = conn.prepare("PRAGMA integrity_check").map_err(damaged)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(damaged)?;
        for row in rows {
            integrity.push(row.map_err(damaged)?);
        }
    }
    if integrity != ["ok"] {
        return Err(StoreError::BackupInvalid(
            "it failed SQLite's integrity check, so it is damaged",
        ));
    }
    if db::validate_foreign(conn).map_err(|_| {
        StoreError::BackupInvalid("SQLite cannot read it, so it is damaged or truncated")
    })? != 0
    {
        return Err(StoreError::BackupInvalid(
            "its rows break their foreign keys, so it is damaged",
        ));
    }
    db::verify_schema(conn, &MIGRATIONS[..version]).map_err(|e| match e {
        StoreError::SchemaMismatch => StoreError::BackupInvalid(
            "its schema differs from what serafd creates for its version, so it was modified",
        ),
        other => other,
    })?;

    check_internal_tables(conn)?;

    let corrupt = |_| StoreError::BackupInvalid("its keystore is damaged");
    let keystore =
        KeystoreRecord::load(conn)
            .map_err(corrupt)?
            .ok_or(StoreError::BackupInvalid(
                "it holds no keystore, so it is an uninitialized store",
            ))?;
    // Later unseals and rekeys run Argon2 with these settings: more than serafd writes
    // would exhaust the container's memory, so the restored server could never unseal.
    let max = KdfParams::RECOMMENDED;
    if keystore.params.memory_kib() > max.memory_kib()
        || keystore.params.iterations() > max.iterations()
        || keystore.params.parallelism() > max.parallelism()
    {
        return Err(StoreError::BackupInvalid(
            "its key-derivation settings are larger than serafd writes, so it was modified; use another backup",
        ));
    }
    let recovery_key = if version >= 2 {
        match RecoveryRecord::load(conn).map_err(corrupt)? {
            Some(r) if r.master_key_id == keystore.master_key_id => Some(r.key_id()),
            Some(_) => {
                return Err(StoreError::BackupInvalid(
                    "its recovery key belongs to another master key",
                ));
            }
            None => None,
        }
    } else {
        None
    };
    Ok(Validated {
        version,
        master_key_id: keystore.master_key_id,
        recovery_key,
    })
}

/// Clears the set MAC and records `store.restore`, in one transaction, without migrating.
fn mark_restored(path: &Path, version: usize, generation: Option<u64>) -> Result<bool, StoreError> {
    let mut conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::ZERO)?;
    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    // No write-ahead log files next to a file that is about to be renamed.
    let mode: String =
        conn.pragma_update_and_check(None, "journal_mode", "DELETE", |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(StoreError::BackupInvalid("SQLite cannot rewrite it"));
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut cleared = false;
    if version >= 3 {
        // A schema with the column keeps the set MAC of the backup there, as evidence for the
        // review: a restore that follows a restore keeps the evidence it already has. An older
        // schema has no OIDC rows, so nothing needs the evidence.
        let has_evidence_column: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('access_integrity') \
             WHERE name = 'restored_set_mac')",
            [],
            |r| r.get(0),
        )?;
        let sql = if has_evidence_column {
            "UPDATE access_integrity SET \
             restored_set_mac = CASE WHEN set_mac = zeroblob(32) THEN restored_set_mac ELSE set_mac END, \
             set_mac = zeroblob(32) WHERE id = 1"
        } else {
            "UPDATE access_integrity SET set_mac = zeroblob(32) WHERE id = 1"
        };
        cleared = tx.execute(sql, [])? == 1;
    }
    if version >= 2 {
        let detail = format!(
            "restored from a backup of schema {version}, access generation {}; the access data must be reviewed and accepted",
            generation.map_or_else(|| "none".to_owned(), |g| g.to_string())
        );
        audit::record(&tx, action::STORE_RESTORE, AuditOutcome::Success, &detail)?;
    }
    tx.commit()?;
    drop(conn);
    Ok(cleared)
}

/// Restores the backup read from `input` into the database file `db`.
///
/// `db` must not exist or must be empty or uninitialized. The input is checked
/// completely before `db` is written, and `db` appears only by an atomic rename of a
/// finished, synced file, so a failure never leaves a partial database. The backup is
/// not migrated: `serve` does that when it opens the file.
///
/// # Errors
///
/// [`StoreError::RestoreTargetNotEmpty`] for an initialized target,
/// [`StoreError::DatabaseLocked`] if another process holds it,
/// [`StoreError::BackupInvalid`] and [`StoreError::BackupTooNew`] for a bad input, and
/// I/O errors.
pub fn restore(input: &mut impl Read, db: &Path) -> Result<RestoreSummary, StoreError> {
    let db = std::path::absolute(db)?;
    let dir = db
        .parent()
        .ok_or_else(|| StoreError::DataDirUnusable(db.clone()))?
        .to_path_buf();
    match std::fs::metadata(&dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(StoreError::DataDirUnusable(dir)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::DataDirUnusable(dir));
        }
        Err(e) => return Err(e.into()),
    }
    clean_stale_restores(&dir);
    check_target(&db)?;

    let staged = stage(input, &dir)?;
    let output = random_name(&dir, RESTORE_PREFIX, ".restore")?;
    let mut cleanup = Cleanup(vec![staged.clone(), output.clone()]);

    let (validated, facts, generation, access_changed_at) = {
        let conn = db::open_readonly_immutable(&staged)?;
        let validated = validate(&conn)?;
        let facts: Facts = read_facts(&conn).map_err(|_| {
            StoreError::BackupInvalid("SQLite cannot read it, so it is damaged or truncated")
        })?;
        let (generation, _, changed) = if validated.version >= 3 {
            crate::access::summary_facts(&conn, None).map_err(|_| {
                StoreError::BackupInvalid("its access data cannot be read, so it is damaged")
            })?
        } else {
            (None, None, None)
        };
        // Write a fresh, compact copy: a crafted file's free pages and slack never
        // reach the new database.
        drop(create_private_new(&output)?);
        let output_text = output.to_str().ok_or(StoreError::BackupInvalid(
            "its target path is not valid UTF-8",
        ))?;
        conn.execute("VACUUM INTO ?1", [output_text])?;
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o600))?;
        (validated, facts, generation, changed)
    };

    // The copy must itself pass the checks before it is modified and moved.
    {
        let conn = db::open_readonly_immutable(&output)?;
        let again = validate(&conn)?;
        if again.version != validated.version || again.master_key_id != validated.master_key_id {
            return Err(StoreError::BackupInvalid("SQLite copied it incorrectly"));
        }
    }
    let access_review_required = mark_restored(&output, validated.version, generation)?;
    sync_file(&output)?;

    // Nothing may have appeared next to the target since the check (a process that
    // opened it meanwhile); leftovers are never removed here.
    for suffix in SIBLINGS {
        if exists(&sibling(&db, suffix))? {
            return Err(StoreError::RestoreTargetNotEmpty(db));
        }
    }
    // A refusal saved for an earlier database must not refuse the restored one; the restored
    // access data is reviewed anyway (ADR 0029).
    crate::access::refusal::remove_leftover(&db)?;
    std::fs::rename(&output, &db)?;
    sync_dir(&dir)?;
    let bytes = std::fs::metadata(&db)?.len();
    cleanup.0.retain(|p| p != &output);
    drop(cleanup);

    Ok(RestoreSummary {
        schema_version: validated.version,
        master_key_id: validated.master_key_id,
        recovery_key: validated.recovery_key,
        passphrase_set_at: facts.passphrase_set_at,
        generation,
        access_changed_at,
        newest_audit_at: facts.newest_audit_at,
        counts: facts.counts,
        bytes,
        access_review_required,
    })
}
