//! Online backup (ADR 0022): a consistent copy of the live database made with
//! `VACUUM INTO`, checked, synced and renamed into a private directory.
//!
//! The copy is ciphertext, like the database itself, so a sealed store can be
//! backed up. Nothing here logs or returns key material or values.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use seraf_core::format_utc;

use crate::access::AccessSnapshot;
use crate::audit::{self, AuditOutcome, action};
use crate::crypto::{MasterKey, random};
use crate::db::{self, MIGRATIONS};
use crate::error::StoreError;
use crate::keystore::{KeystoreRecord, now};
use crate::recovery::RecoveryKeyId;
use crate::restore::{Validated, validate};
#[cfg(any(test, feature = "test-util"))]
use crate::stop::BackupStage;
use crate::stop::Cancellable;
use crate::store::Store;

/// Staging files of a backup start with this and end with [`TMP_SUFFIX`].
const BACKUP_PREFIX: &str = ".seraf-backup-";
pub(crate) const TMP_SUFFIX: &str = ".tmp";

/// Row counts of a store, for a summary. Tables a schema version lacks count as 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreCounts {
    /// Repositories.
    pub repositories: u64,
    /// Environments.
    pub environments: u64,
    /// Variables (not versions).
    pub variables: u64,
    /// Identities.
    pub identities: u64,
    /// Audit log entries.
    pub audit_entries: u64,
}

/// What a backup contains, for the operator. Holds no secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSummary {
    /// The schema version (`user_version`) of the copy.
    pub schema_version: usize,
    /// The id of the master key; the copy opens with the passphrase valid now, or the recovery key.
    pub master_key_id: u32,
    /// The id of the recovery key the copy opens with, if it has one.
    pub recovery_key: Option<RecoveryKeyId>,
    /// When the passphrase was last set, Unix seconds.
    pub passphrase_set_at: i64,
    /// The generation of the access data as stored; `None` if there is none yet.
    pub generation: Option<u64>,
    /// Whether the copy's access data was verified with the access key: `None` while sealed.
    pub generation_verified: Option<bool>,
    /// When the access data last changed, Unix seconds.
    pub access_changed_at: Option<i64>,
    /// When the newest audit entry was written, Unix seconds.
    pub newest_audit_at: Option<i64>,
    /// Row counts.
    pub counts: StoreCounts,
    /// Size of the file in bytes.
    pub bytes: u64,
}

/// What every summary shares: read from a validated database.
pub(crate) struct Facts {
    pub passphrase_set_at: i64,
    pub counts: StoreCounts,
    pub newest_audit_at: Option<i64>,
}

fn has_table(conn: &Connection, table: &str) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [table],
        |r| r.get(0),
    )?)
}

/// `table` is always a literal of this module, never input.
fn count(conn: &Connection, table: &'static str) -> Result<u64, StoreError> {
    if !has_table(conn, table)? {
        return Ok(0);
    }
    let n: i64 = conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

pub(crate) fn read_facts(conn: &Connection) -> Result<Facts, StoreError> {
    let newest_audit_at = if has_table(conn, "audit_log")? {
        conn.query_row("SELECT max(created_at) FROM audit_log", [], |r| r.get(0))?
    } else {
        None
    };
    Ok(Facts {
        passphrase_set_at: KeystoreRecord::passphrase_set_at(conn)?,
        counts: StoreCounts {
            repositories: count(conn, "repositories")?,
            environments: count(conn, "environments")?,
            variables: count(conn, "variables")?,
            identities: count(conn, "identities")?,
            audit_entries: count(conn, "audit_log")?,
        },
        newest_audit_at,
    })
}

/// Checks that `dir` is an absolute path to a real directory (not a symlink) that
/// belongs to the user serafd runs as and has no group or other access.
///
/// # Errors
///
/// [`StoreError::BackupDirMissing`] if it does not exist, [`StoreError::BackupDirUnsafe`]
/// for anything else wrong with it.
pub(crate) fn check_backup_dir(dir: &Path) -> Result<(), StoreError> {
    let unsafe_dir = || StoreError::BackupDirUnsafe(dir.to_path_buf());
    if !dir.is_absolute() {
        return Err(unsafe_dir());
    }
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::BackupDirMissing(dir.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != nix::unistd::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(unsafe_dir());
    }
    // No symlink anywhere in the path: the writes later resolve it again.
    if std::fs::canonicalize(dir)? != dir {
        return Err(unsafe_dir());
    }
    // Everything above it must be changeable only by root or this user, so nobody can
    // swap a parent for a symlink between the check and the writes.
    let euid = nix::unistd::geteuid();
    for ancestor in dir.ancestors().skip(1) {
        let meta = std::fs::metadata(ancestor)?;
        let writable = meta.mode() & 0o022 != 0;
        let bad = if euid.is_root() {
            meta.uid() != 0 || writable
        } else {
            let sticky_root = meta.uid() == 0 && meta.mode() & 0o1000 != 0;
            (meta.uid() != 0 && meta.uid() != euid.as_raw()) || (writable && !sticky_root)
        };
        if bad {
            return Err(unsafe_dir());
        }
    }
    Ok(())
}

/// Creates a new empty file with mode 0600 that must not exist and is not followed
/// if it is a symlink.
pub(crate) fn create_private_new(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
}

/// `<prefix><16 hex characters><suffix>` in `dir`.
pub(crate) fn random_name(dir: &Path, prefix: &str, suffix: &str) -> Result<PathBuf, StoreError> {
    use std::fmt::Write as _;
    let bytes = random::<8>()?;
    let mut name = String::from(prefix);
    for b in bytes {
        let _ = write!(name, "{b:02x}");
    }
    name.push_str(suffix);
    Ok(dir.join(name))
}

pub(crate) fn sync_file(path: &Path) -> std::io::Result<()> {
    File::open(path)?.sync_all()
}

pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Whether `name` is `<prefix><anything><base>` with an optional SQLite sibling suffix.
fn is_leftover(name: &str, prefix: &str, bases: &[&str]) -> bool {
    let name = ["-journal", "-wal", "-shm"]
        .iter()
        .find_map(|s| name.strip_suffix(s))
        .unwrap_or(name);
    name.starts_with(prefix) && bases.iter().any(|b| name.ends_with(b))
}

/// Removes files in `dir` that look like leftovers, optionally only those not modified
/// for `min_age`. Best effort. `remove_file` removes a symlink itself, never its target.
pub(crate) fn remove_leftovers(
    dir: &Path,
    prefix: &str,
    bases: &[&str],
    min_age: Option<std::time::Duration>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !is_leftover(name, prefix, bases) {
            continue;
        }
        if let Some(age) = min_age {
            let recent = std::fs::symlink_metadata(entry.path())
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_none_or(|elapsed| elapsed < age);
            if recent {
                continue;
            }
        }
        let _ = std::fs::remove_file(entry.path());
    }
}

/// How old a staging file must be before a backup removes it: a client may still be
/// streaming the one a previous backup returned.
const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);

/// Removes every leftover staging file of earlier backups from `dir`, including SQLite
/// journals. For `serve` at start-up, when no backup can be in flight. Best effort.
pub fn clean_stale_backups(dir: &Path) {
    remove_leftovers(dir, BACKUP_PREFIX, &[TMP_SUFFIX], None);
}

fn compact_utc(secs: i64) -> String {
    // "YYYY-MM-DD HH:MM" becomes "YYYYMMDDTHHMMZ".
    let mut out: String = format_utc(secs)
        .chars()
        .filter(|c| !matches!(c, '-' | ':'))
        .map(|c| if c == ' ' { 'T' } else { c })
        .collect();
    out.push('Z');
    out
}

impl Store {
    /// Makes a consistent copy of the database in `dir`, in any seal state except
    /// uninitialized and while other threads keep writing.
    ///
    /// With `staging` the file is a staging file, `.seraf-backup-<random>.tmp`, for the
    /// caller to stream and delete; otherwise it is `seraf-<UTC>-g<generation>.db`,
    /// written under a temporary name and linked into place without replacing anything.
    /// The file has mode 0600. The copy is checked (integrity, foreign keys, exact
    /// schema, keystore) before it is returned; while unsealed its access data is also
    /// verified with the access key. A `store.backup` audit entry goes into the live
    /// database.
    ///
    /// While the process stops ([`Store::begin_stop`]) a backup is refused, and one that runs
    /// is cancelled and removes its file, until the final name is linked. A seal without a
    /// stop waits for it.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotInitialized`]; [`StoreError::BackupCancelled`] if the server is
    /// stopping; [`StoreError::BackupDirMissing`] and
    /// [`StoreError::BackupDirUnsafe`] for the directory; [`StoreError::BackupCheckFailed`]
    /// if the copy does not pass; database and I/O errors (for example a full disk).
    pub fn backup_into(
        &self,
        dir: &Path,
        staging: bool,
    ) -> Result<(PathBuf, BackupSummary), StoreError> {
        self.stop.check()?;
        check_backup_dir(dir)?;
        self.with_conn_and_key(|mk, conn| {
            // It may have waited for the locks while the stop began.
            self.stop.check()?;
            // Unsealed, the copy must hold the data this server verified last.
            let baseline = if let Some(mk) = mk {
                self.backup_baseline(mk, conn)?
            } else {
                crate::file_check::read_from_disk(conn)?;
                None
            };
            // Under the connection lock, so no other backup of this store is in flight;
            // files a client may still be streaming are young and stay.
            remove_leftovers(dir, BACKUP_PREFIX, &[TMP_SUFFIX], Some(STALE_AFTER));
            let tmp = random_name(dir, BACKUP_PREFIX, TMP_SUFFIX)?;
            // From here a stop interrupts this connection's statements, which are the
            // backup's alone: it holds the connection lock until it returns.
            let cancel = self.stop.cancellable(conn.get_interrupt_handle())?;
            let result = write_backup(conn, mk, baseline.as_deref(), dir, &tmp, staging, cancel);
            if result.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            if let (Err(StoreError::BackupAccessUnverified), Some(mk), Some(snap)) =
                (&result, mk, &baseline)
            {
                self.refuse_after_backup(mk, conn, snap);
            }
            result
        })
    }
}

/// Makes the copy, checks it and gives it its name. `cancel` is dropped before the final name
/// is linked: after that a stop lets the backup finish.
fn write_backup(
    conn: &Connection,
    mk: Option<&MasterKey>,
    baseline: Option<&AccessSnapshot>,
    dir: &Path,
    tmp: &Path,
    staging: bool,
    cancel: Cancellable<'_>,
) -> Result<(PathBuf, BackupSummary), StoreError> {
    // `VACUUM INTO` accepts an existing empty file; creating it ourselves gives it
    // mode 0600 and refuses a planted file or symlink.
    drop(create_private_new(tmp)?);
    let tmp_text = tmp
        .to_str()
        .ok_or_else(|| StoreError::BackupCheckFailed("the path is not valid UTF-8".to_owned()))?;
    cancel.check()?;
    #[cfg(any(test, feature = "test-util"))]
    cancel.explain(cancel.stage(BackupStage::Vacuum, conn))?;
    cancel.explain(conn.execute("VACUUM INTO ?1", [tmp_text]))?;
    std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o600))?;

    cancel.check()?;
    let summary = cancel.explain(check_copy(tmp, mk, baseline, &cancel))?;
    cancel.check()?;
    sync_file(tmp)?;
    cancel.check()?;
    // The point of no return: from here no stop cancels the backup.
    drop(cancel);

    let path = if staging {
        tmp.to_path_buf()
    } else {
        link_final(tmp, dir, summary.generation.unwrap_or(0))?
    };
    if let Err(e) = sync_dir(dir) {
        let _ = std::fs::remove_file(&path);
        return Err(e.into());
    }

    let detail = format!(
        "backup of schema {}, master key id {}, access generation {} ({}), {} bytes",
        summary.schema_version,
        summary.master_key_id,
        summary
            .generation
            .map_or_else(|| "none".to_owned(), |g| g.to_string()),
        if summary.generation_verified == Some(true) {
            "verified"
        } else {
            "as stored"
        },
        summary.bytes
    );
    if let Err(e) = audit::record(conn, action::STORE_BACKUP, AuditOutcome::Success, &detail) {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok((path, summary))
}

/// Gives the finished staging file its final name without ever replacing a file.
fn link_final(tmp: &Path, dir: &Path, generation: u64) -> Result<PathBuf, StoreError> {
    let stem = format!("seraf-{}-g{generation}", compact_utc(now()));
    for n in 0_u32..100 {
        let name = if n == 0 {
            format!("{stem}.db")
        } else {
            format!("{stem}-{n}.db")
        };
        let target = dir.join(name);
        match std::fs::hard_link(tmp, &target) {
            Ok(()) => {
                std::fs::remove_file(tmp)?;
                return Ok(target);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists).into())
}

/// Opens the finished copy read-only, runs every check and reads the summary.
fn check_copy(
    path: &Path,
    mk: Option<&MasterKey>,
    baseline: Option<&AccessSnapshot>,
    cancel: &Cancellable<'_>,
) -> Result<BackupSummary, StoreError> {
    let failed = |e: StoreError| match e {
        StoreError::BackupInvalid(why) => StoreError::BackupCheckFailed(why.to_owned()),
        StoreError::Io(_) => e,
        other => StoreError::BackupCheckFailed(other.to_string()),
    };
    let conn = db::open_readonly_immutable(path).map_err(failed)?;
    // The checks run on this connection, so a stop interrupts it, not the live one.
    cancel.retarget(conn.get_interrupt_handle());
    #[cfg(any(test, feature = "test-util"))]
    cancel.stage(BackupStage::Check, &conn)?;
    let Validated {
        version,
        master_key_id,
        recovery_key,
    } = validate(&conn).map_err(failed)?;
    if version != MIGRATIONS.len() {
        return Err(StoreError::BackupCheckFailed(
            "the copy is not at the current schema version".to_owned(),
        ));
    }
    let facts = read_facts(&conn).map_err(failed)?;
    if let (Some(mk), Some(snap)) = (mk, baseline)
        && !crate::access::matches_snapshot(&conn, mk, snap).map_err(failed)?
    {
        return Err(StoreError::BackupAccessUnverified);
    }
    let (generation, generation_verified, access_changed_at) =
        crate::access::summary_facts(&conn, mk).map_err(failed)?;
    if generation_verified == Some(false) {
        return Err(StoreError::BackupAccessUnverified);
    }
    let bytes = std::fs::metadata(path)?.len();
    Ok(BackupSummary {
        schema_version: version,
        master_key_id,
        recovery_key,
        passphrase_set_at: facts.passphrase_set_at,
        generation,
        generation_verified,
        access_changed_at,
        newest_audit_at: facts.newest_audit_at,
        counts: facts.counts,
        bytes,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::fs::symlink;

    fn private_dir() -> tempfile::TempDir {
        // Canonical, as the check refuses symlinks (macOS `/var` is one).
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = tempfile::tempdir_in(base).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn write_new(path: &Path, bytes: &[u8]) {
        create_private_new(path).unwrap().write_all(bytes).unwrap();
    }

    #[test]
    fn a_private_directory_passes() {
        let dir = private_dir();
        check_backup_dir(dir.path()).unwrap();
    }

    #[test]
    fn a_missing_directory_is_reported_as_missing() {
        let dir = private_dir();
        assert!(matches!(
            check_backup_dir(&dir.path().join("nope")),
            Err(StoreError::BackupDirMissing(_))
        ));
    }

    #[test]
    fn unsafe_directories_are_refused() {
        let dir = private_dir();
        for mode in [0o770, 0o707, 0o750, 0o755, 0o777] {
            let sub = dir.path().join(format!("m{mode:o}"));
            std::fs::create_dir(&sub).unwrap();
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(check_backup_dir(&sub), Err(StoreError::BackupDirUnsafe(_))),
                "{mode:o}"
            );
        }
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        assert!(matches!(
            check_backup_dir(&link),
            Err(StoreError::BackupDirUnsafe(_))
        ));
        let file = dir.path().join("file");
        write_new(&file, b"x");
        assert!(matches!(
            check_backup_dir(&file),
            Err(StoreError::BackupDirUnsafe(_))
        ));
        assert!(matches!(
            check_backup_dir(Path::new("relative/dir")),
            Err(StoreError::BackupDirUnsafe(_))
        ));
    }

    #[test]
    fn a_directory_reached_through_a_symlinked_parent_is_refused() {
        let base = private_dir();
        let real = base.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let child = real.join("backups");
        std::fs::create_dir(&child).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700)).unwrap();
        check_backup_dir(&child).unwrap();
        let link = base.path().join("link");
        symlink(&real, &link).unwrap();
        assert!(matches!(
            check_backup_dir(&link.join("backups")),
            Err(StoreError::BackupDirUnsafe(_))
        ));
    }

    #[test]
    fn a_directory_below_a_writable_parent_is_refused() {
        let base = private_dir();
        let parent = base.path().join("shared");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        let child = parent.join("backups");
        std::fs::create_dir(&child).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            check_backup_dir(&child),
            Err(StoreError::BackupDirUnsafe(_))
        ));
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        check_backup_dir(&child).unwrap();
    }

    #[test]
    fn a_directory_owned_by_someone_else_is_refused() {
        // Root's directories are not owned by the test user (skipped when running as root).
        if nix::unistd::geteuid().is_root() {
            return;
        }
        assert!(matches!(
            check_backup_dir(Path::new("/")),
            Err(StoreError::BackupDirUnsafe(_))
        ));
    }

    #[test]
    fn the_private_file_creator_refuses_a_symlink_and_an_existing_file() {
        let dir = private_dir();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(create_private_new(&link).is_err());
        assert!(!target.exists(), "the symlink was followed");
        let file = dir.path().join("file");
        write_new(&file, b"x");
        assert!(create_private_new(&file).is_err());
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn stale_staging_files_are_removed_and_other_files_kept() {
        let dir = private_dir();
        let stale = dir.path().join(".seraf-backup-0123456789abcdef.tmp");
        let stale_journal = dir
            .path()
            .join(".seraf-backup-0123456789abcdef.tmp-journal");
        let keep = dir.path().join("seraf-keep.db");
        let other = dir.path().join(".seraf-restore-0123456789abcdef.tmp");
        for p in [&stale, &stale_journal, &keep, &other] {
            write_new(p, b"x");
        }
        clean_stale_backups(dir.path());
        assert!(!stale.exists());
        assert!(!stale_journal.exists());
        assert!(keep.exists());
        // Restore leftovers belong to `clean_stale_restores`, not to the backup cleaner.
        assert!(other.exists());
    }

    #[test]
    fn the_time_in_the_file_name_has_no_separators() {
        assert_eq!(compact_utc(0), "19700101T0000Z");
    }

    #[test]
    fn a_name_that_exists_is_never_replaced() {
        let dir = private_dir();
        let first = dir.path().join("a.tmp");
        write_new(&first, b"one");
        let a = link_final(&first, dir.path(), 3).unwrap();
        let second = dir.path().join("b.tmp");
        write_new(&second, b"two");
        let b = link_final(&second, dir.path(), 3).unwrap();
        assert_ne!(a, b);
        assert_eq!(std::fs::read(&a).unwrap(), b"one");
        assert_eq!(std::fs::read(&b).unwrap(), b"two");
    }
}
