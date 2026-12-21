//! The store's error type.
//!
//! Messages are hand-written and never contain values, passphrases or key
//! material. Each one says what happened and what to do next (ADR 0019): the
//! catalogue test in `serafd` checks that every variant has a next step.

use std::path::PathBuf;

use rusqlite::ErrorCode;
use seraf_core::{FileNameError, FormatChangeError, ValueRuleError};

use crate::passphrase::PassphraseError;
use crate::recovery::RecoveryKeyError;
use crate::rekey::RekeyBlocker;

/// Everything that can go wrong in the store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The store is sealed; unseal it first.
    #[error("the store is sealed: run `serafd unseal`")]
    Sealed,
    /// The store has no keystore yet; initialize it first.
    #[error("the store is not initialized: run `serafd init`")]
    NotInitialized,
    /// The store already has a keystore.
    #[error(
        "the store is already initialized: run `serafd unseal` to unseal it, or `serafd status` to see its state"
    )]
    AlreadyInitialized,
    /// The store is already unsealed.
    #[error("the store is already unsealed: nothing to do, see `serafd status`")]
    AlreadyUnsealed,
    /// The passphrase does not match the keystore.
    #[error(
        "wrong passphrase: check it and try again; if it is lost, run `serafd unseal --recovery`"
    )]
    WrongPassphrase,
    /// The passphrase is not acceptable.
    #[error("{0}")]
    Passphrase(#[from] PassphraseError),
    /// The recovery key does not match the store's.
    #[error(
        "wrong recovery key: check it against the sheet you saved and try again; `serafd recovery status` shows the ID it must have"
    )]
    WrongRecoveryKey,
    /// The store has no recovery key.
    #[error(
        "the store has no recovery key: unseal it with the passphrase, then run `serafd recovery rotate`"
    )]
    NoRecoveryKey,
    /// The recovery key text is not acceptable.
    #[error("{0}")]
    RecoveryKey(#[from] RecoveryKeyError),
    /// The keystore row is malformed or was tampered with.
    #[error(
        "the keystore is corrupt or was tampered with: stop serafd and restore the database from a backup; do not keep using this copy"
    )]
    KeystoreCorrupt,
    /// A stored value failed authentication or is malformed.
    #[error(
        "stored data failed its integrity check: stop serafd and restore the database from a backup; do not keep using this copy"
    )]
    Integrity,
    /// A stored version of a variable does not authenticate, so the variable cannot be made
    /// secured: that writes every version again.
    #[error(
        "stored data failed its integrity check: stop serafd and restore the database from a backup; do not keep using this copy"
    )]
    VersionDamaged,
    /// No stored version of a variable authenticates, so nothing shows that it was plain, and
    /// a new value for it is refused.
    #[error(
        "no stored version of this value is intact, so it cannot be replaced: delete the variable, then add it again"
    )]
    NoIntactVersion,
    /// A variable is stored as plain, but an intact version shows that it was secured.
    #[error(
        "the variable was secured, but the database now marks it as plain: it was changed outside serafd; stop serafd and restore the database from a backup, or delete the variable with `serafd var rm` and set it again"
    )]
    WasSecured,
    /// The access data failed its integrity check, so a change that touches it was refused.
    #[error(
        "the access data failed its integrity check, so this change was refused: run `serafd access verify`, then `serafd access accept` or `serafd access reset`"
    )]
    AccessIntegrity,
    /// The access data holds as many rows as it may, and the change would add one.
    #[error(
        "the access data is full ({rows} of at most {max} rows), so nothing was changed. Delete identities that are not used any more with `serafd identity rm NAME`; this also deletes their certificates and tokens. Old certificates and tokens are deleted 7 days after they expire"
    )]
    AccessFull {
        /// The rows the change would have left.
        rows: u64,
        /// The most rows the access data may hold.
        max: u64,
    },
    /// A stored blob has a format version this build does not know.
    #[error(
        "unsupported stored format version {0}: the database was written by a newer serafd; upgrade serafd"
    )]
    UnsupportedFormat(u8),
    /// A stored blob was written under a master key this store does not have.
    #[error(
        "unknown master key id {0}: the database does not match this keystore; restore the database and keystore from the same backup"
    )]
    UnknownMasterKey(u32),
    /// A secured variable cannot be made plain again.
    #[error(
        "a secured variable cannot be unsecured: delete it with `serafd var rm` and set it again"
    )]
    CannotUnsecure,
    /// There is no such variable (a write that keeps the current value needs one).
    #[error("no such variable: check its name and scope, or set it with a value first")]
    VariableNotFound,
    /// A variable was to be created, and there is one with this name in this scope.
    #[error(
        "a variable with this name already exists in this scope: choose another name, or change that variable"
    )]
    VariableExists,
    /// The variable is no longer at the version a change was made for.
    #[error("the variable was changed in the meantime: check its current version, then try again")]
    VariableChanged,
    /// A new value does not fit its format (ADR 0026); the text says what to change.
    #[error("{0}")]
    ValueRule(#[from] ValueRuleError),
    /// A file name is not acceptable (ADR 0026); the text says what to change.
    #[error("{0}")]
    FileName(#[from] FileNameError),
    /// The format cannot change this way without a new value (ADR 0026).
    #[error("{0}")]
    FormatChange(#[from] FormatChangeError),
    /// The database was written by a newer version of Seraf.
    #[error(
        "the database schema (version {found}) is newer than this build supports (version {supported}): upgrade serafd, or restore a database backup made by this version"
    )]
    SchemaTooNew {
        /// `user_version` found in the database.
        found: i64,
        /// Number of migrations this build knows.
        supported: usize,
    },
    /// The database schema differs from what this version's migrations create.
    #[error(
        "database schema does not match this version of serafd: run the serafd version that created the database, or restore it from a backup"
    )]
    SchemaMismatch,
    /// A schema migration left rows that break their foreign keys.
    #[error(
        "migrating the database from version {from} to version {to} left rows that break their foreign keys, so nothing was changed: restore a backup or report this as a bug"
    )]
    MigrationBrokeForeignKeys {
        /// `user_version` before the migrations.
        from: i64,
        /// `user_version` the migrations were taking the database to.
        to: i64,
    },
    /// The file is not a Seraf database.
    #[error(
        "the file is not a Seraf database: check the `--db` path of `serafd serve` and the data volume, then start again"
    )]
    NotASerafDatabase,
    /// Another process holds the database.
    #[error(
        "the database is locked by another process: stop the other serafd or process that uses it, then try again"
    )]
    DatabaseLocked,
    /// The backup directory is missing.
    #[error(
        "the backup directory {} does not exist: create it first (in a container, mount a host directory there with --mount type=bind,source=DIR,target=PATH), then try again",
        .0.display()
    )]
    BackupDirMissing(PathBuf),
    /// The backup directory is not private to the user serafd runs as.
    #[error(
        "the backup directory {} is not a private directory: it must be an absolute path to a real directory (no symlink) owned by the user serafd runs as, with mode 0700, no symlink anywhere in its path (pass the real path) and no directory above it writable by other users; on the host run `install -d -m 0700 -o UID -g GID DIR` for that user, then try again",
        .0.display()
    )]
    BackupDirUnsafe(PathBuf),
    /// Restore needs an empty target.
    #[error(
        "{} already holds an initialized database or other files: restore writes only into an empty volume, so create one (`docker volume create NAME`) and restore there, then try again",
        .0.display()
    )]
    RestoreTargetNotEmpty(PathBuf),
    /// The server does not trust its live access data, so a backup cannot vouch for it.
    #[error(
        "the server does not trust its access data now, so it makes no backup that would look verified: run `serafd access verify` and do what it says; do not seal the server if it warns against that"
    )]
    BackupAccessUnverified,
    /// A stop of the server cancelled the backup.
    #[error(
        "the server is stopping, so this backup was cancelled and no backup file was made: start serafd again, then run the backup again"
    )]
    BackupCancelled,
    /// The data directory of a restore target is missing or not a directory.
    #[error(
        "the data directory {} does not exist or is not a directory: check the `--db` path and that the data volume is mounted, then try again",
        .0.display()
    )]
    DataDirUnusable(PathBuf),
    /// The database path is a symbolic link.
    #[error(
        "{} is a symbolic link, and serafd opens only the database file itself, because a link can be pointed at an older copy: move the real file to this path, together with its `-wal` and `-access-refused` files if there are any; if you did not make the link, someone changed the volume, so restore a backup into a new volume instead",
        .0.display()
    )]
    DatabaseIsLink(PathBuf),
    /// A restart would not read the files this process has open.
    #[error("{0}")]
    File(crate::access::FileProblem),
    /// The input is not a usable backup.
    #[error("the backup is not usable ({0}): check the file, or use another backup")]
    BackupInvalid(&'static str),
    /// The backup was written by a newer serafd.
    #[error(
        "the backup was written by a newer serafd (schema {found}, this one supports {supported}): restore it with that version or newer"
    )]
    BackupTooNew {
        /// `user_version` found in the backup.
        found: i64,
        /// Number of migrations this build knows.
        supported: usize,
    },
    /// The copy failed its checks after it was written.
    #[error(
        "the backup copy failed its check ({0}): delete the partial file and try again; if it repeats, check the free space and the health of the volume"
    )]
    BackupCheckFailed(String),
    /// The operating system could not provide random bytes.
    #[error("the operating system could not provide random bytes: check the host, then try again")]
    Random,
    /// Not enough memory for the key derivation.
    #[error(
        "not enough memory for the key derivation: free memory or raise the container memory limit, then try again"
    )]
    KdfMemory,
    /// A rekey cannot go ahead; the text says why and what to do next.
    #[error("{0}")]
    RekeyRefused(RekeyBlocker),
    /// A SQLite error.
    #[error(
        "database error: {0}: check free space on the volume and the serafd log, then try again"
    )]
    Database(rusqlite::Error),
    /// A file system error.
    #[error(
        "i/o error: {0}: check the path, its permissions and the free space on the volume, then try again"
    )]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        match err.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::DatabaseLocked,
            Some(ErrorCode::NotADatabase) => Self::NotASerafDatabase,
            _ => Self::Database(err),
        }
    }
}

impl From<rusqlite::types::FromSqlError> for StoreError {
    fn from(err: rusqlite::types::FromSqlError) -> Self {
        Self::Database(err.into())
    }
}

impl StoreError {
    /// What SQLite says about a failure, without the words the server puts around its errors;
    /// the text of the error itself for any other.
    #[must_use]
    pub fn detail(&self) -> String {
        match self {
            Self::Database(rusqlite::Error::SqliteFailure(failure, message)) => {
                message.clone().unwrap_or_else(|| failure.to_string())
            }
            other => other.to_string(),
        }
    }

    /// Whether SQLite says the database file is damaged, or is not a database.
    #[must_use]
    pub fn is_damaged_file(&self) -> bool {
        matches!(
            self,
            Self::Database(rusqlite::Error::SqliteFailure(failure, _))
                if matches!(
                    failure.code,
                    rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
                )
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::FileProblem;

    /// Every variant, built with an exhaustive match so that a new one cannot be forgotten.
    #[allow(clippy::too_many_lines, reason = "one case per variant")]
    fn every_error() -> Vec<StoreError> {
        let probe = StoreError::Sealed;
        // The match fails to compile when a variant is added without a case here.
        match probe {
            StoreError::Sealed
            | StoreError::NotInitialized
            | StoreError::AlreadyInitialized
            | StoreError::AlreadyUnsealed
            | StoreError::WrongPassphrase
            | StoreError::Passphrase(_)
            | StoreError::WrongRecoveryKey
            | StoreError::NoRecoveryKey
            | StoreError::RecoveryKey(_)
            | StoreError::KeystoreCorrupt
            | StoreError::Integrity
            | StoreError::VersionDamaged
            | StoreError::NoIntactVersion
            | StoreError::WasSecured
            | StoreError::AccessIntegrity
            | StoreError::AccessFull { .. }
            | StoreError::UnsupportedFormat(_)
            | StoreError::UnknownMasterKey(_)
            | StoreError::CannotUnsecure
            | StoreError::VariableNotFound
            | StoreError::VariableExists
            | StoreError::VariableChanged
            | StoreError::ValueRule(_)
            | StoreError::FileName(_)
            | StoreError::FormatChange(_)
            | StoreError::SchemaTooNew { .. }
            | StoreError::SchemaMismatch
            | StoreError::MigrationBrokeForeignKeys { .. }
            | StoreError::NotASerafDatabase
            | StoreError::DatabaseLocked
            | StoreError::BackupDirMissing(_)
            | StoreError::BackupDirUnsafe(_)
            | StoreError::RestoreTargetNotEmpty(_)
            | StoreError::BackupInvalid(_)
            | StoreError::BackupAccessUnverified
            | StoreError::BackupCancelled
            | StoreError::DataDirUnusable(_)
            | StoreError::DatabaseIsLink(_)
            | StoreError::File(_)
            | StoreError::BackupTooNew { .. }
            | StoreError::BackupCheckFailed(_)
            | StoreError::Random
            | StoreError::KdfMemory
            | StoreError::RekeyRefused(_)
            | StoreError::Database(_)
            | StoreError::Io(_) => {}
        }
        vec![
            StoreError::Sealed,
            StoreError::NotInitialized,
            StoreError::AlreadyInitialized,
            StoreError::AlreadyUnsealed,
            StoreError::WrongPassphrase,
            PassphraseError::Empty.into(),
            PassphraseError::InvalidUtf8.into(),
            PassphraseError::ControlCharacter.into(),
            PassphraseError::TooLong.into(),
            PassphraseError::TooShort { min: 16 }.into(),
            StoreError::WrongRecoveryKey,
            StoreError::NoRecoveryKey,
            RecoveryKeyError::Empty.into(),
            RecoveryKeyError::TooLong.into(),
            RecoveryKeyError::InvalidCharacter { group: 3 }.into(),
            RecoveryKeyError::WrongLength { found: 5 }.into(),
            RecoveryKeyError::Checksum.into(),
            RecoveryKeyError::Internal.into(),
            StoreError::KeystoreCorrupt,
            StoreError::Integrity,
            StoreError::VersionDamaged,
            StoreError::NoIntactVersion,
            StoreError::WasSecured,
            StoreError::AccessIntegrity,
            StoreError::AccessFull {
                rows: 20_001,
                max: 20_000,
            },
            StoreError::UnsupportedFormat(9),
            StoreError::UnknownMasterKey(2),
            StoreError::CannotUnsecure,
            StoreError::VariableNotFound,
            StoreError::VariableExists,
            StoreError::VariableChanged,
            ValueRuleError::TextLineBreak.into(),
            ValueRuleError::TooLong { len: 65_537 }.into(),
            ValueRuleError::ContainsNul.into(),
            ValueRuleError::FileTooLarge {
                len: 49_153,
                name: None,
            }
            .into(),
            ValueRuleError::FileEmpty.into(),
            ValueRuleError::FileNotBase64.into(),
            ValueRuleError::FileNameWithoutFile.into(),
            FileNameError::Empty.into(),
            FileNameError::TooLong { len: 129 }.into(),
            FileNameError::ControlCharacter.into(),
            FileNameError::HiddenCharacter.into(),
            FileNameError::Dots.into(),
            FileNameError::NotCanonical.into(),
            FormatChangeError::ToFileNeedsValue.into(),
            FormatChangeError::FromFileNeedsValue.into(),
            FormatChangeError::LineBreakInText.into(),
            StoreError::SchemaTooNew {
                found: 9,
                supported: 1,
            },
            StoreError::SchemaMismatch,
            StoreError::MigrationBrokeForeignKeys { from: 4, to: 5 },
            StoreError::NotASerafDatabase,
            StoreError::DatabaseLocked,
            StoreError::BackupDirMissing("/backup".into()),
            StoreError::BackupDirUnsafe("/backup".into()),
            StoreError::RestoreTargetNotEmpty("/data/seraf.db".into()),
            StoreError::BackupInvalid("it is not a Seraf database"),
            StoreError::BackupAccessUnverified,
            StoreError::BackupCancelled,
            StoreError::DataDirUnusable("/data".into()),
            StoreError::DatabaseIsLink("/data/seraf.db".into()),
            StoreError::File(FileProblem::Replaced("/data/seraf.db".into())),
            StoreError::File(FileProblem::LogReplaced("/data/seraf.db-wal".into())),
            StoreError::File(FileProblem::Journal("/data/seraf.db-journal".into())),
            StoreError::File(FileProblem::Unreadable("x".into())),
            StoreError::BackupTooNew {
                found: 99,
                supported: 4,
            },
            StoreError::BackupCheckFailed("integrity check".to_owned()),
            StoreError::Random,
            StoreError::KdfMemory,
            StoreError::RekeyRefused(RekeyBlocker::AccessNotVerified),
            StoreError::RekeyRefused(RekeyBlocker::Value {
                description: "X (global, version 1)".to_owned(),
                remove: Some("serafd var rm --global X".to_owned()),
            }),
            StoreError::RekeyRefused(RekeyBlocker::Value {
                description: "\"X\" (scope 9, version 1)".to_owned(),
                remove: None,
            }),
            StoreError::RekeyRefused(RekeyBlocker::RecoveryKeyReused),
            StoreError::RekeyRefused(RekeyBlocker::Credential {
                username: "alice".to_owned(),
                resettable: true,
            }),
            StoreError::RekeyRefused(RekeyBlocker::CaKey { ca_id: 1 }),
            StoreError::RekeyRefused(RekeyBlocker::CaSet),
            StoreError::RekeyRefused(RekeyBlocker::Webhook),
            StoreError::RekeyRefused(RekeyBlocker::NoSpace {
                needed: 2_000_000,
                available: 1,
            }),
            StoreError::RekeyRefused(RekeyBlocker::MasterKeyIdExhausted),
            StoreError::Database(rusqlite::Error::InvalidQuery),
            StoreError::Io(std::io::Error::other("x")),
        ]
    }

    #[test]
    fn every_error_says_what_to_do_next() {
        // "name: what happened, then what to do" and a verb of the next step.
        const STEPS: [&str; 20] = [
            "delete the variable",
            "run `serafd",
            "try again",
            "start again",
            "start serafd again",
            "restore",
            "upgrade",
            "type ",
            "choose",
            "check ",
            "stop serafd",
            "see `serafd",
            "delete it",
            "use at most",
            "Choose ",
            "Enter a",
            "Remove ",
            "Give ",
            "or smaller",
            "Delete identities",
        ];
        for err in every_error() {
            let text = err.to_string();
            assert!(
                STEPS.iter().any(|s| text.contains(s)),
                "no next step in: {text}"
            );
        }
    }
}
