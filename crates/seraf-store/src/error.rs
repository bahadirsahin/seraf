//! The store's error type.
//!
//! Messages are hand-written and never contain values, passphrases or key
//! material. Each one says what happened and what to do next (ADR 0019): the
//! catalogue test in `serafd` checks that every variant has a next step.

use rusqlite::ErrorCode;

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

#[cfg(test)]
mod tests {
    use super::*;

    /// Every variant, built with an exhaustive match so that a new one cannot be forgotten.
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
            | StoreError::UnsupportedFormat(_)
            | StoreError::UnknownMasterKey(_)
            | StoreError::CannotUnsecure
            | StoreError::VariableNotFound
            | StoreError::SchemaTooNew { .. }
            | StoreError::SchemaMismatch
            | StoreError::NotASerafDatabase
            | StoreError::DatabaseLocked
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
            StoreError::UnsupportedFormat(9),
            StoreError::UnknownMasterKey(2),
            StoreError::CannotUnsecure,
            StoreError::VariableNotFound,
            StoreError::SchemaTooNew {
                found: 9,
                supported: 1,
            },
            StoreError::SchemaMismatch,
            StoreError::NotASerafDatabase,
            StoreError::DatabaseLocked,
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
        const STEPS: [&str; 12] = [
            "run `serafd",
            "try again",
            "start again",
            "restore",
            "upgrade",
            "type ",
            "choose",
            "check ",
            "stop serafd",
            "see `serafd",
            "delete it",
            "use at most",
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
