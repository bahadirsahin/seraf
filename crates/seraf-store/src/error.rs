//! The store's error type.
//!
//! Messages are hand-written and never contain values, passphrases or key
//! material.

use rusqlite::ErrorCode;

use crate::passphrase::PassphraseError;
use crate::recovery::RecoveryKeyError;

/// Everything that can go wrong in the store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The store is sealed; unseal it first.
    #[error("the store is sealed")]
    Sealed,
    /// The store has no keystore yet; initialize it first.
    #[error("the store is not initialized")]
    NotInitialized,
    /// The store already has a keystore.
    #[error("the store is already initialized")]
    AlreadyInitialized,
    /// The store is already unsealed.
    #[error("the store is already unsealed")]
    AlreadyUnsealed,
    /// The passphrase does not match the keystore.
    #[error("wrong passphrase")]
    WrongPassphrase,
    /// The passphrase is not acceptable.
    #[error("invalid passphrase: {0}")]
    Passphrase(#[from] PassphraseError),
    /// The recovery key does not match the store's.
    #[error("wrong recovery key")]
    WrongRecoveryKey,
    /// The store has no recovery key.
    #[error("the store has no recovery key")]
    NoRecoveryKey,
    /// The recovery key text is not acceptable.
    #[error("invalid recovery key: {0}")]
    RecoveryKey(#[from] RecoveryKeyError),
    /// The keystore row is malformed or was tampered with.
    #[error("the keystore is corrupt or was tampered with")]
    KeystoreCorrupt,
    /// A stored value failed authentication or is malformed.
    #[error("stored data failed its integrity check")]
    Integrity,
    /// A stored blob has a format version this build does not know.
    #[error("unsupported stored format version {0}")]
    UnsupportedFormat(u8),
    /// A stored blob was written under a master key this store does not have.
    #[error("unknown master key id {0}")]
    UnknownMasterKey(u32),
    /// A secured variable cannot be made plain again.
    #[error("a secured variable cannot be unsecured")]
    CannotUnsecure,
    /// The database was written by a newer version of Seraf.
    #[error(
        "the database schema (version {found}) is newer than this build supports (version {supported})"
    )]
    SchemaTooNew {
        /// `user_version` found in the database.
        found: i64,
        /// Number of migrations this build knows.
        supported: usize,
    },
    /// The database schema differs from what this version's migrations create.
    #[error("database schema does not match this version of serafd")]
    SchemaMismatch,
    /// The file is not a Seraf database.
    #[error("the file is not a Seraf database")]
    NotASerafDatabase,
    /// Another process holds the database.
    #[error("the database is locked by another process")]
    DatabaseLocked,
    /// The operating system could not provide random bytes.
    #[error("the operating system could not provide random bytes")]
    Random,
    /// Not enough memory for the key derivation.
    #[error("not enough memory for the key derivation")]
    KdfMemory,
    /// A SQLite error.
    #[error("database error: {0}")]
    Database(rusqlite::Error),
    /// A file system error.
    #[error("i/o error: {0}")]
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
