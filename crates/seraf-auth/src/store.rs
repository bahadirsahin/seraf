//! Storage traits. All methods are synchronous; callers run them on blocking threads.

use crate::audit::{AuditEntry, AuditRecord};
use crate::password::PasswordHash;
use zeroize::Zeroizing;

use crate::recovery::RecoveryCodes;
use crate::session::{Generation, Session, SessionId};
use crate::types::{
    CredentialUpdate, Credentials, NewUser, Role, TempCredential, TotpUpdate, User, UserId,
    Username,
};

/// A storage failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    /// The store is sealed.
    #[error("the store is sealed")]
    Sealed,
    /// No such row.
    #[error("not found")]
    NotFound,
    /// A compare-and-set failed, or the name is taken.
    #[error("conflict")]
    Conflict,
    /// Any other failure. The text never holds secrets.
    #[error("storage failure: {0}")]
    Backend(String),
}

/// Users, credentials and recovery codes.
///
/// Methods that change state take the audit record and write it in the same transaction.
/// `epoch` is the expected `auth_epoch`; a mismatch is `Conflict`.
///
/// # Credentials at rest (ADR 0015 and ADR 0020)
///
/// Implementations encrypt every password hash (temporary ones included) and every TOTP
/// key under a context that binds the user id, the username, the role and the field.
/// So a role change, and anything that moves a secret between rows, must fail to decrypt.
/// `create`, `reset`, `complete_setup`, `replace_totp`, `set_password` and
/// `rehash_password` encrypt the secrets they receive under that context.
pub trait UserStore: Send + Sync {
    /// Creates a user. `Conflict` if the name is taken.
    ///
    /// The id is assigned before the temporary password hash is encrypted (the context
    /// contains the id), and both happen in one transaction. Ids are never reused.
    fn create(&self, user: &NewUser, audit: &AuditRecord) -> Result<UserId, StorageError>;
    /// Loads a user by id.
    fn get(&self, id: UserId) -> Result<Option<User>, StorageError>;
    /// Loads a user by name.
    fn find(&self, name: &Username) -> Result<Option<User>, StorageError>;
    /// All users.
    fn list(&self) -> Result<Vec<User>, StorageError>;
    /// The stored secrets of a user.
    fn credentials(&self, id: UserId) -> Result<Option<Credentials>, StorageError>;
    /// Marks the temporary password used. Compare-and-set: false if used, expired or not pending.
    fn consume_temp_password(
        &self,
        id: UserId,
        now: i64,
        audit: &AuditRecord,
    ) -> Result<bool, StorageError>;
    /// Compare-and-set of the last accepted TOTP step: true only if `step` is greater.
    fn accept_totp_step(&self, id: UserId, step: u64) -> Result<bool, StorageError>;
    /// Saves password, TOTP key, step and codes at once; state becomes `RecoveryCodesPending`.
    /// Clears the temporary fields. Returns the new epoch.
    fn complete_setup(
        &self,
        id: UserId,
        epoch: u32,
        u: &CredentialUpdate<'_>,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError>;
    /// Replaces the TOTP key and the codes; state becomes `RecoveryCodesPending`;
    /// the last step becomes the larger of the old one and `u.totp_step`. Returns the new epoch.
    fn replace_totp(
        &self,
        id: UserId,
        epoch: u32,
        u: &TotpUpdate<'_>,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError>;
    /// Sets a new password. Returns the new epoch.
    fn set_password(
        &self,
        id: UserId,
        epoch: u32,
        hash: &PasswordHash,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError>;
    /// Replaces a hash made with older parameters. The epoch does not change.
    fn rehash_password(
        &self,
        id: UserId,
        epoch: u32,
        hash: &PasswordHash,
    ) -> Result<(), StorageError>;
    /// `RecoveryCodesPending` to `Active`.
    fn mark_active(&self, id: UserId, epoch: u32, audit: &AuditRecord) -> Result<(), StorageError>;
    /// Replaces all recovery codes.
    fn replace_recovery_codes(
        &self,
        id: UserId,
        epoch: u32,
        codes: &RecoveryCodes,
        audit: &AuditRecord,
    ) -> Result<(), StorageError>;
    /// Whether the code (canonical 16 characters) exists. The store hashes it with its own key. Read-only; false for an unknown user.
    fn has_recovery_code(&self, id: UserId, code: &Zeroizing<String>)
    -> Result<bool, StorageError>;
    /// Deletes a matching code. `Some(codes left)` if it existed.
    fn consume_recovery_code(
        &self,
        id: UserId,
        code: &Zeroizing<String>,
        audit: &AuditRecord,
    ) -> Result<Option<u8>, StorageError>;
    /// Number of unused codes.
    fn recovery_codes_left(&self, id: UserId) -> Result<u8, StorageError>;
    /// Records a successful sign-in.
    fn record_login(&self, id: UserId, now: i64) -> Result<(), StorageError>;
    /// Issues a new temporary password and deletes password, TOTP key and codes. Returns the new epoch.
    fn reset(
        &self,
        id: UserId,
        temp: &TempCredential,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError>;
    /// Changes the role. Returns the new epoch.
    ///
    /// The context of the encrypted credentials contains the role, so the implementation
    /// must re-encrypt the password hash and the TOTP key under the new context (user id,
    /// username, role, field) in the same transaction. Otherwise the user could not sign in.
    fn set_role(&self, id: UserId, role: Role, audit: &AuditRecord) -> Result<u32, StorageError>;
    /// Disables or enables. Returns the new epoch.
    fn set_disabled(
        &self,
        id: UserId,
        disabled: bool,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError>;
    /// Deletes a user. False if there was none.
    fn remove(&self, id: UserId, audit: &AuditRecord) -> Result<bool, StorageError>;
}

/// Sessions. Production keeps them in memory only.
///
/// Sessions are never written back as whole copies: changes go through [`Self::modify`],
/// which runs under the store's lock, so concurrent requests cannot undo each other.
pub trait SessionStore: Send + Sync {
    /// The revocation counters that apply to `user` (see [`Generation`]).
    fn generation(&self, user: UserId) -> Result<Generation, StorageError>;
    /// Whether nothing was revoked for `user` (or store-wide) since `expected` was read.
    /// A sign-in checks this before it spends a one-time credential.
    fn generation_ok(&self, user: UserId, expected: &Generation) -> Result<bool, StorageError>;
    /// Adds a session, enforcing the per-user and global caps. `Conflict` if the
    /// generation is no longer `expected`: sessions were revoked since the request began.
    fn insert(&self, s: Session, expected: &Generation) -> Result<(), StorageError>;
    /// Atomically replaces `old` by `new`. `Conflict` if `old` is gone.
    fn replace(&self, old: &SessionId, new: Session) -> Result<(), StorageError>;
    /// Atomically deletes every session of `new.user` and adds `new`.
    /// `Conflict` if `old` is gone.
    fn replace_user(&self, old: &SessionId, new: Session) -> Result<(), StorageError>;
    /// Loads a session.
    fn get(&self, id: &SessionId) -> Result<Option<Session>, StorageError>;
    /// Runs `f` on the stored session under the lock. False if it is gone.
    fn modify(&self, id: &SessionId, f: &mut dyn FnMut(&mut Session))
    -> Result<bool, StorageError>;
    /// Deletes a session.
    fn remove(&self, id: &SessionId) -> Result<Option<Session>, StorageError>;
    /// Deletes a user's sessions except `keep`.
    fn remove_user(&self, user: UserId, keep: Option<&SessionId>) -> Result<usize, StorageError>;
    /// Deletes every session.
    fn remove_all(&self) -> Result<usize, StorageError>;
    /// A user's sessions.
    fn list_user(&self, user: UserId) -> Result<Vec<Session>, StorageError>;
    /// Deletes sessions past their absolute or idle limit.
    fn remove_expired(&self, now: i64) -> Result<usize, StorageError>;
}

/// Writes audit entries that do not belong to a storage transaction.
pub trait AuditSink: Send + Sync {
    /// Best effort; never fails the caller.
    fn record(&self, r: &AuditRecord);
}

/// Reads the audit log.
pub trait AuditReader: Send + Sync {
    /// The newest entries first.
    fn recent(&self, limit: u32) -> Result<Vec<AuditEntry>, StorageError>;
}
