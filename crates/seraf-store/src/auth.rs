//! Operator accounts for the admin UI (ADR 0020): the SQLite-backed implementation of
//! `seraf-auth`'s `UserStore`, `AuditSink` and `AuditReader`.
//!
//! # Credentials at rest
//!
//! Password hashes (temporary ones included) and TOTP keys are encrypted with ADR 0015's
//! value format under the master key. The context of every blob is
//!
//! `lp8("operator-credential") | user id (u64) | lp8(username) | lp8(role) | lp8(field)`
//!
//! where `field` is `password`, `temp-password` (the hash held while the account is in
//! `pending_setup`) or `totp`. Editing the id, the username or the role of a row, moving a
//! blob to another row, or flipping an account into or out of `pending_setup` therefore
//! makes the blob fail to decrypt. Deleting a user and restoring an older copy of the
//! database stay possible, as ADR 0015 accepts.
//!
//! Recovery codes are stored as 32-byte keyed hashes next to a `user_id` column. The key is
//! a subkey of the master key (`MasterKey::derive_key` with the info string
//! `seraf/ui-recovery-code`) and the hash is `seraf-auth`'s `recovery::keyed_hash` over
//! `0x01 | user id (u64) | code`. Someone who can write the volume but does not hold the
//! master key cannot plant a code that matches. Hashes are matched in constant time. They
//! cannot be re-keyed, so a master-key rotation must delete them and have the users
//! issued new codes (ADR 0015, amendment 2026-12-16).
//!
//! # Transactions
//!
//! Every state change runs in one `BEGIN IMMEDIATE` transaction that also writes the audit
//! entry. A failed check (epoch, state, expiry, step) rolls everything back. The
//! compare-and-set operations that return a flag (`consume_temp_password`,
//! `accept_totp_step`) are single `UPDATE ... WHERE` statements checked by rows affected.
//!
//! While the store is sealed (or uninitialized) every `UserStore` method returns
//! [`StorageError::Sealed`]. The audit sink and reader work regardless, like
//! [`Store::audit_events`].

use std::str::FromStr;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use secrecy::ExposeSecret;
use seraf_auth::audit::{AuditEntry, AuditOutcome as AuthOutcome, AuditRecord};
use seraf_auth::consts::LABEL_RECOVERY;
use seraf_auth::password::PasswordHash;
use seraf_auth::recovery::{self, RecoveryCodeHash, RecoveryCodes};
use seraf_auth::store::{AuditReader, AuditSink, StorageError, UserStore};
use seraf_auth::totp::TotpSecret;
use seraf_auth::types::{
    CredentialUpdate, Credentials, NewUser, Role, TempCredential, TotpUpdate, User, UserId,
    UserState, Username,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{MasterKey, open_value, seal_value};
use crate::error::StoreError;
use crate::store::Store;

const CONTEXT_LABEL: &[u8] = b"operator-credential";
const FIELD_PASSWORD: &str = "password";
const FIELD_TEMP_PASSWORD: &str = "temp-password";
pub(crate) const FIELD_TOTP: &str = "totp";

impl From<StoreError> for StorageError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Sealed | StoreError::NotInitialized => Self::Sealed,
            StoreError::Integrity
            | StoreError::UnsupportedFormat(_)
            | StoreError::UnknownMasterKey(_) => {
                Self::Backend("stored credentials failed their integrity check".to_owned())
            }
            StoreError::DatabaseLocked => Self::Backend("the database is locked".to_owned()),
            StoreError::File(problem) => Self::Backend(problem.to_string()),
            _ => Self::Backend("database error".to_owned()),
        }
    }
}

fn db(e: &rusqlite::Error) -> StorageError {
    match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            StorageError::Backend("the database is locked".to_owned())
        }
        _ => StorageError::Backend("database error".to_owned()),
    }
}

fn corrupt() -> StorageError {
    StorageError::Backend("stored account is malformed".to_owned())
}

/// The context of an encrypted credential. See the module docs.
pub(crate) fn credential_context(
    id: UserId,
    username: &Username,
    role: Role,
    field: &str,
) -> Result<Vec<u8>, StorageError> {
    context_for_role_name(id, username, role.as_str(), field)
}

/// [`credential_context`] for a role given by its stored name. The conversion of ADR 0025
/// needs it for `editor` and `viewer`, which no longer exist as [`Role`] values but are
/// still the names the blobs of an older database were sealed under.
pub(crate) fn context_for_role_name(
    id: UserId,
    username: &Username,
    role: &str,
    field: &str,
) -> Result<Vec<u8>, StorageError> {
    fn put(out: &mut Vec<u8>, x: &[u8]) -> Result<(), StorageError> {
        out.push(u8::try_from(x.len()).map_err(|_| corrupt())?);
        out.extend_from_slice(x);
        Ok(())
    }
    let id = u64::try_from(id.0).map_err(|_| corrupt())?;
    let mut out = Vec::with_capacity(64);
    put(&mut out, CONTEXT_LABEL)?;
    out.extend_from_slice(&id.to_be_bytes());
    put(&mut out, username.as_str().as_bytes())?;
    put(&mut out, role.as_bytes())?;
    put(&mut out, field.as_bytes())?;
    Ok(out)
}

fn state_str(s: UserState) -> &'static str {
    s.as_str()
}

pub(crate) fn parse_state(s: &str) -> Result<UserState, StorageError> {
    [
        UserState::PendingSetup,
        UserState::RecoveryCodesPending,
        UserState::Active,
    ]
    .into_iter()
    .find(|st| st.as_str() == s)
    .ok_or_else(corrupt)
}

/// The password field a hash is stored under in `state`.
pub(crate) const fn password_field(state: UserState) -> &'static str {
    match state {
        UserState::PendingSetup => FIELD_TEMP_PASSWORD,
        UserState::RecoveryCodesPending | UserState::Active => FIELD_PASSWORD,
    }
}

fn next_epoch(epoch: u32) -> Result<u32, StorageError> {
    epoch
        .checked_add(1)
        .ok_or_else(|| StorageError::Backend("the account epoch is exhausted".to_owned()))
}

fn step_to_i64(step: u64) -> Result<i64, StorageError> {
    i64::try_from(step).map_err(|_| StorageError::Backend("TOTP step out of range".to_owned()))
}

/// A row of `operator_users`, secrets still encrypted.
struct Row {
    user: User,
    password_blob: Vec<u8>,
    totp_blob: Option<Vec<u8>>,
    totp_last_step: Option<u64>,
}

const COLUMNS: &str = "id, username, role, state, disabled, auth_epoch, temp_expires_at, \
    temp_used_at, created_at, last_login_at, password_blob, totp_blob, totp_last_step";

fn row_of(r: &rusqlite::Row<'_>) -> Result<Row, StorageError> {
    let get = |e: rusqlite::Error| db(&e);
    let username: String = r.get(1).map_err(get)?;
    let role: String = r.get(2).map_err(get)?;
    let state: String = r.get(3).map_err(get)?;
    let epoch: i64 = r.get(5).map_err(get)?;
    let step: Option<i64> = r.get(12).map_err(get)?;
    Ok(Row {
        user: User {
            id: UserId(r.get(0).map_err(get)?),
            username: Username::parse(&username).map_err(|_| corrupt())?,
            role: Role::from_str(&role).map_err(|_| corrupt())?,
            state: parse_state(&state)?,
            disabled: r.get::<_, i64>(4).map_err(get)? != 0,
            auth_epoch: u32::try_from(epoch).map_err(|_| corrupt())?,
            temp_expires_at: r.get(6).map_err(get)?,
            temp_used_at: r.get(7).map_err(get)?,
            created_at: r.get(8).map_err(get)?,
            last_login_at: r.get(9).map_err(get)?,
        },
        password_blob: r.get(10).map_err(get)?,
        totp_blob: r.get(11).map_err(get)?,
        totp_last_step: step
            .map(|s| u64::try_from(s).map_err(|_| corrupt()))
            .transpose()?,
    })
}

fn load(conn: &Connection, id: UserId) -> Result<Option<Row>, StorageError> {
    let sql = format!("SELECT {COLUMNS} FROM operator_users WHERE id = ?1");
    let mut stmt = conn.prepare_cached(&sql).map_err(|e| db(&e))?;
    let mut rows = stmt.query([id.0]).map_err(|e| db(&e))?;
    rows.next().map_err(|e| db(&e))?.map(row_of).transpose()
}

fn load_required(conn: &Connection, id: UserId) -> Result<Row, StorageError> {
    load(conn, id)?.ok_or(StorageError::NotFound)
}

fn check_epoch(row: &Row, epoch: u32) -> Result<(), StorageError> {
    if row.user.auth_epoch == epoch {
        Ok(())
    } else {
        Err(StorageError::Conflict)
    }
}

fn seal(
    mk: &MasterKey,
    user: &User,
    role: Role,
    field: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, StorageError> {
    let ctx = credential_context(user.id, &user.username, role, field)?;
    Ok(seal_value(mk, &ctx, plaintext)?)
}

fn open(
    mk: &MasterKey,
    user: &User,
    field: &str,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    let ctx = credential_context(user.id, &user.username, user.role, field)?;
    Ok(open_value(mk, &ctx, blob)?)
}

fn open_totp(mk: &MasterKey, user: &User, blob: &[u8]) -> Result<TotpSecret, StorageError> {
    let bytes = open(mk, user, FIELD_TOTP, blob)?;
    TotpSecret::from_slice(&bytes).ok_or_else(corrupt)
}

fn open_password(mk: &MasterKey, row: &Row) -> Result<PasswordHash, StorageError> {
    let bytes = open(
        mk,
        &row.user,
        password_field(row.user.state),
        &row.password_blob,
    )?;
    let text = std::str::from_utf8(&bytes).map_err(|_| corrupt())?;
    PasswordHash::parse(text).map_err(|_| corrupt())
}

/// Writes the audit entry of a change, inside its transaction. Uses the record's own time.
fn write_audit(conn: &Connection, r: &AuditRecord) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO audit_log (created_at, actor, action, outcome, detail) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            r.at,
            r.actor.to_string(),
            r.action,
            r.outcome.as_str(),
            r.detail
        ],
    )
    .map_err(|e| db(&e))?;
    Ok(())
}

/// The keyed hash of a canonical code under the master key's recovery-code subkey.
fn code_hash(
    mk: &MasterKey,
    id: UserId,
    canonical: &str,
) -> Result<RecoveryCodeHash, StorageError> {
    let key = mk.derive_key(LABEL_RECOVERY)?;
    Ok(recovery::keyed_hash(key.expose_secret(), id, canonical))
}

fn insert_codes(
    tx: &Transaction<'_>,
    mk: &MasterKey,
    id: UserId,
    codes: &RecoveryCodes,
) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM operator_recovery_codes WHERE user_id = ?1",
        [id.0],
    )
    .map_err(|e| db(&e))?;
    let mut stmt = tx
        .prepare_cached("INSERT INTO operator_recovery_codes (user_id, code_hash) VALUES (?1, ?2)")
        .map_err(|e| db(&e))?;
    for c in codes.canonical() {
        let h = code_hash(mk, id, c)?;
        stmt.execute(params![id.0, h.0.as_slice()])
            .map_err(|e| db(&e))?;
    }
    Ok(())
}

fn codes_of(conn: &Connection, id: UserId) -> Result<Vec<RecoveryCodeHash>, StorageError> {
    let mut stmt = conn
        .prepare_cached("SELECT code_hash FROM operator_recovery_codes WHERE user_id = ?1")
        .map_err(|e| db(&e))?;
    let rows = stmt
        .query_map([id.0], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| db(&e))?;
    let mut out = Vec::new();
    for blob in rows {
        let blob = blob.map_err(|e| db(&e))?;
        let hash: [u8; 32] = blob.as_slice().try_into().map_err(|_| corrupt())?;
        out.push(RecoveryCodeHash(hash));
    }
    Ok(out)
}

/// Whether any of `codes` matches, looking at every one (no early exit).
fn find_code(codes: &[RecoveryCodeHash], wanted: &RecoveryCodeHash) -> Option<RecoveryCodeHash> {
    let mut found = None;
    for c in codes {
        if bool::from(c.0.ct_eq(&wanted.0)) {
            found = Some(*c);
        }
    }
    found
}

fn codes_count(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(u8::MAX)
}

/// The SQLite-backed operator account store.
///
/// Implements [`UserStore`], [`AuditSink`] and [`AuditReader`] over a [`Store`].
pub struct AuthStore {
    store: Arc<Store>,
}

impl std::fmt::Debug for AuthStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthStore(..)")
    }
}

impl AuthStore {
    /// Wraps `store`. The accounts live in the store's database.
    #[must_use]
    pub const fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    /// Runs a read with the store unsealed.
    fn read<T>(
        &self,
        f: impl FnOnce(&MasterKey, &Connection) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        self.store.with_unsealed_as(|mk, conn| f(mk, conn))
    }

    /// Runs `f` in one `BEGIN IMMEDIATE` transaction with the store unsealed. Any error
    /// rolls back.
    fn write<T>(
        &self,
        f: impl FnOnce(&MasterKey, &Transaction<'_>) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        self.store.with_unsealed_as(|mk, conn| {
            self.store.open_files.check()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| db(&e))?;
            let v = f(mk, &tx)?;
            tx.commit().map_err(|e| db(&e))?;
            Ok(v)
        })
    }
}

impl UserStore for AuthStore {
    fn create(&self, user: &NewUser, audit: &AuditRecord) -> Result<UserId, StorageError> {
        self.write(|mk, tx| {
            let taken: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM operator_users WHERE username = ?1",
                    [user.username.as_str()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| db(&e))?;
            if taken.is_some() {
                return Err(StorageError::Conflict);
            }
            // The id is assigned first: the encryption context contains it.
            tx.execute(
                "INSERT INTO operator_users (username, role, state, disabled, auth_epoch, \
                 temp_expires_at, created_at, password_blob) \
                 VALUES (?1, ?2, 'pending_setup', 0, 0, ?3, ?4, x'')",
                params![
                    user.username.as_str(),
                    user.role.as_str(),
                    user.temp.expires_at,
                    user.created_at
                ],
            )
            .map_err(|e| db(&e))?;
            let id = UserId(tx.last_insert_rowid());
            let ctx = credential_context(
                id,
                &user.username,
                user.role,
                password_field(UserState::PendingSetup),
            )?;
            let blob = seal_value(mk, &ctx, user.temp.hash.as_str().as_bytes())?;
            tx.execute(
                "UPDATE operator_users SET password_blob = ?1 WHERE id = ?2",
                params![blob, id.0],
            )
            .map_err(|e| db(&e))?;
            write_audit(tx, audit)?;
            Ok(id)
        })
    }

    fn get(&self, id: UserId) -> Result<Option<User>, StorageError> {
        self.read(|_, conn| Ok(load(conn, id)?.map(|r| r.user)))
    }

    fn find(&self, name: &Username) -> Result<Option<User>, StorageError> {
        self.read(|_, conn| {
            let id: Option<i64> = conn
                .query_row(
                    "SELECT id FROM operator_users WHERE username = ?1",
                    [name.as_str()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| db(&e))?;
            match id {
                Some(id) => Ok(load(conn, UserId(id))?.map(|r| r.user)),
                None => Ok(None),
            }
        })
    }

    fn list(&self) -> Result<Vec<User>, StorageError> {
        self.read(|_, conn| {
            let sql = format!("SELECT {COLUMNS} FROM operator_users ORDER BY id");
            let mut stmt = conn.prepare_cached(&sql).map_err(|e| db(&e))?;
            let mut rows = stmt.query([]).map_err(|e| db(&e))?;
            let mut out = Vec::new();
            while let Some(r) = rows.next().map_err(|e| db(&e))? {
                out.push(row_of(r)?.user);
            }
            Ok(out)
        })
    }

    fn credentials(&self, id: UserId) -> Result<Option<Credentials>, StorageError> {
        self.read(|mk, conn| {
            let Some(row) = load(conn, id)? else {
                return Ok(None);
            };
            let password_hash = open_password(mk, &row)?;
            let totp = row
                .totp_blob
                .as_deref()
                .map(|b| open_totp(mk, &row.user, b))
                .transpose()?;
            Ok(Some(Credentials {
                password_hash,
                totp,
                totp_last_step: row.totp_last_step,
            }))
        })
    }

    fn consume_temp_password(
        &self,
        id: UserId,
        now: i64,
        audit: &AuditRecord,
    ) -> Result<bool, StorageError> {
        self.write(|_, tx| {
            let n = tx
                .execute(
                    "UPDATE operator_users SET temp_used_at = ?1 \
                     WHERE id = ?2 AND state = 'pending_setup' \
                     AND temp_used_at IS NULL AND temp_expires_at > ?1",
                    params![now, id.0],
                )
                .map_err(|e| db(&e))?;
            if n == 1 {
                write_audit(tx, audit)?;
                return Ok(true);
            }
            load_required(tx, id)?;
            Ok(false)
        })
    }

    fn accept_totp_step(&self, id: UserId, step: u64) -> Result<bool, StorageError> {
        let step = step_to_i64(step)?;
        self.write(|_, tx| {
            let n = tx
                .execute(
                    "UPDATE operator_users SET totp_last_step = ?1 \
                     WHERE id = ?2 AND (totp_last_step IS NULL OR totp_last_step < ?1)",
                    params![step, id.0],
                )
                .map_err(|e| db(&e))?;
            if n == 1 {
                return Ok(true);
            }
            load_required(tx, id)?;
            Ok(false)
        })
    }

    fn complete_setup(
        &self,
        id: UserId,
        epoch: u32,
        u: &CredentialUpdate<'_>,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        self.write(|mk, tx| {
            let row = load_required(tx, id)?;
            check_epoch(&row, epoch)?;
            if row.user.state != UserState::PendingSetup {
                return Err(StorageError::Conflict);
            }
            let new_epoch = next_epoch(epoch)?;
            let password = seal(
                mk,
                &row.user,
                row.user.role,
                FIELD_PASSWORD,
                u.password_hash.as_str().as_bytes(),
            )?;
            let totp = seal(
                mk,
                &row.user,
                row.user.role,
                FIELD_TOTP,
                u.totp_secret.expose(),
            )?;
            let n = tx
                .execute(
                    "UPDATE operator_users SET password_blob = ?1, totp_blob = ?2, \
                     totp_last_step = ?3, state = 'recovery_codes_pending', \
                     temp_expires_at = NULL, temp_used_at = NULL, auth_epoch = ?4 \
                     WHERE id = ?5 AND auth_epoch = ?6 AND state = 'pending_setup'",
                    params![
                        password,
                        totp,
                        step_to_i64(u.totp_step)?,
                        new_epoch,
                        id.0,
                        epoch
                    ],
                )
                .map_err(|e| db(&e))?;
            if n != 1 {
                return Err(StorageError::Conflict);
            }
            insert_codes(tx, mk, id, u.recovery_codes)?;
            write_audit(tx, audit)?;
            Ok(new_epoch)
        })
    }

    fn replace_totp(
        &self,
        id: UserId,
        epoch: u32,
        u: &TotpUpdate<'_>,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        self.write(|mk, tx| {
            let row = load_required(tx, id)?;
            check_epoch(&row, epoch)?;
            if row.user.state != UserState::Active {
                return Err(StorageError::Conflict);
            }
            let new_epoch = next_epoch(epoch)?;
            let last = row
                .totp_last_step
                .map_or(u.totp_step, |l| l.max(u.totp_step));
            let totp = seal(
                mk,
                &row.user,
                row.user.role,
                FIELD_TOTP,
                u.totp_secret.expose(),
            )?;
            let n = tx
                .execute(
                    "UPDATE operator_users SET totp_blob = ?1, totp_last_step = ?2, \
                     state = 'recovery_codes_pending', auth_epoch = ?3 \
                     WHERE id = ?4 AND auth_epoch = ?5 AND state = 'active'",
                    params![totp, step_to_i64(last)?, new_epoch, id.0, epoch],
                )
                .map_err(|e| db(&e))?;
            if n != 1 {
                return Err(StorageError::Conflict);
            }
            insert_codes(tx, mk, id, u.recovery_codes)?;
            write_audit(tx, audit)?;
            Ok(new_epoch)
        })
    }

    fn set_password(
        &self,
        id: UserId,
        epoch: u32,
        hash: &PasswordHash,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        self.write(|mk, tx| {
            let row = load_required(tx, id)?;
            check_epoch(&row, epoch)?;
            let new_epoch = next_epoch(epoch)?;
            let blob = seal(
                mk,
                &row.user,
                row.user.role,
                password_field(row.user.state),
                hash.as_str().as_bytes(),
            )?;
            let n = tx
                .execute(
                    "UPDATE operator_users SET password_blob = ?1, auth_epoch = ?2 \
                     WHERE id = ?3 AND auth_epoch = ?4",
                    params![blob, new_epoch, id.0, epoch],
                )
                .map_err(|e| db(&e))?;
            if n != 1 {
                return Err(StorageError::Conflict);
            }
            write_audit(tx, audit)?;
            Ok(new_epoch)
        })
    }

    fn rehash_password(
        &self,
        id: UserId,
        epoch: u32,
        hash: &PasswordHash,
    ) -> Result<(), StorageError> {
        self.write(|mk, tx| {
            let row = load_required(tx, id)?;
            check_epoch(&row, epoch)?;
            let blob = seal(
                mk,
                &row.user,
                row.user.role,
                password_field(row.user.state),
                hash.as_str().as_bytes(),
            )?;
            let n = tx
                .execute(
                    "UPDATE operator_users SET password_blob = ?1 \
                     WHERE id = ?2 AND auth_epoch = ?3",
                    params![blob, id.0, epoch],
                )
                .map_err(|e| db(&e))?;
            if n != 1 {
                return Err(StorageError::Conflict);
            }
            Ok(())
        })
    }

    fn mark_active(&self, id: UserId, epoch: u32, audit: &AuditRecord) -> Result<(), StorageError> {
        self.write(|_, tx| {
            let row = load_required(tx, id)?;
            check_epoch(&row, epoch)?;
            if row.user.state != UserState::RecoveryCodesPending {
                return Err(StorageError::Conflict);
            }
            let n = tx
                .execute(
                    "UPDATE operator_users SET state = ?1 \
                     WHERE id = ?2 AND auth_epoch = ?3 AND state = 'recovery_codes_pending'",
                    params![state_str(UserState::Active), id.0, epoch],
                )
                .map_err(|e| db(&e))?;
            if n != 1 {
                return Err(StorageError::Conflict);
            }
            write_audit(tx, audit)
        })
    }

    fn replace_recovery_codes(
        &self,
        id: UserId,
        epoch: u32,
        codes: &RecoveryCodes,
        audit: &AuditRecord,
    ) -> Result<(), StorageError> {
        self.write(|mk, tx| {
            let row = load_required(tx, id)?;
            check_epoch(&row, epoch)?;
            if row.user.state == UserState::PendingSetup {
                return Err(StorageError::Conflict);
            }
            insert_codes(tx, mk, id, codes)?;
            write_audit(tx, audit)
        })
    }

    fn has_recovery_code(
        &self,
        id: UserId,
        code: &Zeroizing<String>,
    ) -> Result<bool, StorageError> {
        self.read(|mk, conn| {
            let wanted = code_hash(mk, id, code)?;
            Ok(find_code(&codes_of(conn, id)?, &wanted).is_some())
        })
    }

    fn consume_recovery_code(
        &self,
        id: UserId,
        code: &Zeroizing<String>,
        audit: &AuditRecord,
    ) -> Result<Option<u8>, StorageError> {
        self.write(|mk, tx| {
            load_required(tx, id)?;
            let wanted = code_hash(mk, id, code)?;
            let codes = codes_of(tx, id)?;
            let Some(hit) = find_code(&codes, &wanted) else {
                return Ok(None);
            };
            let n = tx
                .execute(
                    "DELETE FROM operator_recovery_codes WHERE user_id = ?1 AND code_hash = ?2",
                    params![id.0, hit.0.as_slice()],
                )
                .map_err(|e| db(&e))?;
            if n != 1 {
                // Gone since it was read: someone else used it.
                return Ok(None);
            }
            write_audit(tx, audit)?;
            Ok(Some(codes_count(codes.len().saturating_sub(1))))
        })
    }

    fn recovery_codes_left(&self, id: UserId) -> Result<u8, StorageError> {
        self.read(|_, conn| {
            load_required(conn, id)?;
            let n: i64 = conn
                .query_row(
                    "SELECT count(*) FROM operator_recovery_codes WHERE user_id = ?1",
                    [id.0],
                    |r| r.get(0),
                )
                .map_err(|e| db(&e))?;
            Ok(codes_count(usize::try_from(n).unwrap_or(usize::MAX)))
        })
    }

    fn record_login(&self, id: UserId, now: i64) -> Result<(), StorageError> {
        self.write(|_, tx| {
            let n = tx
                .execute(
                    "UPDATE operator_users SET last_login_at = ?1 WHERE id = ?2",
                    params![now, id.0],
                )
                .map_err(|e| db(&e))?;
            if n == 1 {
                Ok(())
            } else {
                Err(StorageError::NotFound)
            }
        })
    }

    fn reset(
        &self,
        id: UserId,
        temp: &TempCredential,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        self.write(|mk, tx| {
            let row = load_required(tx, id)?;
            let new_epoch = next_epoch(row.user.auth_epoch)?;
            let blob = seal(
                mk,
                &row.user,
                row.user.role,
                password_field(UserState::PendingSetup),
                temp.hash.as_str().as_bytes(),
            )?;
            tx.execute(
                "DELETE FROM operator_recovery_codes WHERE user_id = ?1",
                [id.0],
            )
            .map_err(|e| db(&e))?;
            // A reset also clears an account that is still waiting for its role conversion.
            tx.execute("DELETE FROM operator_role_merge WHERE user_id = ?1", [id.0])
                .map_err(|e| db(&e))?;
            tx.execute(
                "UPDATE operator_users SET password_blob = ?1, totp_blob = NULL, \
                 totp_last_step = NULL, state = 'pending_setup', temp_expires_at = ?2, \
                 temp_used_at = NULL, auth_epoch = ?3 WHERE id = ?4",
                params![blob, temp.expires_at, new_epoch, id.0],
            )
            .map_err(|e| db(&e))?;
            write_audit(tx, audit)?;
            Ok(new_epoch)
        })
    }

    fn set_role(&self, id: UserId, role: Role, audit: &AuditRecord) -> Result<u32, StorageError> {
        self.write(|mk, tx| {
            let row = load_required(tx, id)?;
            let new_epoch = next_epoch(row.user.auth_epoch)?;
            // Decrypt under the old context, encrypt under the new one, in this transaction.
            let field = password_field(row.user.state);
            let password = open(mk, &row.user, field, &row.password_blob)?;
            let password = seal(mk, &row.user, role, field, &password)?;
            let totp = row
                .totp_blob
                .as_deref()
                .map(|b| {
                    let key = open(mk, &row.user, FIELD_TOTP, b)?;
                    seal(mk, &row.user, role, FIELD_TOTP, &key)
                })
                .transpose()?;
            tx.execute(
                "UPDATE operator_users SET role = ?1, password_blob = ?2, totp_blob = ?3, \
                 auth_epoch = ?4 WHERE id = ?5",
                params![role.as_str(), password, totp, new_epoch, id.0],
            )
            .map_err(|e| db(&e))?;
            write_audit(tx, audit)?;
            Ok(new_epoch)
        })
    }

    fn set_disabled(
        &self,
        id: UserId,
        disabled: bool,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        self.write(|_, tx| {
            let row = load_required(tx, id)?;
            let new_epoch = next_epoch(row.user.auth_epoch)?;
            tx.execute(
                "UPDATE operator_users SET disabled = ?1, auth_epoch = ?2 WHERE id = ?3",
                params![i64::from(disabled), new_epoch, id.0],
            )
            .map_err(|e| db(&e))?;
            write_audit(tx, audit)?;
            Ok(new_epoch)
        })
    }

    fn remove(&self, id: UserId, audit: &AuditRecord) -> Result<bool, StorageError> {
        self.write(|_, tx| {
            // The recovery codes go with the row (ON DELETE CASCADE).
            let n = tx
                .execute("DELETE FROM operator_users WHERE id = ?1", [id.0])
                .map_err(|e| db(&e))?;
            if n == 0 {
                return Ok(false);
            }
            write_audit(tx, audit)?;
            Ok(true)
        })
    }
}

impl AuditSink for AuthStore {
    fn record(&self, r: &AuditRecord) {
        let result = self.store.with_conn_raw(|conn| write_audit(conn, r));
        if result.is_err() {
            tracing::warn!(action = r.action, "an audit entry could not be written");
        }
    }
}

impl AuditReader for AuthStore {
    /// Rows the store wrote itself with the outcome `error` are reported as denied.
    fn recent(&self, limit: u32) -> Result<Vec<AuditEntry>, StorageError> {
        let events = self.store.audit_events(limit).map_err(StorageError::from)?;
        Ok(events
            .into_iter()
            .map(|e| AuditEntry {
                id: e.id,
                at: e.created_at,
                actor: e.actor,
                action: e.action,
                outcome: match e.outcome {
                    crate::audit::AuditOutcome::Success => AuthOutcome::Success,
                    crate::audit::AuditOutcome::Denied => AuthOutcome::Denied,
                    crate::audit::AuditOutcome::Error => AuthOutcome::Error,
                },
                detail: e.detail,
            })
            .collect())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn error_outcomes_are_read_back_as_errors_not_denials() {
        use crate::audit::{AuditOutcome as Stored, record_as};
        let store = Arc::new(Store::open_in_memory().unwrap());
        store.with_conn_raw(|conn| {
            record_as(conn, "container", "x.fail", Stored::Error, "d").unwrap();
            record_as(conn, "container", "x.deny", Stored::Denied, "d").unwrap();
        });
        let rows = AuthStore::new(store).recent(2).unwrap();
        assert_eq!(rows[0].action, "x.deny");
        assert_eq!(rows[0].outcome, AuthOutcome::Denied);
        assert_eq!(rows[1].action, "x.fail");
        assert_eq!(rows[1].outcome, AuthOutcome::Error);
    }

    #[test]
    fn credential_context_bytes_are_exact() {
        let name = Username::parse("alice").unwrap();
        // The bytes version 4 wrote for an editor: the conversion of ADR 0025 must keep
        // producing them for the old role names.
        let ctx =
            context_for_role_name(UserId(0x0102_0304_0506_0708), &name, "editor", "totp").unwrap();
        let mut expected = vec![19];
        expected.extend_from_slice(b"operator-credential");
        expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        expected.push(5);
        expected.extend_from_slice(b"alice");
        expected.push(6);
        expected.extend_from_slice(b"editor");
        expected.push(4);
        expected.extend_from_slice(b"totp");
        assert_eq!(ctx, expected);
    }

    #[test]
    fn the_context_of_a_role_is_its_stored_name() {
        let name = Username::parse("alice").unwrap();
        for role in Role::ALL {
            assert_eq!(
                credential_context(UserId(7), &name, role, "password").unwrap(),
                context_for_role_name(UserId(7), &name, role.as_str(), "password").unwrap()
            );
        }
        let ctx =
            credential_context(UserId(0x0102_0304_0506_0708), &name, Role::User, "totp").unwrap();
        let mut expected = vec![19];
        expected.extend_from_slice(b"operator-credential");
        expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        expected.push(5);
        expected.extend_from_slice(b"alice");
        expected.push(4);
        expected.extend_from_slice(b"user");
        expected.push(4);
        expected.extend_from_slice(b"totp");
        assert_eq!(ctx, expected);
    }

    #[test]
    fn every_field_of_the_context_matters() {
        let a = Username::parse("alice").unwrap();
        let b = Username::parse("alicf").unwrap();
        let base = credential_context(UserId(1), &a, Role::Admin, FIELD_PASSWORD).unwrap();
        for other in [
            credential_context(UserId(2), &a, Role::Admin, FIELD_PASSWORD).unwrap(),
            credential_context(UserId(1), &b, Role::Admin, FIELD_PASSWORD).unwrap(),
            credential_context(UserId(1), &a, Role::User, FIELD_PASSWORD).unwrap(),
            credential_context(UserId(1), &a, Role::Admin, FIELD_TOTP).unwrap(),
            credential_context(UserId(1), &a, Role::Admin, FIELD_TEMP_PASSWORD).unwrap(),
        ] {
            assert_ne!(base, other);
        }
        assert!(credential_context(UserId(-1), &a, Role::Admin, "x").is_err());
    }
}
