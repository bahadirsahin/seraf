//! The store: seal state and the key lifecycle (initialize, unseal, seal, change passphrase).

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use rusqlite::{Connection, TransactionBehavior};
use seraf_core::IdentityId;

use crate::access::{AccessState, CaKey, CaRecord};

use crate::audit::{self, AuditEvent, AuditOutcome, action};
use crate::crypto::{
    MasterKey, random, unwrap_master_key, unwrap_master_key_for_recovery, wrap_master_key,
    wrap_master_key_for_recovery,
};
use crate::db;
use crate::error::StoreError;
use crate::kdf::{KdfParams, Kek, SALT_LEN, derive_kek, derive_recovery_kek};
use crate::keystore::{KeystoreRecord, RecoveryRecord, now};
use crate::passphrase::Passphrase;
use crate::recovery::{RecoveryKey, RecoveryKeyId};

/// The master key id of a new keystore.
const INITIAL_MASTER_KEY_ID: u32 = 1;

/// Whether the store can currently decrypt data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealState {
    /// No keystore exists yet.
    Uninitialized,
    /// A keystore exists but the master key is not in memory.
    Sealed,
    /// The master key is in memory.
    Unsealed,
}

impl fmt::Display for SealState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Uninitialized => "uninitialized",
            Self::Sealed => "sealed",
            Self::Unsealed => "unsealed",
        })
    }
}

/// What [`Store::recover`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// The store was sealed; it is now unsealed with the new passphrase.
    Unsealed,
    /// The store was unsealed; only the passphrase was replaced.
    PassphraseReplaced,
}

/// The result of [`Store::rotate_recovery_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryRotation {
    /// The id of the replaced key, if there was a readable one.
    pub previous: Option<RecoveryKeyId>,
    /// The id of the new key.
    pub current: RecoveryKeyId,
}

/// Whether the store has a recovery key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryStatus {
    /// No recovery key (or no keystore).
    Missing,
    /// A recovery key with this id.
    Present(RecoveryKeyId),
}

enum KeyState {
    Uninitialized,
    Sealed,
    Unsealed(MasterKey),
}

impl KeyState {
    fn seal_state(&self) -> SealState {
        match self {
            Self::Uninitialized => SealState::Uninitialized,
            Self::Sealed => SealState::Sealed,
            Self::Unsealed(_) => SealState::Unsealed,
        }
    }
}

/// The encrypted store.
///
/// Lock order is always `kdf_gate`, then `keys`, then `conn`. The four
/// lifecycle operations take `kdf_gate` first, so only one Argon2 run happens
/// at a time. Data operations hold the `keys` read guard for their whole
/// duration and never copy the master key out.
pub struct Store {
    conn: Mutex<Connection>,
    keys: RwLock<KeyState>,
    kdf_gate: Mutex<()>,
    /// The verified access data (ADR 0019). Lock order: after `keys` and `conn`.
    pub(crate) access: RwLock<AccessState>,
    /// When a throttled audit entry was last written, per identity and reason.
    pub(crate) throttle: Mutex<HashMap<(IdentityId, &'static str), i64>>,
    /// A value the daemon keeps with the unsealed store (the state of the CA). Dropped at seal.
    pub(crate) note: Mutex<Option<Arc<dyn Any + Send + Sync>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Store {
    /// Opens (creating and migrating if needed) the database at `path`.
    ///
    /// The store starts [`SealState::Sealed`] if a keystore exists, otherwise
    /// [`SealState::Uninitialized`]. No key is needed to open it.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be opened or is not a Seraf database, if it
    /// was written by a newer version, or if another process holds it.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::from_connection(db::open(path)?)
    }

    /// Opens a fresh in-memory store, for tests.
    ///
    /// # Errors
    ///
    /// Fails only if SQLite cannot create the database.
    #[cfg(any(test, feature = "test-util"))]
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::from_connection(db::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self, StoreError> {
        // Only whether a row exists matters here; a damaged row fails later, on unseal.
        let exists: bool =
            conn.query_row("SELECT EXISTS (SELECT 1 FROM keystore)", [], |r| r.get(0))?;
        let state = if exists {
            KeyState::Sealed
        } else {
            KeyState::Uninitialized
        };
        Ok(Self {
            conn: Mutex::new(conn),
            keys: RwLock::new(state),
            kdf_gate: Mutex::new(()),
            access: RwLock::new(AccessState::Sealed),
            throttle: Mutex::new(HashMap::new()),
            note: Mutex::new(None),
        })
    }

    /// Keeps `note` with the unsealed store, replacing the previous one; `None` removes it.
    /// The store never looks inside. It is dropped when the store is sealed, so nothing
    /// derived from the unsealed data outlives it.
    pub fn set_note(&self, note: Option<Arc<dyn Any + Send + Sync>>) {
        *lock(&self.note) = note;
    }

    /// The note set with [`Store::set_note`], if any and if the store is still unsealed.
    pub fn note(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        lock(&self.note).clone()
    }

    fn keys_read(&self) -> RwLockReadGuard<'_, KeyState> {
        self.keys.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn keys_write(&self) -> RwLockWriteGuard<'_, KeyState> {
        self.keys.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The current seal state.
    pub fn state(&self) -> SealState {
        self.keys_read().seal_state()
    }

    /// Creates the keystore: a new random master key wrapped under `passphrase`
    /// and, separately, under `recovery`.
    ///
    /// The keystore row, the recovery row and an audit entry are written in
    /// one transaction. The store ends up unsealed.
    ///
    /// # Errors
    ///
    /// [`StoreError::AlreadyInitialized`] if a keystore exists,
    /// [`StoreError::Passphrase`] if the passphrase is too short, and
    /// [`StoreError::Random`] / [`StoreError::KdfMemory`] on resource failures.
    pub fn initialize(
        &self,
        passphrase: &Passphrase,
        recovery: &RecoveryKey,
        params: KdfParams,
    ) -> Result<(), StoreError> {
        self.initialize_with_ca(passphrase, recovery, params, None)
    }

    /// Like [`Store::initialize`], and also stores the first CA as access generation 1
    /// in the same transaction (ADR 0019). `serafd init` always passes one; `None` is
    /// for stores that get their CA later with `serafd ca init`.
    ///
    /// If anything fails, including the CA being invalid (not active, number 0, no
    /// certificate or no key), the transaction rolls back: no keystore is left behind
    /// and the store stays uninitialized.
    ///
    /// # Errors
    ///
    /// As [`Store::initialize`], and [`StoreError::Integrity`] for an invalid CA.
    pub fn initialize_with_ca(
        &self,
        passphrase: &Passphrase,
        recovery: &RecoveryKey,
        params: KdfParams,
        ca: Option<(&CaRecord, &CaKey)>,
    ) -> Result<(), StoreError> {
        let _gate = lock(&self.kdf_gate);
        if self.state() != SealState::Uninitialized {
            return Err(StoreError::AlreadyInitialized);
        }
        passphrase.check_new()?;

        let salt: [u8; SALT_LEN] = random()?;
        let mk = MasterKey::generate(INITIAL_MASTER_KEY_ID)?;
        let kek = derive_kek(passphrase, &salt, params)?;
        let record = wrap_record(&kek, &mk, params, &salt)?;
        let recovery_record = wrap_recovery_record(recovery, &mk)?;

        let mut keys = self.keys_write();
        if !matches!(*keys, KeyState::Uninitialized) {
            return Err(StoreError::AlreadyInitialized);
        }
        {
            let mut conn = lock(&self.conn);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            record.insert(&tx)?;
            // An upsert, so a dangling planted row is overwritten.
            recovery_record.upsert(&tx)?;
            audit::record(
                &tx,
                action::KEYSTORE_INIT,
                AuditOutcome::Success,
                &format!("recovery key {}", recovery.id()),
            )?;
            if let Some((record, key)) = ca {
                crate::access::write_initial_ca(&tx, &mk, record, key)?;
            }
            tx.commit()?;
        }
        self.load_access(&mk);
        *keys = KeyState::Unsealed(mk);
        Ok(())
    }

    /// Unseals the store with the passphrase.
    ///
    /// # Errors
    ///
    /// [`StoreError::AlreadyUnsealed`] (without checking the passphrase),
    /// [`StoreError::NotInitialized`], [`StoreError::WrongPassphrase`], or
    /// [`StoreError::KeystoreCorrupt`] if the passphrase matched but the
    /// wrapped master key does not authenticate.
    pub fn unseal(&self, passphrase: &Passphrase) -> Result<(), StoreError> {
        let _gate = lock(&self.kdf_gate);
        match self.state() {
            SealState::Unsealed => return Err(StoreError::AlreadyUnsealed),
            SealState::Uninitialized => return Err(StoreError::NotInitialized),
            SealState::Sealed => {}
        }
        let (mk, _record) = self.open_keystore(passphrase)?;
        let mut keys = self.keys_write();
        // The access data is verified now, but a failure never stops the unseal.
        self.load_access(&mk);
        *keys = KeyState::Unsealed(mk);
        Ok(())
    }

    /// Seals the store: the master key is dropped (and zeroized). An
    /// uninitialized store stays uninitialized.
    pub fn seal(&self) -> SealState {
        let _gate = lock(&self.kdf_gate);
        let mut keys = self.keys_write();
        if matches!(*keys, KeyState::Unsealed(_)) {
            *keys = KeyState::Sealed;
        }
        self.clear_access();
        keys.seal_state()
    }

    /// Re-wraps the master key under a new passphrase, salt and parameters.
    ///
    /// Stored values and the recovery key are untouched. The seal state does
    /// not change. Copies of the database taken earlier still open with the
    /// old passphrase. The change and its audit entry are one transaction.
    ///
    /// This re-wraps the same master key, so it does not recover from a
    /// passphrase leak once an attacker also has any copy of the database. After
    /// a leak the master key must be rotated (not implemented in M1) or the
    /// store re-initialized.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotInitialized`], [`StoreError::WrongPassphrase`] if
    /// `current` is wrong, [`StoreError::Passphrase`] if `new` is too short.
    pub fn change_passphrase(
        &self,
        current: &Passphrase,
        new: &Passphrase,
        params: KdfParams,
    ) -> Result<(), StoreError> {
        let _gate = lock(&self.kdf_gate);
        if self.state() == SealState::Uninitialized {
            return Err(StoreError::NotInitialized);
        }
        let (mk, _old) = match self.open_keystore(current) {
            Ok(opened) => opened,
            Err(e) => return Err(self.audit_failure(action::PASSPHRASE_CHANGE, e)),
        };
        if let KeyState::Unsealed(current) = &*self.keys_read()
            && !current.same_key(&mk)
        {
            let conn = lock(&self.conn);
            audit::record_best_effort(
                &conn,
                action::PASSPHRASE_CHANGE,
                AuditOutcome::Error,
                "master key mismatch",
            );
            return Err(StoreError::KeystoreCorrupt);
        }
        new.check_new()?;

        let salt: [u8; SALT_LEN] = random()?;
        let kek = derive_kek(new, &salt, params)?;
        let record = wrap_record(&kek, &mk, params, &salt)?;
        // The keys guard is held across the write so no data operation sees a half state.
        let _keys = self.keys_write();
        let mut conn = lock(&self.conn);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        record.update(&tx)?;
        audit::record(
            &tx,
            action::PASSPHRASE_CHANGE,
            AuditOutcome::Success,
            "passphrase changed",
        )?;
        tx.commit()?;
        checkpoint(&conn);
        Ok(())
    }

    /// Uses the recovery key to set a new passphrase, and unseals a sealed store.
    ///
    /// The recovery key is checked before the (expensive) passphrase
    /// derivation. The new passphrase wraps the same master key under a new
    /// salt; the recovery row stays as it is. The change and its audit entry
    /// are one transaction. A sealed store is unsealed only after it commits.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotInitialized`], [`StoreError::Passphrase`] if the new
    /// passphrase is too short, [`StoreError::NoRecoveryKey`],
    /// [`StoreError::WrongRecoveryKey`], or [`StoreError::KeystoreCorrupt`] if
    /// the records do not match or do not authenticate.
    pub fn recover(
        &self,
        recovery: &RecoveryKey,
        new_passphrase: &Passphrase,
        params: KdfParams,
    ) -> Result<RecoveryOutcome, StoreError> {
        let _gate = lock(&self.kdf_gate);
        let (prior_sealed, audit_action) = match self.state() {
            SealState::Uninitialized => return Err(StoreError::NotInitialized),
            SealState::Sealed => (true, action::RECOVERY_UNSEAL),
            SealState::Unsealed => (false, action::PASSPHRASE_RESET),
        };
        new_passphrase.check_new()?;

        let (keystore, stored) = {
            let conn = lock(&self.conn);
            let loaded = KeystoreRecord::load(&conn).and_then(|k| {
                let k = k.ok_or(StoreError::KeystoreCorrupt)?;
                let r = RecoveryRecord::load(&conn)?.ok_or(StoreError::NoRecoveryKey)?;
                Ok((k, r))
            });
            match loaded {
                Ok(pair) => pair,
                Err(e) => {
                    drop(conn);
                    return Err(self.audit_failure(audit_action, e));
                }
            }
        };
        if stored.master_key_id != keystore.master_key_id {
            return Err(self.audit_failure(audit_action, StoreError::KeystoreCorrupt));
        }

        let rkek = derive_recovery_kek(recovery.bytes())?;
        if !rkek.matches(&stored.check_value) {
            return Err(self.audit_failure(audit_action, StoreError::WrongRecoveryKey));
        }
        let Ok(mk) =
            unwrap_master_key_for_recovery(&rkek, stored.master_key_id, &stored.wrapped_master_key)
        else {
            return Err(self.audit_failure(audit_action, StoreError::KeystoreCorrupt));
        };
        if !prior_sealed {
            let matches = match &*self.keys_read() {
                KeyState::Unsealed(current) => current.same_key(&mk),
                _ => false,
            };
            if !matches {
                let conn = lock(&self.conn);
                audit::record_best_effort(
                    &conn,
                    audit_action,
                    AuditOutcome::Error,
                    "master key mismatch",
                );
                return Err(StoreError::KeystoreCorrupt);
            }
        }

        let salt: [u8; SALT_LEN] = random()?;
        let kek = derive_kek(new_passphrase, &salt, params)?;
        let record = wrap_record(&kek, &mk, params, &salt)?;

        let mut keys = self.keys_write();
        {
            let mut conn = lock(&self.conn);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            record.update(&tx)?;
            audit::record(
                &tx,
                audit_action,
                AuditOutcome::Success,
                &format!("recovery key {}; passphrase replaced", stored.key_id()),
            )?;
            tx.commit()?;
            checkpoint(&conn);
        }
        if prior_sealed {
            self.load_access(&mk);
            *keys = KeyState::Unsealed(mk);
            Ok(RecoveryOutcome::Unsealed)
        } else {
            Ok(RecoveryOutcome::PassphraseReplaced)
        }
    }

    /// Replaces the recovery key (or creates the first one) with `new_key`.
    ///
    /// Needs an unsealed store and the current passphrase: anything that
    /// installs a new way to open the master key needs an existing one. Until
    /// the change commits, the old key keeps working; afterwards only the new
    /// one does. The passphrase wrap is untouched.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`], [`StoreError::NotInitialized`],
    /// [`StoreError::WrongPassphrase`], or [`StoreError::KeystoreCorrupt`] if
    /// the master key does not match the one in memory.
    pub fn rotate_recovery_key(
        &self,
        passphrase: &Passphrase,
        new_key: &RecoveryKey,
    ) -> Result<RecoveryRotation, StoreError> {
        let _gate = lock(&self.kdf_gate);
        match self.state() {
            SealState::Uninitialized => return Err(StoreError::NotInitialized),
            SealState::Sealed => return Err(StoreError::Sealed),
            SealState::Unsealed => {}
        }
        let (mk, _record) = match self.open_keystore(passphrase) {
            Ok(opened) => opened,
            Err(e) => return Err(self.audit_failure(action::RECOVERY_ROTATE, e)),
        };
        let keys = self.keys_read();
        let matches = match &*keys {
            KeyState::Unsealed(current) => current.same_key(&mk),
            _ => false,
        };
        if !matches {
            drop(keys);
            let conn = lock(&self.conn);
            audit::record_best_effort(
                &conn,
                action::RECOVERY_ROTATE,
                AuditOutcome::Error,
                "master key mismatch",
            );
            return Err(StoreError::KeystoreCorrupt);
        }
        // The recovery row is being replaced, so a damaged one is not an obstacle.
        let previous = match RecoveryRecord::load(&lock(&self.conn)) {
            Ok(old) => old.map(|r| r.key_id()),
            Err(StoreError::KeystoreCorrupt) => None,
            Err(e) => return Err(e),
        };
        let record = wrap_recovery_record(new_key, &mk)?;
        let current = new_key.id();
        let detail = match previous {
            Some(old) => format!("recovery key {old} replaced by {current}"),
            None => format!("recovery key {current} created"),
        };

        let mut conn = lock(&self.conn);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        record.upsert(&tx)?;
        audit::record(&tx, action::RECOVERY_ROTATE, AuditOutcome::Success, &detail)?;
        tx.commit()?;
        checkpoint(&conn);
        Ok(RecoveryRotation { previous, current })
    }

    /// Whether the store has a recovery key. Works while sealed; needs no key.
    ///
    /// # Errors
    ///
    /// [`StoreError::KeystoreCorrupt`] if the recovery row is malformed or
    /// belongs to another master key.
    pub fn recovery_status(&self) -> Result<RecoveryStatus, StoreError> {
        if self.state() == SealState::Uninitialized {
            return Ok(RecoveryStatus::Missing);
        }
        let conn = lock(&self.conn);
        let Some(record) = RecoveryRecord::load(&conn)? else {
            return Ok(RecoveryStatus::Missing);
        };
        let keystore_id: i64 = conn
            .query_row("SELECT master_key_id FROM keystore WHERE id = 1", [], |r| {
                r.get(0)
            })
            .map_err(|_| StoreError::KeystoreCorrupt)?;
        if i64::from(record.master_key_id) != keystore_id {
            return Err(StoreError::KeystoreCorrupt);
        }
        Ok(RecoveryStatus::Present(record.key_id()))
    }

    /// The newest `limit` audit entries, newest first. Works while sealed.
    ///
    /// # Errors
    ///
    /// A database error, or [`StoreError::Integrity`] for an unknown outcome.
    pub fn audit_events(&self, limit: u32) -> Result<Vec<AuditEvent>, StoreError> {
        audit::recent(&lock(&self.conn), limit)
    }

    /// Records a failed attempt (best effort) and hands the error back.
    fn audit_failure(&self, audit_action: &str, err: StoreError) -> StoreError {
        let (outcome, detail) = match &err {
            StoreError::WrongPassphrase => (AuditOutcome::Denied, "wrong passphrase"),
            StoreError::WrongRecoveryKey => (AuditOutcome::Denied, "wrong recovery key"),
            StoreError::NoRecoveryKey => (AuditOutcome::Error, "no recovery key"),
            StoreError::KeystoreCorrupt => (AuditOutcome::Error, "keystore corrupt"),
            _ => (AuditOutcome::Error, "database error"),
        };
        audit::record_best_effort(&lock(&self.conn), audit_action, outcome, detail);
        err
    }

    /// Runs a data operation with the master key and the connection.
    ///
    /// The `keys` read guard is held for the whole operation, so the store
    /// cannot be sealed halfway through, and the master key is never copied
    /// out. Lock order: `keys`, then `conn`.
    pub(crate) fn with_unsealed<T>(
        &self,
        op: impl FnOnce(&MasterKey, &mut Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.with_unsealed_as(op)
    }

    /// Like [`Store::with_unsealed`], for operations with their own error type.
    pub(crate) fn with_unsealed_as<T, E: From<StoreError>>(
        &self,
        op: impl FnOnce(&MasterKey, &mut Connection) -> Result<T, E>,
    ) -> Result<T, E> {
        let keys = self.keys_read();
        match &*keys {
            KeyState::Uninitialized => Err(StoreError::NotInitialized.into()),
            KeyState::Sealed => Err(StoreError::Sealed.into()),
            KeyState::Unsealed(mk) => op(mk, &mut lock(&self.conn)),
        }
    }

    /// Runs `op` on the connection only, without the key. Lock order: `keys`, then this.
    pub(crate) fn with_conn_raw<T>(&self, op: impl FnOnce(&Connection) -> T) -> T {
        op(&lock(&self.conn))
    }

    /// Loads the keystore row, checks the passphrase and unwraps the master key.
    fn open_keystore(
        &self,
        passphrase: &Passphrase,
    ) -> Result<(MasterKey, KeystoreRecord), StoreError> {
        let record = KeystoreRecord::load(&lock(&self.conn))?.ok_or(StoreError::KeystoreCorrupt)?;
        let kek = derive_kek(passphrase, &record.salt, record.params)?;
        if !kek.matches(&record.kek_check) {
            return Err(StoreError::WrongPassphrase);
        }
        let mk = unwrap_master_key(
            &kek,
            record.master_key_id,
            record.params,
            &record.salt,
            &record.wrapped_master_key,
        )
        .map_err(|_| StoreError::KeystoreCorrupt)?;
        Ok((mk, record))
    }
}

/// Wraps `mk`, verifies the result by unwrapping it again, and builds the row.
fn wrap_record(
    kek: &Kek,
    mk: &MasterKey,
    params: KdfParams,
    salt: &[u8],
) -> Result<KeystoreRecord, StoreError> {
    let wrapped = wrap_master_key(kek, mk, params, salt)?;
    let check = unwrap_master_key(kek, mk.id(), params, salt, &wrapped)?;
    if !check.same_key(mk) {
        return Err(StoreError::Integrity);
    }
    Ok(KeystoreRecord {
        master_key_id: mk.id(),
        wrapped_master_key: wrapped,
        params,
        salt: salt.to_vec(),
        kek_check: kek.check_value().to_vec(),
    })
}

/// Wraps `mk` under the recovery key, verifies the result by unwrapping it
/// again, and builds the row.
fn wrap_recovery_record(
    recovery: &RecoveryKey,
    mk: &MasterKey,
) -> Result<RecoveryRecord, StoreError> {
    let rkek = derive_recovery_kek(recovery.bytes())?;
    let wrapped = wrap_master_key_for_recovery(&rkek, mk)?;
    let check = unwrap_master_key_for_recovery(&rkek, mk.id(), &wrapped)?;
    if !check.same_key(mk) {
        return Err(StoreError::Integrity);
    }
    Ok(RecoveryRecord {
        master_key_id: mk.id(),
        wrapped_master_key: wrapped,
        check_value: rkek.check_value().to_vec(),
        created_at: now(),
    })
}

/// Folds the write-ahead log into the database and truncates it, so a replaced
/// wrap does not stay in the live files. Best effort; a no-op in memory.
pub(crate) fn checkpoint(conn: &Connection) {
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Store>();
};

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn change_passphrase_updates_the_stored_parameters() {
        let store = Store::open_in_memory().unwrap();
        let old = Passphrase::from_bytes(b"the original passphrase").unwrap();
        let new = Passphrase::from_bytes(b"the replacement passphrase").unwrap();
        store
            .initialize(
                &old,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let stronger = KdfParams::from_stored(1, 128, 2, 1).unwrap();
        store.change_passphrase(&old, &new, stronger).unwrap();

        let record = KeystoreRecord::load(&lock(&store.conn)).unwrap().unwrap();
        assert_eq!(record.params, stronger);
        store.seal();
        assert!(matches!(
            store.unseal(&old),
            Err(StoreError::WrongPassphrase)
        ));
        store.unseal(&new).unwrap();
    }

    #[test]
    fn change_passphrase_refuses_when_the_memory_key_differs_from_the_stored_one() {
        let store = Store::open_in_memory().unwrap();
        let old = Passphrase::from_bytes(b"the original passphrase").unwrap();
        let new = Passphrase::from_bytes(b"the replacement passphrase").unwrap();
        store
            .initialize(
                &old,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let id = match &*store.keys_read() {
            KeyState::Unsealed(mk) => mk.id(),
            _ => unreachable!("just initialized"),
        };
        *store.keys_write() = KeyState::Unsealed(MasterKey::generate(id).unwrap());
        assert!(matches!(
            store.change_passphrase(&old, &new, KdfParams::insecure_for_tests()),
            Err(StoreError::KeystoreCorrupt)
        ));
        // The stored record is untouched: the old passphrase still opens it.
        store.seal();
        store.unseal(&old).unwrap();
    }

    #[test]
    fn debug_output_shows_only_the_state() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(format!("{store:?}"), "Store { state: Uninitialized, .. }");
    }
}
