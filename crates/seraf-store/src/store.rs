//! The store: seal state and the key lifecycle (initialize, unseal, seal, change passphrase).

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use rusqlite::{Connection, TransactionBehavior};
use seraf_core::IdentityId;
use subtle::ConstantTimeEq;

use crate::access::{AccessError, AccessSnapshot, AccessState, CaKey, CaRecord};

use crate::audit::{self, AuditEvent, AuditOutcome, action};
use crate::auth_rekey::{check_credentials, rekey_credentials};
use crate::crypto::{
    MasterKey, random, unwrap_master_key, unwrap_master_key_for_recovery, wrap_master_key,
    wrap_master_key_for_recovery,
};
use crate::db;
use crate::derive::Derivation;
use crate::error::StoreError;
use crate::kdf::{KdfParams, Kek, SALT_LEN, derive_recovery_kek};
use crate::keystore::{KeystoreRecord, RecoveryRecord, now};
use crate::notes::{check_notes, reencrypt_notes};
use crate::passphrase::Passphrase;
use crate::recovery::{RecoveryKey, RecoveryKeyId};
use crate::rekey::{
    RekeyBlocker, RekeyOutcome, RekeyPlan, Stage, check_values, disk_numbers, reencrypt_values,
    space_blocker, stored_recovery_id,
};
use crate::role_merge::{ACTION_ROLE_MERGE, RoleMergeReport, merge_roles};
use crate::webhook::{check_webhook, rekey_webhook};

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
/// at a time. The door and the turn for large memory come between `kdf_gate` and
/// the other locks (see `derive.rs`). Data operations hold the `keys` read guard for their whole
/// duration and never copy the master key out.
pub struct Store {
    conn: Mutex<Connection>,
    keys: RwLock<KeyState>,
    kdf_gate: Mutex<()>,
    /// The turn for large memory, shared with the password checks.
    pub(crate) turn: Arc<seraf_auth::turn::Turn>,
    /// Holds new callers back while an unsealed store derives keys.
    pub(crate) door: Mutex<Option<Arc<dyn crate::derive::DerivationDoor>>>,
    /// The verified access data (ADR 0019). Lock order: after `keys` and `conn`.
    pub(crate) access: RwLock<AccessState>,
    /// When a throttled audit entry was last written, per identity and reason.
    pub(crate) throttle: Mutex<HashMap<(IdentityId, &'static str), i64>>,
    /// The same for the job-token entries (`oidc.denied`, `oidc.rename-seen`), with a count of
    /// what was left out. Keyed by issuer and a fixed key: nothing from a token.
    pub(crate) oidc_throttle: Mutex<HashMap<(IdentityId, &'static str), crate::access::OidcMark>>,
    /// `variable.withheld` entries waiting to be written (ADR 0024). Dropped at seal, after a flush.
    pub(crate) withheld: Mutex<crate::lifecycle::WithheldQueue>,
    /// The scheduler's note that the wall clock jumped (ADR 0024), until the next unseal.
    clock_warning: Mutex<Option<String>>,
    /// A value the daemon keeps with the unsealed store (the state of the CA). Dropped at seal.
    pub(crate) note: Mutex<Option<Arc<dyn Any + Send + Sync>>>,
    /// What the role conversion of the last unseal did, until [`Store::take_role_merge_report`].
    role_merge_report: Mutex<Option<RoleMergeReport>>,
    /// A fault to inject into the next rekey, and whether it aborts the process (tests only).
    #[cfg(any(test, feature = "test-util"))]
    rekey_fault: Mutex<Option<(crate::rekey::RekeyFault, bool)>>,
    /// A fault to inject into the saved refusal, and whether it aborts the process (tests only).
    #[cfg(any(test, feature = "test-util"))]
    refusal_fault: Mutex<Option<(crate::access::RefusalFault, bool)>>,
    /// The warning that `accept` or `reset` could not delete the saved refusal, until taken.
    pub(crate) refusal_file_warning: Mutex<Option<String>>,
    /// The lines that the last `reset` listed (the variables it disabled and the rows it
    /// removed), for the pages of the answer. Replaced by the next reset.
    pub(crate) reset_lines: Mutex<Vec<String>>,
    /// The saved refusal that `accept` or `reset` could not delete, for another try.
    pub(crate) refusal_pending_delete: Mutex<Option<std::path::PathBuf>>,
    /// The files this process opened, to notice one that was replaced (ADR 0029).
    pub(crate) open_files: crate::file_check::OpenFiles,
    /// Whether the process is stopping, and the backup a stop can cancel.
    pub(crate) stop: crate::stop::StopState,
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
        Self::with_path(db::open(path)?, Some(path))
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

    /// A store in memory, or in tests one on a connection made by the test.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn from_connection(conn: Connection) -> Result<Self, StoreError> {
        let path = crate::rekey::db_file(&conn);
        Self::with_path(conn, path.as_deref())
    }

    fn with_path(conn: Connection, path: Option<&Path>) -> Result<Self, StoreError> {
        // Only whether a row exists matters here; a damaged row fails later, on unseal.
        let exists: bool =
            conn.query_row("SELECT EXISTS (SELECT 1 FROM keystore)", [], |r| r.get(0))?;
        let state = if exists {
            KeyState::Sealed
        } else {
            KeyState::Uninitialized
        };
        Ok(Self {
            open_files: crate::file_check::OpenFiles::of(path)?,
            conn: Mutex::new(conn),
            keys: RwLock::new(state),
            kdf_gate: Mutex::new(()),
            turn: Arc::default(),
            door: Mutex::new(None),
            access: RwLock::new(AccessState::Sealed),
            throttle: Mutex::new(HashMap::new()),
            oidc_throttle: Mutex::new(HashMap::new()),
            withheld: Mutex::new(crate::lifecycle::WithheldQueue::default()),
            note: Mutex::new(None),
            role_merge_report: Mutex::new(None),
            clock_warning: Mutex::new(None),
            #[cfg(any(test, feature = "test-util"))]
            rekey_fault: Mutex::new(None),
            #[cfg(any(test, feature = "test-util"))]
            refusal_fault: Mutex::new(None),
            refusal_file_warning: Mutex::new(None),
            reset_lines: Mutex::new(Vec::new()),
            refusal_pending_delete: Mutex::new(None),
            stop: crate::stop::StopState::default(),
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

    /// Runs `op` while no seal can begin or finish.
    pub(crate) fn holding_keys<T>(&self, op: impl FnOnce() -> T) -> T {
        let _keys = self.keys_read();
        op()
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
        let kek = self.derivation().derive(passphrase, &salt, params)?;
        let record = wrap_record(&kek, &mk, params, &salt)?;
        let recovery_record = wrap_recovery_record(recovery, &mk)?;

        let mut keys = self.keys_write();
        if !matches!(*keys, KeyState::Uninitialized) {
            return Err(StoreError::AlreadyInitialized);
        }
        {
            let mut conn = lock(&self.conn);
            self.open_files.check()?;
            // A refusal saved for an earlier database must not refuse this one (ADR 0029).
            if let Some(db) = self.open_files.db_path() {
                crate::access::refusal::remove_leftover(db)?;
            }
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
        let record = self.keystore_record()?;
        let (mk, _record) = Self::open_keystore(passphrase, record, &self.derivation())?;
        let mut keys = self.keys_write();
        // The access data is verified now, but a failure never stops the unseal.
        self.load_access(&mk);
        // The same for the conversion of the operator roles (ADR 0025).
        self.merge_operator_roles(&mk);
        // A clock warning is shown until the next unseal (ADR 0024).
        *lock(&self.clock_warning) = None;
        *keys = KeyState::Unsealed(mk);
        Ok(())
    }

    /// Notes that the wall clock jumped, or clears the note. The scheduler calls this; `status`
    /// shows the note until the next unseal. The text names the jump and the next step.
    pub fn set_clock_warning(&self, warning: Option<String>) {
        *lock(&self.clock_warning) = warning;
    }

    /// The check after an unseal (ADR 0024): if `now` is more than 5 minutes behind the newest
    /// audit entry, the wall clock went back while serafd was down. Stores the warning (so
    /// `status` shows it) and returns it for the unseal answer. Nothing is corrected.
    pub fn check_clock_at_unseal(&self, now: i64) -> Option<String> {
        const BEHIND_SECS: i64 = 300;
        let newest: Option<i64> = self.with_conn_raw(|conn| {
            conn.query_row("SELECT max(created_at) FROM audit_log", [], |r| r.get(0))
                .unwrap_or_else(|e| {
                    tracing::warn!(
                        "cannot read the audit log to check the clock: {e}: the unseal goes on; check the database volume and run `serafd status`"
                    );
                    None
                })
        });
        let behind = newest
            .map(|n| n.saturating_sub(now))
            .filter(|d| *d > BEHIND_SECS)?;
        let warning = format!(
            "the system clock is {behind} s behind the newest audit entry: check time synchronisation (NTP) on the host; expiry and reminders follow this clock, so values may be served after they expired"
        );
        self.set_clock_warning(Some(warning.clone()));
        Some(warning)
    }

    /// The note of the last clock jump, if there has been one since the last unseal.
    #[must_use]
    pub fn clock_warning(&self) -> Option<String> {
        lock(&self.clock_warning).clone()
    }

    /// What the role conversion (ADR 0025) did at the last unseal, once. `None` if it had
    /// nothing to do or the report was already taken. The caller adds it to its answer.
    pub fn take_role_merge_report(&self) -> Option<RoleMergeReport> {
        lock(&self.role_merge_report).take()
    }

    /// Runs the conversion of ADR 0025 while the key is in hand. A failure never stops the
    /// unseal: it is rolled back, logged and audited, and runs again at the next unseal.
    fn merge_operator_roles(&self, mk: &MasterKey) {
        let outcome = {
            let mut conn = lock(&self.conn);
            let outcome = merge_roles(&mut conn, mk);
            if outcome.is_err() {
                audit::record_best_effort(
                    &conn,
                    ACTION_ROLE_MERGE,
                    AuditOutcome::Error,
                    "reason=transaction; it runs again at the next unseal",
                );
            }
            outcome
        };
        let report = match outcome {
            Ok(report) => report,
            Err(e) => {
                tracing::error!(
                    "the conversion of the operator roles failed and was rolled back: {e}; \
                     free disk space if it is full, then seal and unseal again"
                );
                RoleMergeReport {
                    transaction_failed: true,
                    ..RoleMergeReport::default()
                }
            }
        };
        *lock(&self.role_merge_report) = (!report.is_empty()).then_some(report);
    }

    /// Seals the store: the master key is dropped (and zeroized). An
    /// uninitialized store stays uninitialized.
    pub fn seal(&self) -> SealState {
        self.seal_then(|| self.with_conn_raw(checkpoint)).0
    }

    /// The steps of [`Store::seal`]; `last` is the final write and runs after the key is
    /// dropped, while the `keys` write guard is still held. Returns the state and what `last`
    /// returned, which may keep a lock.
    pub(crate) fn seal_then<R>(&self, last: impl FnOnce() -> R) -> (SealState, R) {
        let _gate = lock(&self.kdf_gate);
        let mut keys = self.keys_write();
        // Queued refusals are written before the access data is forgotten.
        self.flush_oidc_counts(true);
        self.flush_withheld_now();
        // The last look at the file before a restart may read it (ADR 0029).
        if let KeyState::Unsealed(mk) = &*keys {
            self.compare_before_seal(mk);
        }
        // A finding that could not be saved is tried once more before the data is forgotten.
        self.save_refusal_before_seal();
        if matches!(*keys, KeyState::Unsealed(_)) {
            *keys = KeyState::Sealed;
        }
        self.clear_access();
        // The last write, also if the store was sealed already (a backup writes then too): a log
        // that is left would be played into whatever file is at the path at the next start, also
        // one that replaced this database.
        let done = last();
        (keys.seal_state(), done)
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
        let failed = |e| Err(self.audit_failure(action::PASSPHRASE_CHANGE, e));
        let record = match self.keystore_record() {
            Ok(record) => record,
            Err(e) => return failed(e),
        };
        let derivation = self.derivation_behind_door();
        let (mk, _old) = match Self::open_keystore(current, record, &derivation) {
            Ok(opened) => opened,
            Err(e) => {
                drop(derivation);
                return failed(e);
            }
        };
        if let KeyState::Unsealed(current) = &*self.keys_read()
            && !current.same_key(&mk)
        {
            drop(derivation);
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
        let kek = derivation.derive(new, &salt, params)?;
        drop(derivation);
        let record = wrap_record(&kek, &mk, params, &salt)?;
        // The keys guard is held across the write so no data operation sees a half state.
        let _keys = self.keys_write();
        let mut conn = lock(&self.conn);
        self.open_files.check()?;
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
        // While the store is sealed the runner API is closed, so there is no door to close.
        let derivation = if prior_sealed {
            self.derivation()
        } else {
            self.derivation_behind_door()
        };
        let kek = derivation.derive(new_passphrase, &salt, params)?;
        drop(derivation);
        let record = wrap_record(&kek, &mk, params, &salt)?;

        let mut keys = self.keys_write();
        {
            let mut conn = lock(&self.conn);
            self.open_files.check()?;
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
            self.merge_operator_roles(&mk);
            *lock(&self.clock_warning) = None;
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
        let opened = self.keystore_record().and_then(|record| {
            Self::open_keystore(passphrase, record, &self.derivation_behind_door())
        });
        let (mk, _record) = match opened {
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
        self.open_files.check()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        record.upsert(&tx)?;
        audit::record(&tx, action::RECOVERY_ROTATE, AuditOutcome::Success, &detail)?;
        tx.commit()?;
        checkpoint(&conn);
        Ok(RecoveryRotation { previous, current })
    }

    /// Replaces the master key: every encrypted item is re-encrypted under a new key (id + 1)
    /// in one transaction, and the passphrase and recovery key wraps are replaced.
    ///
    /// Needs an unsealed store and the current passphrase (ADR 0016: anything that installs a
    /// new way to open the master key needs an existing one). `new` may equal `current`;
    /// `recovery` must be a freshly generated key, which replaces the old one. Argon2 runs
    /// before any data lock is taken, so open connections of runners wait only for
    /// the transaction itself; new ones also wait at the door while the keys are derived.
    ///
    /// Everything happens in one `BEGIN IMMEDIATE` transaction: values, CA keys, operator
    /// credentials, the access data (MACs recomputed, generation + 1, unused enrollment
    /// tokens deleted), the keystore row, the recovery row and the audit entry. A crash or
    /// any failure before the commit leaves the old state exactly as it was. After the
    /// commit the write-ahead log is truncated and the new key replaces the old one in memory.
    /// After a failure the log is truncated too (spilled pages hold the new key's ciphertext).
    /// Truncation does not scrub filesystem blocks the files gave up.
    /// Operator recovery codes are deleted and their users signed out (see `auth_rekey`).
    ///
    /// # Errors
    ///
    /// [`StoreError::NotInitialized`], [`StoreError::Sealed`], [`StoreError::WrongPassphrase`],
    /// [`StoreError::Passphrase`] if `new` is too short (before Argon2 runs),
    /// [`StoreError::KeystoreCorrupt`] if the master key does not match the one in memory,
    /// and [`StoreError::RekeyRefused`] with the reason if an item does not decrypt, the
    /// access data is not verified or there is not enough disk space. Nothing is changed
    /// after an error.
    pub fn rekey(
        &self,
        current: &Passphrase,
        new: &Passphrase,
        recovery: &RecoveryKey,
        params: KdfParams,
    ) -> Result<RekeyOutcome, StoreError> {
        let _gate = lock(&self.kdf_gate);
        match self.state() {
            SealState::Uninitialized => return Err(StoreError::NotInitialized),
            SealState::Sealed => return Err(StoreError::Sealed),
            SealState::Unsealed => {}
        }
        let failed = |e| Err(self.audit_failure(action::KEYSTORE_REKEY, e));
        let record = match self.keystore_record() {
            Ok(record) => record,
            Err(e) => return failed(e),
        };
        let derivation = self.derivation_behind_door();
        let (old_mk, _old_record) = match Self::open_keystore(current, record, &derivation) {
            Ok(opened) => opened,
            Err(e) => {
                drop(derivation);
                return failed(e);
            }
        };
        let same = matches!(&*self.keys_read(), KeyState::Unsealed(mk) if mk.same_key(&old_mk));
        if !same {
            drop(derivation);
            audit::record_best_effort(
                &lock(&self.conn),
                action::KEYSTORE_REKEY,
                AuditOutcome::Error,
                "master key mismatch",
            );
            return Err(StoreError::KeystoreCorrupt);
        }
        new.check_new()?;
        let new_id = old_mk
            .id()
            .checked_add(1)
            .ok_or(StoreError::RekeyRefused(RekeyBlocker::MasterKeyIdExhausted))?;
        let passphrase_kept = bool::from(current.as_bytes().ct_eq(new.as_bytes()));

        // All slow work is done before any data lock is taken.
        let new_mk = MasterKey::generate(new_id)?;
        let salt: [u8; SALT_LEN] = random()?;
        let kek = derivation.derive(new, &salt, params)?;
        drop(derivation);
        let record = wrap_record(&kek, &new_mk, params, &salt)?;
        let recovery_record = wrap_recovery_record(recovery, &new_mk)?;

        let mut keys = self.keys_write();
        let mut conn = lock(&self.conn);
        let (size, free) = disk_numbers(&conn);
        if let Some(blocker) = space_blocker(size, free) {
            return Err(StoreError::RekeyRefused(blocker));
        }
        let previous_recovery = stored_recovery_id(&conn);
        // A rekey reads and rewrites everything, so it starts from the file, not the cache.
        if !self.compare_with_file(&old_mk, &conn)? {
            let e = StoreError::RekeyRefused(RekeyBlocker::AccessNotVerified);
            let (outcome, detail) = failure_entry(&e);
            audit::record_best_effort(&conn, action::KEYSTORE_REKEY, outcome, detail);
            return Err(e);
        }
        let result = self.rekey_transaction(
            &mut conn,
            &old_mk,
            &new_mk,
            (&record, &recovery_record),
            previous_recovery,
            passphrase_kept,
        );
        match result {
            Ok((outcome, snapshot)) => {
                drop(conn);
                self.install_access(snapshot);
                *keys = KeyState::Unsealed(new_mk);
                Ok(outcome)
            }
            Err(e) => {
                // The transaction is rolled back. Pages it spilled to the write-ahead log are
                // still there, and they hold the new key's ciphertext: write the audit row,
                // then truncate, while the connection is still ours.
                let (outcome, detail) = failure_entry(&e);
                audit::record_best_effort(&conn, action::KEYSTORE_REKEY, outcome, detail);
                checkpoint(&conn);
                // A database that no longer matches the verified access data made the rekey
                // refuse; the finding is made here, outside the transaction that was rolled back.
                if matches!(e, StoreError::RekeyRefused(RekeyBlocker::AccessNotVerified)) {
                    self.refuse_if_changed(&old_mk, &conn);
                }
                Err(e)
            }
        }
    }

    /// The transaction of [`Store::rekey`]. Dropping it before the commit rolls everything back.
    fn rekey_transaction(
        &self,
        conn: &mut Connection,
        old: &MasterKey,
        new: &MasterKey,
        records: (&KeystoreRecord, &RecoveryRecord),
        previous_recovery: Option<RecoveryKeyId>,
        passphrase_kept: bool,
    ) -> Result<(RekeyOutcome, Option<AccessSnapshot>), StoreError> {
        let (record, recovery_record) = records;
        let hook = |stage: Stage| self.fault(stage);
        let at = now();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // A recovery key that did not change would leave the old (possibly exposed) key valid.
        if let Ok(Some(stored)) = RecoveryRecord::load(&tx)
            && bool::from(stored.check_value.ct_eq(&recovery_record.check_value))
        {
            return Err(StoreError::RekeyRefused(RekeyBlocker::RecoveryKeyReused));
        }

        let (snapshot, access) =
            crate::access::rekey_access(self, &tx, old, new, at).map_err(|e| match e {
                AccessError::Sealed => StoreError::Sealed,
                AccessError::AccessIntegrity => {
                    StoreError::RekeyRefused(RekeyBlocker::AccessNotVerified)
                }
                AccessError::Store(e) => e,
                _ => StoreError::Integrity,
            })?;
        hook(Stage::Access)?;
        let values = reencrypt_values(&tx, old, new, &hook)?;
        let notes = reencrypt_notes(&tx, old, new)?;
        hook(Stage::Notes)?;
        let creds = rekey_credentials(&tx, old, new)?;
        let webhook = rekey_webhook(&tx, old, new)?;
        hook(Stage::Credentials)?;
        record.update(&tx)?;
        recovery_record.upsert(&tx)?;
        hook(Stage::Keystore)?;

        let mut tokens_deleted: Vec<_> = access
            .tokens_deleted
            .iter()
            .map(|(n, _)| n.clone())
            .collect();
        tokens_deleted.sort();
        tokens_deleted.dedup();
        let outcome = RekeyOutcome {
            previous_master_key_id: old.id(),
            master_key_id: new.id(),
            previous_recovery_key: previous_recovery,
            recovery_key: recovery_record.key_id(),
            passphrase_kept,
            values,
            notes,
            credentials: creds.blobs,
            ca_keys: access.cas,
            generation: access.generation,
            tokens_deleted,
            users_signed_out: creds.signed_out,
            recovery_codes_deleted: creds.codes_deleted,
        };
        let recovery_text = match previous_recovery {
            Some(old_id) => format!("recovery key {old_id} replaced by {}", outcome.recovery_key),
            None => format!("recovery key {} created", outcome.recovery_key),
        };
        let webhook_text = if webhook == 0 {
            ""
        } else {
            "; webhook settings re-sealed"
        };
        let generation_text = if access.generation == 0 {
            String::new()
        } else {
            format!("; generation {}", access.generation)
        };
        audit::record(
            &tx,
            action::KEYSTORE_REKEY,
            AuditOutcome::Success,
            &format!(
                "master key {} replaced by {}; {recovery_text}; passphrase {}; {} values, {} notes, {} credentials, {} CA keys; {} unused enrollment tokens deleted; {} users need new recovery codes; {} access rows re-MACed{webhook_text}{generation_text}",
                old.id(),
                new.id(),
                if passphrase_kept { "kept" } else { "replaced" },
                outcome.values,
                outcome.notes,
                outcome.credentials,
                outcome.ca_keys,
                access.tokens_deleted.len(),
                outcome.users_signed_out.len(),
                access.rows,
            ),
        )?;
        hook(Stage::Commit)?;
        tx.commit()?;
        checkpoint(conn);
        Ok((outcome, snapshot))
    }

    /// What a rekey would do and what stops it, without any secret. Decrypts every stored
    /// item with the current master key and throws the plaintext away.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or [`StoreError::NotInitialized`], and database errors. Items
    /// that do not decrypt are reported as blockers, not as errors.
    pub fn rekey_plan(&self) -> Result<RekeyPlan, StoreError> {
        self.with_unsealed(|mk, conn| {
            let mut blockers = Vec::new();
            if mk.id().checked_add(1).is_none() {
                blockers.push(RekeyBlocker::MasterKeyIdExhausted);
            }
            let (values, found) = check_values(conn, mk)?;
            blockers.extend(found);
            let (notes, found) = check_notes(conn, mk)?;
            blockers.extend(found);
            let (credentials, found, users_signed_out) = check_credentials(conn, mk)?;
            blockers.extend(found);
            blockers.extend(check_webhook(conn, mk)?.1);
            let access = match &*self.access.read().unwrap_or_else(PoisonError::into_inner) {
                AccessState::Ready(snap) => crate::access::plan_access(snap, mk),
                AccessState::Failed { .. } => {
                    blockers.push(RekeyBlocker::AccessNotVerified);
                    crate::access::AccessPlan::default()
                }
                AccessState::Sealed => return Err(StoreError::Sealed),
            };
            blockers.extend(access.blockers);
            let (database_bytes, free_bytes) = disk_numbers(conn);
            blockers.extend(space_blocker(database_bytes, free_bytes));
            let mut token_identities: Vec<_> = access
                .unused_tokens
                .iter()
                .map(|(n, _)| n.clone())
                .collect();
            token_identities.sort();
            token_identities.dedup();
            Ok(RekeyPlan {
                master_key_id: mk.id(),
                values,
                notes,
                credentials,
                ca_keys: access.cas,
                generation: access.generation,
                unused_tokens: u32::try_from(access.unused_tokens.len()).unwrap_or(u32::MAX),
                token_identities,
                users_signed_out,
                database_bytes,
                free_bytes,
                blockers,
            })
        })
    }

    /// Injects `fault` into the next rekey: it fails with an i/o error there, or aborts the
    /// process if `abort` is set. Tests only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_rekey_fault(&self, fault: Option<crate::rekey::RekeyFault>, abort: bool) {
        *lock(&self.rekey_fault) = fault.map(|f| (f, abort));
    }

    /// Injects `fault` into the saved refusal: the save fails with an i/o error there, or the
    /// process aborts if `abort` is set (a commit fault only ever aborts). Tests only.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_refusal_fault(&self, fault: Option<crate::access::RefusalFault>, abort: bool) {
        *lock(&self.refusal_fault) = fault.map(|f| (f, abort));
    }

    /// Fails or aborts if the armed refusal fault is one `hits` accepts.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn refusal_fault_hits(
        &self,
        hits: impl Fn(crate::access::RefusalFault) -> bool,
    ) -> std::io::Result<()> {
        let armed = *lock(&self.refusal_fault);
        match armed {
            Some((fault, abort)) if hits(fault) => {
                if abort {
                    std::process::abort();
                }
                Err(std::io::Error::other("injected refusal fault"))
            }
            _ => Ok(()),
        }
    }

    /// Runs `sql` on the store's own connection, as a change made behind the server's back that
    /// its cache sees (a second connection cannot write while the server holds the database).
    /// Tests only.
    ///
    /// # Errors
    ///
    /// A database error.
    #[cfg(any(test, feature = "test-util"))]
    pub fn execute_batch_for_tests(&self, sql: &str) -> Result<(), StoreError> {
        lock(&self.conn).execute_batch(sql)?;
        Ok(())
    }

    /// Shrinks the page cache to `pages` and lets it spill uncommitted pages to the
    /// write-ahead log early, so that a large transaction leaves frames behind. Tests only.
    ///
    /// # Errors
    ///
    /// A database error.
    #[cfg(any(test, feature = "test-util"))]
    pub fn shrink_page_cache(&self, pages: u32) -> Result<(), StoreError> {
        let conn = lock(&self.conn);
        conn.pragma_update(None, "cache_size", pages)?;
        conn.pragma_update(None, "cache_spill", 1)?;
        Ok(())
    }

    #[cfg(any(test, feature = "test-util"))]
    fn fault(&self, stage: Stage) -> Result<(), StoreError> {
        let armed = *lock(&self.rekey_fault);
        match armed {
            Some((fault, abort)) if fault.hits(stage) => {
                if abort {
                    std::process::abort();
                }
                Err(StoreError::Io(std::io::Error::other(
                    "injected rekey fault",
                )))
            }
            _ => Ok(()),
        }
    }

    #[cfg(not(any(test, feature = "test-util")))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn fault(&self, _stage: Stage) -> Result<(), StoreError> {
        Ok(())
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

    /// The newest `limit` audit entries about `subject` (see
    /// [`variable_audit_subject`](crate::variable_audit_subject)), newest first,
    /// leaving out entries whose action is in `exclude_actions` (at most 16 are
    /// honoured). Uses the `audit_log_subject` index, so rows about other
    /// subjects never crowd the result out. Works while sealed.
    ///
    /// # Errors
    ///
    /// A database error, [`StoreError::Integrity`] for an unknown outcome.
    pub fn audit_events_for_subject(
        &self,
        subject: &str,
        exclude_actions: &[&str],
        limit: u32,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        audit::for_subject(&lock(&self.conn), subject, exclude_actions, limit)
    }

    /// Records a failed attempt (best effort) and hands the error back.
    fn audit_failure(&self, audit_action: &str, err: StoreError) -> StoreError {
        let (outcome, detail) = failure_entry(&err);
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

    /// Runs `op` with the connection and, if unsealed, the master key, holding the
    /// `keys` read guard so the store cannot be sealed halfway. Works while sealed.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotInitialized`] without a keystore, or what `op` returns.
    pub(crate) fn with_conn_and_key<T>(
        &self,
        op: impl FnOnce(Option<&MasterKey>, &Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let keys = self.keys_read();
        let mk = match &*keys {
            KeyState::Uninitialized => return Err(StoreError::NotInitialized),
            KeyState::Sealed => None,
            KeyState::Unsealed(mk) => Some(mk),
        };
        op(mk, &lock(&self.conn))
    }

    /// The connection lock. Lock order: `kdf_gate`, `keys`, then this.
    pub(crate) fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        lock(&self.conn)
    }

    /// Runs `op` on the connection only, without the key. Lock order: `keys`, then this.
    pub(crate) fn with_conn_raw<T>(&self, op: impl FnOnce(&Connection) -> T) -> T {
        op(&lock(&self.conn))
    }

    /// The keystore's row. Read it before [`Self::derivation`] or
    /// [`Self::derivation_behind_door`]: it can wait for a backup, which holds `conn` for long,
    /// and nobody else should wait for that at the turn or the door.
    pub(crate) fn keystore_record(&self) -> Result<KeystoreRecord, StoreError> {
        KeystoreRecord::load(&lock(&self.conn))?.ok_or(StoreError::KeystoreCorrupt)
    }

    /// Checks the passphrase against `record` and unwraps the master key.
    pub(crate) fn open_keystore(
        passphrase: &Passphrase,
        record: KeystoreRecord,
        derivation: &Derivation<'_>,
    ) -> Result<(MasterKey, KeystoreRecord), StoreError> {
        let kek = derivation.derive(passphrase, &record.salt, record.params)?;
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

/// The audit outcome and fixed detail text of a failed operation.
fn failure_entry(err: &StoreError) -> (AuditOutcome, &'static str) {
    match err {
        StoreError::WrongPassphrase => (AuditOutcome::Denied, "wrong passphrase"),
        StoreError::WrongRecoveryKey => (AuditOutcome::Denied, "wrong recovery key"),
        StoreError::NoRecoveryKey => (AuditOutcome::Error, "no recovery key"),
        StoreError::KeystoreCorrupt => (AuditOutcome::Error, "keystore corrupt"),
        StoreError::RekeyRefused(_) => (AuditOutcome::Error, "rekey refused"),
        _ => (AuditOutcome::Error, "database error"),
    }
}

/// Folds the write-ahead log into the database and truncates it, so a replaced
/// wrap does not stay in the live files. Best effort; a no-op in memory. Truncating
/// does not scrub the filesystem blocks the file gave up. If SQLite reports that the
/// checkpoint was blocked or incomplete, that is logged (no secrets) and nothing else happens.
pub(crate) fn checkpoint(conn: &Connection) {
    let result = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    });
    match result {
        // In memory, `log` and `checkpointed` are -1.
        Ok((busy, log, done)) if busy != 0 || (log >= 0 && log != done) => tracing::warn!(
            "the write-ahead log could not be fully truncated (busy {busy}, {done} of {log} frames): old key material may remain in the -wal file until the next checkpoint"
        ),
        Ok(_) => {}
        Err(_) => tracing::warn!("the write-ahead log checkpoint failed"),
    }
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

    /// A flush that has emptied the queue but waits for the connection holds a seal back:
    /// otherwise the seal finds an empty queue, and the entries are lost with the process.
    #[test]
    fn a_seal_waits_for_a_flush_that_has_taken_the_queue() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(b"the original passphrase").unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let id = seraf_core::IdentityId::from_random([9; 16]);
        store.queue_withheld_for_test(id, "variable:global:::ONE", 1_800_000_000);
        let queue_is_empty = || store.withheld.lock().unwrap().len() == 0;
        assert!(!queue_is_empty());
        std::thread::scope(|s| {
            let conn = lock(&store.conn);
            let flush = s.spawn(|| store.flush_withheld());
            while !queue_is_empty() {
                std::thread::yield_now();
            }
            assert!(store.keys.try_write().is_err(), "a seal could pass it");
            drop(conn);
            flush.join().unwrap();
        });
        store.seal();
    }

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

    fn rekey_store() -> (Store, Passphrase) {
        let store = Store::open_in_memory().unwrap();
        let old = Passphrase::from_bytes(b"the original passphrase").unwrap();
        store
            .initialize(
                &old,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        (store, old)
    }

    #[test]
    fn rekey_refuses_when_the_memory_key_differs_from_the_stored_one() {
        let (store, old) = rekey_store();
        let new = Passphrase::from_bytes(b"the replacement passphrase").unwrap();
        *store.keys_write() = KeyState::Unsealed(MasterKey::generate(1).unwrap());
        assert!(matches!(
            store.rekey(
                &old,
                &new,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests()
            ),
            Err(StoreError::KeystoreCorrupt)
        ));
        // Nothing changed: the old passphrase still opens the stored key at id 1.
        store.seal();
        store.unseal(&old).unwrap();
        let record = KeystoreRecord::load(&lock(&store.conn)).unwrap().unwrap();
        assert_eq!(record.master_key_id, 1);
    }

    #[test]
    fn after_a_rekey_the_old_master_key_opens_no_value() {
        use crate::crypto::open_value;
        use seraf_core::{SecretValue, VariableName};

        let (store, old) = rekey_store();
        for (i, secured) in [false, true].into_iter().enumerate() {
            store
                .set_variable(
                    &crate::variables::Target::Global,
                    &VariableName::new(format!("VAR_{i}")).unwrap(),
                    &SecretValue::new("value".to_owned()).unwrap(),
                    secured,
                )
                .unwrap();
        }
        let (old_mk, _) =
            Store::open_keystore(&old, store.keystore_record().unwrap(), &store.derivation())
                .unwrap();
        store
            .rekey(
                &old,
                &old,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let conn = lock(&store.conn);
        let (_, blockers) = check_values(&conn, &old_mk).unwrap();
        assert_eq!(blockers.len(), 2, "the old key must open nothing");
        let blob: Vec<u8> = conn
            .query_row(
                "SELECT value_blob FROM variable_versions LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(matches!(
            open_value(&old_mk, b"any context", &blob),
            Err(StoreError::UnknownMasterKey(2))
        ));
    }

    #[test]
    fn debug_output_shows_only_the_state() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(format!("{store:?}"), "Store { state: Uninitialized, .. }");
    }
}
