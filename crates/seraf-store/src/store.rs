//! The store: seal state and the key lifecycle (initialize, unseal, seal, change passphrase).

use std::fmt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use rusqlite::Connection;

use crate::crypto::{MasterKey, random, unwrap_master_key, wrap_master_key};
use crate::db;
use crate::error::StoreError;
use crate::kdf::{KdfParams, Kek, SALT_LEN, derive_kek};
use crate::keystore::KeystoreRecord;
use crate::passphrase::Passphrase;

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
        })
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

    /// Creates the keystore: a new random master key wrapped under `passphrase`.
    ///
    /// The store ends up unsealed.
    ///
    /// # Errors
    ///
    /// [`StoreError::AlreadyInitialized`] if a keystore exists,
    /// [`StoreError::Passphrase`] if the passphrase is too short, and
    /// [`StoreError::Random`] / [`StoreError::KdfMemory`] on resource failures.
    pub fn initialize(&self, passphrase: &Passphrase, params: KdfParams) -> Result<(), StoreError> {
        let _gate = lock(&self.kdf_gate);
        if self.state() != SealState::Uninitialized {
            return Err(StoreError::AlreadyInitialized);
        }
        passphrase.check_new()?;

        let salt: [u8; SALT_LEN] = random()?;
        let mk = MasterKey::generate(INITIAL_MASTER_KEY_ID)?;
        let kek = derive_kek(passphrase, &salt, params)?;
        let record = wrap_record(&kek, &mk, params, &salt)?;

        let mut keys = self.keys_write();
        if !matches!(*keys, KeyState::Uninitialized) {
            return Err(StoreError::AlreadyInitialized);
        }
        record.insert(&lock(&self.conn))?;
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
        *self.keys_write() = KeyState::Unsealed(mk);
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
        keys.seal_state()
    }

    /// Re-wraps the master key under a new passphrase, salt and parameters.
    ///
    /// Stored values are untouched. The seal state does not change. Copies of
    /// the database taken earlier still open with the old passphrase.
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
        let (mk, _old) = self.open_keystore(current)?;
        new.check_new()?;

        let salt: [u8; SALT_LEN] = random()?;
        let kek = derive_kek(new, &salt, params)?;
        let record = wrap_record(&kek, &mk, params, &salt)?;
        // The keys guard is held across the write so no data operation sees a half state.
        let _keys = self.keys_write();
        record.update(&lock(&self.conn))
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
        let keys = self.keys_read();
        match &*keys {
            KeyState::Uninitialized => Err(StoreError::NotInitialized),
            KeyState::Sealed => Err(StoreError::Sealed),
            KeyState::Unsealed(mk) => op(mk, &mut lock(&self.conn)),
        }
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
            .initialize(&old, KdfParams::insecure_for_tests())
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
    fn debug_output_shows_only_the_state() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(format!("{store:?}"), "Store { state: Uninitialized, .. }");
    }
}
