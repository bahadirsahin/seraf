//! The one way the store derives a key from a passphrase (Argon2id, 128 MiB with the
//! recommended parameters).
//!
//! Each derivation holds the turn for large memory, which the password checks share
//! (`seraf_auth::turn`). An operation on an unsealed store (a passphrase change, a rekey, a
//! recovery key rotation, a recovery) also closes the door to new callers first, and keeps it
//! closed for all of its derivations.
//!
//! # Lock order
//!
//! 1. `kdf_gate`: one operation that derives, or one seal, at a time.
//! 2. The door (not for an unseal, an init or the recovery of a sealed store: the port is closed
//!    then). Closing it can wait, for a limited time,
//!    for new callers that are being let in; they may need `keys` or `conn`, so neither is held
//!    then. A stop ([`Store::begin_stop`](crate::Store::begin_stop)) ends the wait.
//! 3. The turn. It waits for at most the one password check that is running.
//! 4. The derivation. The turn and the door are given back, and only then the locks for the
//!    change are taken: `keys`, then `conn`.
//!
//! A backup holds `conn` for long. So whatever an operation needs from the database is read before
//! the door closes, and the door and the turn are given back before a failure is recorded:
//! otherwise new callers would wait for the backup too. Between the two derivations of one
//! operation only `keys` is read, for a moment. That is safe: whoever holds it never waits for
//! `kdf_gate`, the door or the turn.

use std::sync::{Arc, PoisonError};

use seraf_auth::turn::TurnGuard;

use crate::error::StoreError;
use crate::kdf::{KdfParams, Kek, derive_kek};
use crate::passphrase::Passphrase;
use crate::store::Store;

/// Holds new callers back while an unsealed store derives keys. The server
/// implements it for its runner API.
pub trait DerivationDoor: Send + Sync {
    /// Closes the door and waits, for a limited time, until those who are being let in are
    /// through. The door opens again when the returned value is dropped.
    fn close(&self) -> Box<dyn Send>;

    /// The process is stopping: a wait in [`Self::close`] ends, and later ones do not start.
    fn stop(&self);
}

/// The right to derive keys, held until this is dropped.
pub(crate) struct Derivation<'a> {
    // Declared before the door, so that it is given back first.
    _turn: TurnGuard<'a>,
    _door: Option<Box<dyn Send>>,
}

impl Derivation<'_> {
    /// Derives the key-encryption key from `passphrase`.
    #[allow(clippy::unused_self)] // Only a holder of the turn may derive.
    pub(crate) fn derive(
        &self,
        passphrase: &Passphrase,
        salt: &[u8],
        params: KdfParams,
    ) -> Result<Kek, StoreError> {
        derive_kek(passphrase, salt, params)
    }
}

impl Store {
    /// The turn for large memory, for whoever else needs much of it at once: the password
    /// checks of the admin accounts.
    #[must_use]
    pub fn turn(&self) -> Arc<seraf_auth::turn::Turn> {
        Arc::clone(&self.turn)
    }

    /// Sets the door that the operations on an unsealed store close while they derive.
    pub fn set_door(&self, door: Arc<dyn DerivationDoor>) {
        *self.door.lock().unwrap_or_else(PoisonError::into_inner) = Some(door);
    }

    pub(crate) fn door(&self) -> Option<Arc<dyn DerivationDoor>> {
        self.door
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Waits for the turn. The caller holds `kdf_gate`.
    pub(crate) fn derivation(&self) -> Derivation<'_> {
        Derivation {
            _turn: self.turn.store(),
            _door: None,
        }
    }

    /// Closes the door, then waits for the turn. The caller holds `kdf_gate`.
    pub(crate) fn derivation_behind_door(&self) -> Derivation<'_> {
        let door = self.door().map(|door| door.close());
        Derivation {
            _turn: self.turn.store(),
            _door: door,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use seraf_auth::password::{Hasher, PasswordParams};

    use super::*;
    use crate::kdf::KdfParams;
    use crate::recovery::RecoveryKey;

    /// A door that notes what happens to it.
    #[derive(Default)]
    struct Door(Arc<Mutex<Vec<&'static str>>>);

    struct Opens(Arc<Mutex<Vec<&'static str>>>);

    impl Drop for Opens {
        fn drop(&mut self) {
            self.0.lock().unwrap().push("open");
        }
    }

    impl DerivationDoor for Door {
        fn close(&self) -> Box<dyn Send> {
            self.0.lock().unwrap().push("close");
            Box::new(Opens(Arc::clone(&self.0)))
        }

        fn stop(&self) {
            self.0.lock().unwrap().push("stop");
        }
    }

    fn pass(n: u8) -> Passphrase {
        Passphrase::from_bytes(format!("a long enough test passphrase {n}").as_bytes()).unwrap()
    }

    fn store() -> (Store, Arc<Mutex<Vec<&'static str>>>) {
        let store = Store::open_in_memory().unwrap();
        let door = Door::default();
        let seen = Arc::clone(&door.0);
        store.set_door(Arc::new(door));
        store
            .initialize(
                &pass(0),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        (store, seen)
    }

    fn taken(seen: &Mutex<Vec<&'static str>>) -> Vec<&'static str> {
        std::mem::take(&mut *seen.lock().unwrap())
    }

    #[test]
    fn every_derivation_of_an_unsealed_store_closes_the_door_and_it_opens_again() {
        let params = KdfParams::insecure_for_tests();
        let (store, seen) = store();
        store.seal();
        store.unseal(&pass(0)).unwrap();
        assert_eq!(taken(&seen), [] as [&str; 0], "not while it is sealed");
        let recovery = RecoveryKey::generate().unwrap();
        store.rotate_recovery_key(&pass(0), &recovery).unwrap();
        assert_eq!(taken(&seen), ["close", "open"]);
        store.recover(&recovery, &pass(0), params).unwrap();
        assert_eq!(taken(&seen), ["close", "open"]);
        store.seal();
        store.recover(&recovery, &pass(0), params).unwrap();
        assert_eq!(taken(&seen), [] as [&str; 0], "not while it is sealed");

        store.change_passphrase(&pass(0), &pass(1), params).unwrap();
        assert_eq!(taken(&seen), ["close", "open"], "once for both derivations");
        assert!(store.change_passphrase(&pass(0), &pass(2), params).is_err());
        assert_eq!(taken(&seen), ["close", "open"], "open again after an error");

        store
            .rekey(
                &pass(1),
                &pass(2),
                &RecoveryKey::generate().unwrap(),
                params,
            )
            .unwrap();
        assert_eq!(taken(&seen), ["close", "open"]);
        assert!(
            store
                .rekey(
                    &pass(0),
                    &pass(3),
                    &RecoveryKey::generate().unwrap(),
                    params
                )
                .is_err()
        );
        assert_eq!(taken(&seen), ["close", "open"]);
    }

    /// A backup holds the database for long. The operation waits for it before it closes the
    /// door, so new callers don't wait for the backup.
    #[test]
    fn the_door_stays_open_while_the_database_is_busy() {
        let params = KdfParams::insecure_for_tests();
        let (store, seen) = store();
        let recovery = RecoveryKey::generate().unwrap();
        let change = || store.change_passphrase(&pass(0), &pass(0), params);
        let rekey = || {
            store
                .rekey(&pass(0), &pass(0), &recovery, params)
                .map(|_| ())
        };
        let rotate = || store.rotate_recovery_key(&pass(0), &recovery).map(|_| ());
        // After the rotation, so that the recovery key is the right one.
        let recover = || store.recover(&recovery, &pass(0), params).map(|_| ());
        let operations: [&(dyn Fn() -> Result<(), StoreError> + Sync); 4] =
            [&change, &rekey, &rotate, &recover];
        for operation in operations {
            thread::scope(|s| {
                let busy = store.lock_conn();
                let running = s.spawn(operation);
                thread::sleep(std::time::Duration::from_millis(200));
                assert_eq!(taken(&seen), [] as [&str; 0]);
                // A password check gets the turn meanwhile.
                drop(store.turn().check());
                drop(busy);
                running.join().unwrap().unwrap();
            });
            assert_eq!(taken(&seen), ["close", "open"]);
        }
    }

    #[test]
    fn the_door_and_the_turn_are_given_back_in_a_panic() {
        let (store, seen) = store();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _derivation = store.derivation_behind_door();
            panic!("while deriving");
        }));
        assert!(panicked.is_err());
        assert_eq!(taken(&seen), ["close", "open"]);
        drop(store.turn().check());
    }

    #[test]
    fn a_stop_is_told_to_the_door() {
        let (store, seen) = store();
        store.begin_stop();
        assert_eq!(taken(&seen), ["stop"]);
    }

    /// Sign-ins that never stop checking passwords neither block the operations nor
    /// deadlock with them.
    #[test]
    fn a_change_and_a_rekey_go_through_while_passwords_are_checked() {
        let params = KdfParams::insecure_for_tests();
        let (store, _seen) = store();
        let hasher =
            Hasher::new_sharing(PasswordParams::insecure_for_tests(), store.turn()).unwrap();
        let done = AtomicBool::new(false);
        thread::scope(|s| {
            let checks: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        while !done.load(Ordering::SeqCst) {
                            assert!(hasher.verify_dummy("guess").is_ok());
                        }
                    })
                })
                .collect();
            for n in 0..10 {
                store
                    .change_passphrase(&pass(n * 2), &pass(n * 2 + 1), params)
                    .unwrap();
                store
                    .rekey(
                        &pass(n * 2 + 1),
                        &pass(n * 2 + 2),
                        &RecoveryKey::generate().unwrap(),
                        params,
                    )
                    .unwrap();
            }
            done.store(true, Ordering::SeqCst);
            for check in checks {
                check.join().unwrap();
            }
        });
    }
}
