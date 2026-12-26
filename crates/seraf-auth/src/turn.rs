//! One turn for the work that needs a lot of memory: a password check (Argon2id, 64 MiB) and
//! the store's key derivation (128 MiB). At most one of them runs at a time, so that they never
//! add up (ADR 0020).
//!
//! The store goes first: while it waits, no new password check starts, so it waits for at most
//! the one that is running. A turn is given back when its guard is dropped, also in a panic.
//! Whoever holds a turn may wait only for a lock whose holder never waits for the turn (for the
//! store, see its `derive.rs`).

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

#[derive(Debug, Default)]
struct State {
    held: bool,
    /// Store callers that wait. Password checks wait behind them.
    store_waiting: usize,
}

/// The turn. Share one between everything that runs in the process.
#[derive(Debug, Default)]
pub struct Turn {
    state: Mutex<State>,
    freed: Condvar,
}

/// The turn, held until this is dropped.
#[derive(Debug)]
#[must_use = "the turn is given back when the guard is dropped"]
pub struct TurnGuard<'a> {
    turn: &'a Turn,
}

impl Turn {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for the turn for a key derivation of the store, ahead of password checks.
    pub fn store(&self) -> TurnGuard<'_> {
        let mut state = self.state();
        state.store_waiting += 1;
        let mut state = self
            .freed
            .wait_while(state, |s| s.held)
            .unwrap_or_else(PoisonError::into_inner);
        state.store_waiting -= 1;
        state.held = true;
        TurnGuard { turn: self }
    }

    /// Waits for the turn for a password check, behind the store.
    pub fn check(&self) -> TurnGuard<'_> {
        let mut state = self
            .freed
            .wait_while(self.state(), |s| s.held || s.store_waiting > 0)
            .unwrap_or_else(PoisonError::into_inner);
        state.held = true;
        TurnGuard { turn: self }
    }

    /// Store callers that wait now, for tests.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn store_waiting(&self) -> usize {
        self.state().store_waiting
    }
}

impl Drop for TurnGuard<'_> {
    fn drop(&mut self) {
        self.turn.state().held = false;
        self.turn.freed.notify_all();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::Duration;

    use super::*;

    #[test]
    fn there_are_never_two_holders() {
        let turn = Turn::default();
        let holders = AtomicUsize::new(0);
        thread::scope(|s| {
            for i in 0..8 {
                let (turn, holders) = (&turn, &holders);
                s.spawn(move || {
                    for _ in 0..200 {
                        let _turn = if i % 4 == 0 {
                            turn.store()
                        } else {
                            turn.check()
                        };
                        assert_eq!(holders.fetch_add(1, Ordering::SeqCst), 0);
                        thread::yield_now();
                        holders.fetch_sub(1, Ordering::SeqCst);
                    }
                });
            }
        });
    }

    #[test]
    fn the_store_goes_before_waiting_password_checks() {
        let turn = Arc::new(Turn::default());
        let (order, got) = mpsc::channel();
        let running = turn.check();
        let waiter = |store: bool| {
            let (turn, order) = (Arc::clone(&turn), order.clone());
            thread::spawn(move || {
                let _turn = if store { turn.store() } else { turn.check() };
                order.send(store).unwrap();
            })
        };
        let first = waiter(false);
        // Time for the check to queue up; if it has not, the order is the same.
        thread::sleep(Duration::from_millis(50));
        let second = waiter(true);
        while turn.store_waiting() == 0 {
            thread::sleep(Duration::from_millis(1));
        }
        drop(running);
        first.join().unwrap();
        second.join().unwrap();
        assert!(got.recv().unwrap(), "the store goes first");
        assert!(!got.recv().unwrap());
    }

    #[test]
    fn a_turn_is_given_back_after_an_error_and_a_panic() {
        let turn = Turn::default();
        let fails = || -> Result<(), ()> {
            let _turn = turn.store();
            Err(())
        };
        assert!(fails().is_err());
        for store in [true, false] {
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _turn = if store { turn.store() } else { turn.check() };
                panic!("inside the turn");
            }));
            assert!(panicked.is_err());
        }
        // Both kinds get it again; a turn that was kept would hang here.
        drop(turn.store());
        drop(turn.check());
    }
}
