//! A door on new runner connections (ADR 0019): while the unsealed store derives keys (a
//! passphrase change, a rekey, a recovery key rotation, a recovery), the listener accepts nothing, so that the memory of new handshakes does not come
//! on top of the derivation.
//!
//! Closing the door waits until the handshakes in progress and the pool of connections without
//! a client certificate are empty, for a limited time; then the derivation goes on anyway.
//! Connections that are open go on as before, and new ones wait in the system's queue. The
//! store closes the door; see its `derive.rs` for the order of the locks.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use seraf_store::DerivationDoor;
use tokio::sync::watch;

use super::listener::Budget;

/// How often a closing door looks whether the pools are empty.
const LOOK_EVERY: Duration = Duration::from_millis(5);

#[derive(Debug, Default)]
struct State {
    stopping: bool,
    /// The pools that closing waits for. A cycle of the listener that is over takes its pools
    /// with it.
    pools: Vec<Weak<Budget>>,
}

/// The door. The listener asks it before it lets a connection in.
#[derive(Debug)]
pub struct Door {
    state: Mutex<State>,
    /// Only changed while `state` is locked.
    closed: watch::Sender<bool>,
    /// The most that closing waits for the pools.
    wait: Duration,
}

impl Door {
    /// An open door that waits for at most `wait` when it is closed.
    #[must_use]
    pub fn new(wait: Duration) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            closed: watch::Sender::new(false),
            wait,
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes closing wait for `pool` to be empty.
    pub(super) fn wait_for(&self, pool: &Arc<Budget>) {
        let mut state = self.state();
        state.pools.retain(|p| p.strong_count() > 0);
        state.pools.push(Arc::downgrade(pool));
    }

    /// Runs `take`, which takes a place for a new connection, if the door is open. The door
    /// cannot close meanwhile, so closing sees the place.
    pub(super) fn admit<T>(&self, take: impl FnOnce() -> T) -> Option<T> {
        let _state = self.state();
        (!*self.closed.borrow()).then(take)
    }

    /// Completes once the door is open.
    pub(super) async fn opened(&self) {
        // The sender lives as long as `self`, so the wait cannot fail.
        let _ = self.closed.subscribe().wait_for(|closed| !closed).await;
    }

    /// Completes once the door is closed.
    pub(super) async fn closed(&self) {
        let _ = self.closed.subscribe().wait_for(|closed| *closed).await;
    }

    /// The places taken in all pools.
    #[cfg(test)]
    pub(super) fn in_use(&self) -> usize {
        let state = self.state();
        let pools = state.pools.iter().filter_map(Weak::upgrade);
        pools.map(|pool| pool.in_use()).sum()
    }

    /// Whether the pools are empty, or there is no reason to wait for them.
    fn may_go_on(&self) -> bool {
        let state = self.state();
        state.stopping
            || state
                .pools
                .iter()
                .filter_map(Weak::upgrade)
                .all(|pool| pool.in_use() == 0)
    }

    /// Closes the door and waits for the pools. It blocks the thread: not for async code.
    fn shut(self: &Arc<Self>) -> Closed {
        {
            let _state = self.state();
            self.closed.send_replace(true);
        }
        let closed = Closed(Arc::clone(self));
        let end = Instant::now() + self.wait;
        while !self.may_go_on() && Instant::now() < end {
            std::thread::sleep(LOOK_EVERY);
        }
        closed
    }
}

/// The door is closed until this is dropped.
struct Closed(Arc<Door>);

impl Drop for Closed {
    fn drop(&mut self) {
        let _state = self.0.state();
        self.0.closed.send_replace(false);
    }
}

/// What the store sees of a [`Door`].
pub(super) struct StoreDoor(pub(super) Arc<Door>);

impl DerivationDoor for StoreDoor {
    fn close(&self) -> Box<dyn Send> {
        Box::new(self.0.shut())
    }

    fn stop(&self) {
        self.0.state().stopping = true;
    }
}
