//! The time that [`super::IssuerKeys`] reads, as a parameter so that tests control it.
//!
//! Two clocks matter. The monotonic one cannot be set, but stands still while the machine is
//! suspended. The wall clock keeps running through a suspend, but can be set back. The age of a
//! key set is the larger of the two ages, so neither a suspended machine nor a clock set back
//! can make old keys last longer.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A source of time and of waiting.
pub trait Clock: Send + Sync + 'static {
    /// The monotonic time since a start of the clock's own choosing.
    fn mono(&self) -> Duration;

    /// The wall-clock time, in Unix seconds.
    fn wall(&self) -> i64;

    /// Completes once [`Clock::mono`] has reached `deadline`. Tokio's timers drive it in
    /// production; a test clock completes it when the test moves the time.
    fn sleep_until(&self, deadline: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// The real time.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// A clock that starts now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn mono(&self) -> Duration {
        self.start.elapsed()
    }

    fn wall(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0)
    }

    fn sleep_until(&self, deadline: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let left = deadline.saturating_sub(self.mono());
        Box::pin(tokio::time::sleep(left))
    }
}

/// A clock that moves only when a test says so. It exists in test builds only.
#[cfg(test)]
pub(crate) struct FakeClock {
    mono: tokio::sync::watch::Sender<Duration>,
    wall: std::sync::Mutex<i64>,
}

#[cfg(test)]
impl FakeClock {
    /// Starts at monotonic zero and the given Unix time.
    pub(crate) fn new(wall: i64) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            mono: tokio::sync::watch::channel(Duration::ZERO).0,
            wall: std::sync::Mutex::new(wall),
        })
    }

    /// Moves both clocks forward.
    pub(crate) fn advance(&self, by: Duration) {
        self.advance_wall_only(by);
        self.advance_mono_only(by);
    }

    /// Moves the monotonic clock only: a clock that is set back, seen from the other side.
    pub(crate) fn advance_mono_only(&self, by: Duration) {
        self.mono.send_modify(|m| *m += by);
    }

    /// Moves the wall clock only: a machine that was suspended.
    pub(crate) fn advance_wall_only(&self, by: Duration) {
        let mut wall = self
            .wall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *wall += i64::try_from(by.as_secs()).unwrap_or(0);
    }

    /// Sets the wall clock back by `by`.
    pub(crate) fn set_wall_back(&self, by: Duration) {
        let mut wall = self
            .wall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *wall -= i64::try_from(by.as_secs()).unwrap_or(0);
    }
}

#[cfg(test)]
impl Clock for FakeClock {
    fn mono(&self) -> Duration {
        *self.mono.borrow()
    }

    fn wall(&self) -> i64 {
        *self
            .wall
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn sleep_until(&self, deadline: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let mut rx = self.mono.subscribe();
        Box::pin(async move {
            loop {
                if *rx.borrow_and_update() >= deadline {
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        })
    }
}
