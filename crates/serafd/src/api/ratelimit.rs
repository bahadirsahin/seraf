//! A limit on the log lines that a client without credentials can trigger.
//!
//! A failed handshake or a refused certificate costs the client nothing, so without a
//! limit anyone who can reach the port could fill the operator log. The first lines of
//! each window are logged; the rest are counted, and the next window starts with one line
//! saying how many were left out.

use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tracing::info;

/// Lines per window that the production limiter logs.
pub const LINES_PER_MINUTE: u32 = 20;

/// At most `max` lines per `window`.
#[derive(Debug)]
pub struct LogLimiter {
    max: u32,
    window: Duration,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    started: Option<Instant>,
    logged: u32,
    suppressed: u64,
}

impl LogLimiter {
    /// A limiter that lets `max` lines through per `window`.
    #[must_use]
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            state: Mutex::new(State {
                started: None,
                logged: 0,
                suppressed: 0,
            }),
        }
    }

    /// The limiter for handshake failures: 20 lines a minute.
    #[must_use]
    pub fn per_minute() -> Self {
        Self::new(LINES_PER_MINUTE, Duration::from_secs(60))
    }

    /// Decides about one line at time `now`. `None` means leave it out; `Some(n)` means
    /// log it, and `n` lines were left out in the window before.
    #[must_use]
    pub fn check(&self, now: Instant) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut missed = 0;
        let expired = state
            .started
            .is_none_or(|started| now.saturating_duration_since(started) >= self.window);
        if expired {
            missed = state.suppressed;
            *state = State {
                started: Some(now),
                logged: 0,
                suppressed: 0,
            };
        }
        if state.logged < self.max {
            state.logged += 1;
            Some(missed)
        } else {
            state.suppressed += 1;
            None
        }
    }

    /// Logs `line` at info level unless the window is used up.
    pub fn info(&self, line: &fmt::Arguments<'_>) {
        if let Some(missed) = self.check(Instant::now()) {
            if missed > 0 {
                info!(
                    "{missed} more lines about failed handshakes and refused certificates were left out in the last minute"
                );
            }
            info!("{line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_over_the_limit_are_counted_and_reported_in_the_next_window() {
        let limiter = LogLimiter::new(3, Duration::from_secs(60));
        let start = Instant::now();
        for _ in 0..3 {
            assert_eq!(limiter.check(start), Some(0));
        }
        for _ in 0..5 {
            assert!(limiter.check(start + Duration::from_secs(10)).is_none());
        }
        // The next window opens with the count of what was left out.
        assert_eq!(limiter.check(start + Duration::from_secs(61)), Some(5));
        assert_eq!(limiter.check(start + Duration::from_secs(62)), Some(0));
    }

    #[test]
    fn a_quiet_minute_resets_the_limit() {
        let limiter = LogLimiter::new(1, Duration::from_secs(60));
        let start = Instant::now();
        assert!(limiter.check(start).is_some());
        assert!(limiter.check(start).is_none());
        assert_eq!(limiter.check(start + Duration::from_secs(120)), Some(1));
        assert!(limiter.check(start + Duration::from_secs(121)).is_none());
    }
}
