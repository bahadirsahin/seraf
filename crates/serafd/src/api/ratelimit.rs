//! A limit on the log lines that a client without credentials can trigger.
//!
//! A failed handshake or a refused certificate costs the client nothing, so without a
//! limit anyone who can reach the port could fill the operator log. The first lines of
//! each window are logged; the rest are counted, and the next window starts with one line
//! saying how many were left out.

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::net::IpAddr;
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

/// Enroll calls per minute that the server answers, in total.
pub const ENROLLS_PER_MINUTE: u32 = 10;
/// Enroll calls per minute from one source (an IPv4 address or an IPv6 /56).
pub const ENROLLS_PER_SOURCE_PER_MINUTE: u32 = 3;
/// Renew calls per hour for one identity, and how many of them may come at once.
pub const RENEWS_PER_HOUR: u32 = 6;
/// The burst of the Renew limit.
pub const RENEW_BURST: u32 = 3;
/// Most keys a [`KeyedLimit`] remembers; a new key beyond that is refused.
const MAX_KEYS: usize = 10_000;

/// How fast a bucket fills and how much it holds.
#[derive(Clone, Copy, Debug)]
struct Rate {
    /// Calls that can come at once.
    burst: u32,
    /// Calls that come back over one `window`.
    per_window: u32,
    window: Duration,
}

impl Rate {
    /// One call, in the unit the level is counted in: the window in nanoseconds.
    fn unit(self) -> u128 {
        self.window.as_nanos()
    }

    fn full(self) -> u128 {
        u128::from(self.burst).saturating_mul(self.unit())
    }
}

/// The level of one bucket.
#[derive(Clone, Copy, Debug)]
struct Level {
    /// Calls left, where one call is the window in nanoseconds (no rounding is lost).
    level: u128,
    updated: Instant,
}

impl Level {
    fn full(rate: Rate, now: Instant) -> Self {
        Self {
            level: rate.full(),
            updated: now,
        }
    }

    /// Refills for the time since the last call, then takes one call if there is one.
    fn take(&mut self, rate: Rate, now: Instant) -> bool {
        // A whole window brings back `per_window` calls: `per_window` units per elapsed
        // nanosecond.
        let gained = now
            .saturating_duration_since(self.updated)
            .as_nanos()
            .saturating_mul(u128::from(rate.per_window));
        self.level = self.level.saturating_add(gained).min(rate.full());
        self.updated = now;
        if self.level >= rate.unit() {
            self.level -= rate.unit();
            true
        } else {
            false
        }
    }

    /// Whether the bucket is back to full at `now`, so that forgetting it changes nothing.
    fn is_idle(&self, rate: Rate, now: Instant) -> bool {
        let mut copy = *self;
        copy.take(rate, now);
        copy.level.saturating_add(rate.unit()) >= rate.full()
    }
}

/// A token bucket: `burst` calls at once, refilled evenly at `per_window` calls per
/// `window`.
#[derive(Debug)]
pub struct TokenBucket {
    rate: Rate,
    state: Mutex<Option<Level>>,
}

impl TokenBucket {
    /// A full bucket.
    #[must_use]
    pub fn new(burst: u32, per_window: u32, window: Duration) -> Self {
        Self {
            rate: Rate {
                burst,
                per_window,
                window,
            },
            state: Mutex::new(None),
        }
    }

    /// The limit on `Enroll` over all callers: 10 a minute, burst 10.
    #[must_use]
    pub fn enroll() -> Self {
        Self::new(
            ENROLLS_PER_MINUTE,
            ENROLLS_PER_MINUTE,
            Duration::from_secs(60),
        )
    }

    /// Takes one call from the bucket at time `now`; `false` means the limit is reached.
    #[must_use]
    pub fn take(&self, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .get_or_insert_with(|| Level::full(self.rate, now))
            .take(self.rate, now)
    }
}

/// One bucket per key, for example per source address or per identity. Buckets that are
/// full again are forgotten, so the map only holds keys that were recently active.
#[derive(Debug)]
pub struct KeyedLimit<K> {
    rate: Rate,
    state: Mutex<HashMap<K, Level>>,
}

impl<K: Eq + Hash> KeyedLimit<K> {
    /// A limit of `burst` calls at once and `per_window` calls per `window`, for each key.
    #[must_use]
    pub fn new(burst: u32, per_window: u32, window: Duration) -> Self {
        Self {
            rate: Rate {
                burst,
                per_window,
                window,
            },
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one call for `key` at time `now`; `false` means its limit is reached.
    ///
    /// If the map is full of active keys, a key that is not in it is refused.
    #[must_use]
    pub fn take(&self, key: K, now: Instant) -> bool {
        let rate = self.rate;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.len() >= MAX_KEYS && !state.contains_key(&key) {
            state.retain(|_, level| !level.is_idle(rate, now));
            if state.len() >= MAX_KEYS {
                return false;
            }
        }
        state
            .entry(key)
            .or_insert_with(|| Level::full(rate, now))
            .take(rate, now)
    }
}

/// The limit on `Enroll` per source: 3 a minute.
#[must_use]
pub fn enroll_per_source() -> KeyedLimit<IpAddr> {
    KeyedLimit::new(
        ENROLLS_PER_SOURCE_PER_MINUTE,
        ENROLLS_PER_SOURCE_PER_MINUTE,
        Duration::from_secs(60),
    )
}

/// The limit on `Renew` per identity: 6 an hour, burst 3.
#[must_use]
pub fn renew_per_identity<K: Eq + Hash>() -> KeyedLimit<K> {
    KeyedLimit::new(RENEW_BURST, RENEWS_PER_HOUR, Duration::from_secs(3600))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_keyed_limit_counts_each_key_apart() {
        let limit = KeyedLimit::new(3, 6, Duration::from_secs(3600));
        let start = Instant::now();
        for _ in 0..3 {
            assert!(limit.take("a", start));
        }
        assert!(!limit.take("a", start));
        assert!(limit.take("b", start));
        // 6 an hour is one every ten minutes.
        assert!(!limit.take("a", start + Duration::from_secs(599)));
        assert!(limit.take("a", start + Duration::from_secs(601)));
    }

    #[test]
    fn the_bucket_allows_a_burst_then_refills_evenly() {
        let bucket = TokenBucket::new(10, 10, Duration::from_secs(60));
        let start = Instant::now();
        for _ in 0..10 {
            assert!(bucket.take(start));
        }
        assert!(!bucket.take(start));
        // One call comes back every six seconds, not before.
        assert!(!bucket.take(start + Duration::from_secs(5)));
        assert!(bucket.take(start + Duration::from_secs(6)));
        assert!(!bucket.take(start + Duration::from_secs(7)));
        // A long quiet time fills it to the burst and no further.
        let later = start + Duration::from_secs(3600);
        for _ in 0..10 {
            assert!(bucket.take(later));
        }
        assert!(!bucket.take(later));
    }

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
