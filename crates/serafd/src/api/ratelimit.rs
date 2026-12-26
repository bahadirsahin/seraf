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
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::info;

use super::listener::{Full, source_of};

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

/// How long a source that got its line gets no other one.
const SOURCE_LINE_WINDOW: Duration = Duration::from_secs(60);
/// Most sources that [`SourceLines`] remembers.
const MAX_SOURCE_LINES: usize = 64;

/// One line a minute for each source. It remembers a source for a minute and at most
/// [`MAX_SOURCE_LINES`] of them; one more than that gets no line, so that a flood can neither
/// make the table grow nor fill the log.
#[derive(Debug, Default)]
struct SourceLines(Mutex<HashMap<IpAddr, Instant>>);

impl SourceLines {
    /// Whether `source` gets a line at time `now`.
    fn check(&self, source: IpAddr, now: Instant) -> bool {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|_, at| now.saturating_duration_since(*at) < SOURCE_LINE_WINDOW);
        if seen.contains_key(&source) || seen.len() >= MAX_SOURCE_LINES {
            return false;
        }
        seen.insert(source, now);
        true
    }
}

/// The log lines about connections that are not served. A line that tells an operator which limit
/// was reached has a limiter of its own, so that a flood of one kind never hides another kind.
/// Such lines are left out without a count: the ones before them in that minute say it already.
#[derive(Debug)]
pub struct AcceptLog {
    /// Shared with the certificate check: failed handshakes and refused certificates.
    shared: Arc<LogLimiter>,
    pool_full: LogLimiter,
    no_place: LogLimiter,
    no_permit: LogLimiter,
    source_full: SourceLines,
}

impl AcceptLog {
    /// The limiters of one listener; `shared` is the one for all other lines.
    #[must_use]
    pub fn new(shared: Arc<LogLimiter>) -> Self {
        Self {
            shared,
            pool_full: LogLimiter::per_minute(),
            no_place: LogLimiter::per_minute(),
            no_permit: LogLimiter::per_minute(),
            source_full: SourceLines::default(),
        }
    }

    /// A line of any other kind, under the shared limit.
    pub fn other(&self, line: &fmt::Arguments<'_>) {
        self.shared.info(line);
    }

    /// The connection was refused before its handshake: `full` says why, and one source may have
    /// `per_source` places.
    pub fn no_handshake(&self, from: IpAddr, full: Full, per_source: usize) {
        match full {
            Full::Source => self.source_full(from, per_source),
            Full::Pool => self.pool_full(from),
        }
    }

    /// The connection was refused: every place for a handshake is taken.
    fn pool_full(&self, from: IpAddr) {
        if self.pool_full.check(Instant::now()).is_some() {
            info!("refused a connection from {from}: too many handshakes are in progress");
        }
    }

    /// The connection was refused: its source has all `max` places for handshakes that one
    /// source may have.
    fn source_full(&self, from: IpAddr, max: usize) {
        if self.source_full.check(source_of(from), Instant::now()) {
            info!(
                "refused a connection from {from}: {max} handshakes from this source are already in progress. If many runners share this address, start them a few seconds apart"
            );
        }
    }

    /// The connection was dropped: it has a client certificate, waited for a place among the
    /// connections that have one and got none.
    pub fn no_permit(&self, from: IpAddr) {
        if self.no_permit.check(Instant::now()).is_some() {
            info!(
                "dropped a connection from {from}: no free slot among the connections with a client certificate"
            );
        }
    }

    /// The connection was dropped: it waited for a place among those without a client
    /// certificate and got none.
    pub fn no_place(&self, from: IpAddr, waited: Duration) {
        if self.no_place.check(Instant::now()).is_some() {
            info!(
                "dropped a connection from {from}: no free place for connections without a client certificate after {} seconds",
                waited.as_secs()
            );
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
/// What a source is told to wait when the key map is full: nothing in the map says when
/// a slot frees up, so this is a fixed guess of one minute.
pub const FULL_MAP_RETRY_SECS: u64 = 60;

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

    /// Whole seconds, at least 1 and rounded up, until a bucket at `level` holds one
    /// call. The bucket gains `per_window` units per nanosecond, so the wait in
    /// nanoseconds is the missing units divided by that, rounded up. The arithmetic is
    /// all `u128` integer, and a bucket that never refills waits `u64::MAX` seconds.
    fn wait_secs(self, level: u128) -> u64 {
        let missing = self.unit().saturating_sub(level);
        let per_window = u128::from(self.per_window);
        // Round up: any remainder needs one more nanosecond.
        let nanos = if per_window == 0 {
            u128::MAX
        } else {
            missing.div_ceil(per_window)
        };
        u64::try_from(nanos.div_ceil(1_000_000_000).max(1)).unwrap_or(u64::MAX)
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
    /// If there is none, the error is the whole seconds (at least 1, rounded up) until
    /// there will be one.
    fn try_take(&mut self, rate: Rate, now: Instant) -> Result<(), u64> {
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
            Ok(())
        } else {
            Err(rate.wait_secs(self.level))
        }
    }

    fn take(&mut self, rate: Rate, now: Instant) -> bool {
        self.try_take(rate, now).is_ok()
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

    /// The limit on `Enroll` over all callers: `per_minute` a minute, burst `per_minute`
    /// (the default is [`ENROLLS_PER_MINUTE`]).
    #[must_use]
    pub fn enroll(per_minute: u32) -> Self {
        Self::new(per_minute, per_minute, Duration::from_secs(60))
    }

    /// Takes one call from the bucket at time `now`; `false` means the limit is reached.
    #[must_use]
    pub fn take(&self, now: Instant) -> bool {
        self.try_take(now).is_ok()
    }

    /// Takes one call from the bucket at time `now`. If the limit is reached, the error
    /// is the whole seconds to wait until the next call can succeed (at least 1, rounded
    /// up).
    ///
    /// # Errors
    ///
    /// The seconds to wait.
    pub fn try_take(&self, now: Instant) -> Result<(), u64> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .get_or_insert_with(|| Level::full(self.rate, now))
            .try_take(self.rate, now)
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
        self.try_take(key, now).is_ok()
    }

    /// Takes one call for `key` at time `now`. If its limit is reached, the error is the
    /// whole seconds to wait (at least 1, rounded up); a key refused because the map is
    /// full gets [`FULL_MAP_RETRY_SECS`].
    ///
    /// # Errors
    ///
    /// The seconds to wait.
    pub fn try_take(&self, key: K, now: Instant) -> Result<(), u64> {
        let rate = self.rate;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.len() >= MAX_KEYS && !state.contains_key(&key) {
            state.retain(|_, level| !level.is_idle(rate, now));
            if state.len() >= MAX_KEYS {
                return Err(FULL_MAP_RETRY_SECS);
            }
        }
        state
            .entry(key)
            .or_insert_with(|| Level::full(rate, now))
            .try_take(rate, now)
    }
}

/// The limit on `Enroll` per source: `per_minute` a minute, burst `per_minute` (the
/// default is [`ENROLLS_PER_SOURCE_PER_MINUTE`]).
#[must_use]
pub fn enroll_per_source(per_minute: u32) -> KeyedLimit<IpAddr> {
    KeyedLimit::new(per_minute, per_minute, Duration::from_secs(60))
}

/// The limit on `Renew` per identity: 6 an hour, burst 3.
#[must_use]
pub fn renew_per_identity<K: Eq + Hash>() -> KeyedLimit<K> {
    KeyedLimit::new(RENEW_BURST, RENEWS_PER_HOUR, Duration::from_secs(3600))
}

/// Requests in progress per key (for example per identity): at most `max` at a time.
///
/// The map holds only keys that have a request waiting or running. Every such request
/// counts as a user of its key's slot, and the slot goes away with its last user, so the
/// map cannot grow without bound. The count and the map are changed under one mutex that
/// is never held across an await, so a request that arrives while the last one leaves
/// either finds the slot, which then stays, or makes a new one: two requests of one key
/// never see two different slots while one of them holds a permit.
#[derive(Debug)]
pub struct InFlightPerKey<K> {
    max: usize,
    slots: Mutex<HashMap<K, Slot>>,
}

#[derive(Debug)]
struct Slot {
    permits: Arc<Semaphore>,
    /// Requests that wait for or hold a permit of this slot.
    users: usize,
}

/// Why [`InFlightPerKey::acquire`] gave no permit: the wait ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitedTooLong;

/// A permit of one key. Dropping it, in whatever way, frees the permit and, for the last
/// user of a key, the key's slot.
#[derive(Debug)]
pub struct KeyPermit<K: Eq + Hash> {
    // Field order is drop order: the permit goes before the registration.
    _permit: OwnedSemaphorePermit,
    _registration: Registration<K>,
}

/// One user of a slot. It exists from before the wait starts, so a request that is
/// cancelled while it waits gives its place up too.
#[derive(Debug)]
struct Registration<K: Eq + Hash> {
    owner: Arc<InFlightPerKey<K>>,
    key: K,
}

impl<K: Eq + Hash> Drop for Registration<K> {
    fn drop(&mut self) {
        let mut slots = self
            .owner
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(&self.key) {
            slot.users = slot.users.saturating_sub(1);
            if slot.users == 0 {
                slots.remove(&self.key);
            }
        }
    }
}

impl<K: Eq + Hash + Clone> InFlightPerKey<K> {
    /// A limit of `max` requests at a time for each key.
    #[must_use]
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            slots: Mutex::new(HashMap::new()),
        })
    }

    /// Waits up to `wait` for a permit of `key`.
    ///
    /// # Errors
    ///
    /// [`WaitedTooLong`] if the wait ran out.
    pub async fn acquire(
        self: &Arc<Self>,
        key: K,
        wait: Duration,
    ) -> Result<KeyPermit<K>, WaitedTooLong> {
        let permits = {
            let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            let slot = slots.entry(key.clone()).or_insert_with(|| Slot {
                permits: Arc::new(Semaphore::new(self.max)),
                users: 0,
            });
            slot.users += 1;
            Arc::clone(&slot.permits)
        };
        // From here on, every way out drops the registration.
        let registration = Registration {
            owner: Arc::clone(self),
            key,
        };
        match tokio::time::timeout(wait, permits.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(KeyPermit {
                _permit: permit,
                _registration: registration,
            }),
            // The semaphore is never closed, so an error here is the wait running out
            // for all practical purposes; either way no permit was given.
            Ok(Err(_)) | Err(_) => Err(WaitedTooLong),
        }
    }

    /// How many keys have a request waiting or running.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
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

    // The wait comes from the bucket, in whole seconds, rounded up, at least 1.
    #[test]
    fn the_enroll_bucket_says_how_long_to_wait() {
        let bucket = TokenBucket::enroll(ENROLLS_PER_MINUTE);
        let start = Instant::now();
        for _ in 0..10 {
            assert_eq!(bucket.try_take(start), Ok(()));
        }
        // One call comes back every six seconds.
        assert_eq!(bucket.try_take(start), Err(6));
        // The wait counts down as time passes (time only moves forward here).
        assert_eq!(bucket.try_take(start + Duration::from_nanos(1)), Err(6));
        assert_eq!(
            bucket.try_take(start + Duration::from_millis(5_000)),
            Err(1)
        );
        assert_eq!(
            bucket.try_take(start + Duration::from_millis(5_999)),
            Err(1)
        );
        assert_eq!(bucket.try_take(start + Duration::from_secs(6)), Ok(()));
        // Just taken: the next one is six seconds away again.
        assert_eq!(bucket.try_take(start + Duration::from_secs(6)), Err(6));
    }

    // A configured rate sets both the burst and the wait.
    #[test]
    fn the_configured_enroll_rates_set_the_burst_and_the_wait() {
        let start = Instant::now();
        let total = TokenBucket::enroll(5);
        for _ in 0..5 {
            assert_eq!(total.try_take(start), Ok(()));
        }
        assert_eq!(total.try_take(start), Err(12));
        let one = enroll_per_source(1);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(one.try_take(ip, start), Ok(()));
        assert_eq!(one.try_take(ip, start), Err(60));
        let many = enroll_per_source(60);
        for _ in 0..60 {
            assert_eq!(many.try_take(ip, start), Ok(()));
        }
        assert_eq!(many.try_take(ip, start), Err(1));
    }

    #[test]
    fn the_keyed_limit_says_how_long_to_wait_for_each_key() {
        let limit = renew_per_identity();
        let start = Instant::now();
        for _ in 0..3 {
            assert_eq!(limit.try_take("a", start), Ok(()));
        }
        // 6 an hour: one call every ten minutes.
        assert_eq!(limit.try_take("a", start), Err(600));
        assert_eq!(
            limit.try_take("a", start + Duration::from_secs(599)),
            Err(1)
        );
        assert_eq!(
            limit.try_take("a", start + Duration::from_millis(599_001)),
            Err(1)
        );
        assert_eq!(
            limit.try_take("a", start + Duration::from_secs(600)),
            Ok(())
        );
        // Another key has its own bucket.
        assert_eq!(limit.try_take("b", start), Ok(()));
    }

    #[test]
    fn a_wait_that_is_not_whole_seconds_is_rounded_up() {
        // 7 calls a minute: 8.571428571... seconds for one call.
        let bucket = TokenBucket::new(1, 7, Duration::from_secs(60));
        let start = Instant::now();
        assert_eq!(bucket.try_take(start), Ok(()));
        assert_eq!(bucket.try_take(start), Err(9));
        assert_eq!(bucket.try_take(start + Duration::from_secs(8)), Err(1));
        assert_eq!(
            bucket.try_take(start + Duration::from_millis(8_571)),
            Err(1)
        );
        assert_eq!(
            bucket.try_take(start + Duration::from_nanos(8_571_428_572)),
            Ok(())
        );
    }

    #[test]
    fn the_wait_cannot_overflow() {
        // The largest window and burst the types allow.
        let bucket = TokenBucket::new(u32::MAX, 1, Duration::from_secs(u64::MAX));
        let start = Instant::now();
        assert_eq!(bucket.try_take(start), Ok(()));
        for _ in 0..3 {
            let _ = bucket.try_take(start);
        }
        // A bucket that never refills waits as long as can be said.
        let never = TokenBucket::new(1, 0, Duration::from_secs(60));
        assert_eq!(never.try_take(start), Ok(()));
        assert_eq!(never.try_take(start), Err(u64::MAX));
        let slow = TokenBucket::new(1, 1, Duration::from_secs(u64::MAX));
        assert_eq!(slow.try_take(start), Ok(()));
        assert!(slow.try_take(start).is_err());
    }

    #[test]
    fn a_source_refused_because_the_map_is_full_waits_a_minute() {
        let limit = KeyedLimit::new(3, 3, Duration::from_secs(3600));
        let start = Instant::now();
        for key in 0..MAX_KEYS {
            for _ in 0..3 {
                assert_eq!(limit.try_take(key, start), Ok(()));
            }
        }
        assert_eq!(limit.try_take(MAX_KEYS, start), Err(FULL_MAP_RETRY_SECS));
        assert_eq!(FULL_MAP_RETRY_SECS, 60);
        // A key already in the map gets the wait of its own bucket.
        assert_eq!(limit.try_take(0, start), Err(1200));
        // Once the buckets are full again, the new key fits.
        assert_eq!(
            limit.try_take(MAX_KEYS, start + Duration::from_secs(3600)),
            Ok(())
        );
    }

    #[tokio::test]
    async fn a_permit_per_key_counts_each_key_apart_and_the_entry_goes_with_the_last_user() {
        let limit = InFlightPerKey::new(2);
        let wait = Duration::from_millis(30);
        let a1 = limit.acquire("a", wait).await.unwrap();
        let a2 = limit.acquire("a", wait).await.unwrap();
        assert_eq!(limit.acquire("a", wait).await.unwrap_err(), WaitedTooLong);
        // The refused request left its place at once.
        assert_eq!(limit.tracked(), 1);
        let b = limit.acquire("b", wait).await.unwrap();
        assert_eq!(limit.tracked(), 2);
        drop(a1);
        let a3 = limit.acquire("a", wait).await.unwrap();
        drop((a2, a3, b));
        assert_eq!(limit.tracked(), 0);
    }

    // A request that comes while the last one of its key leaves must either find the
    // entry, which then stays, or make a new one. If the entry could go away while a
    // permit of it was still held, a newcomer would get a second set of permits and the
    // key would run more than `max` at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn removing_and_inserting_an_entry_never_allows_more_than_the_limit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const MAX: usize = 2;
        let limit = InFlightPerKey::new(MAX);
        let active = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for task in 0..5_u64 {
            let (limit, active, most) =
                (Arc::clone(&limit), Arc::clone(&active), Arc::clone(&most));
            tasks.push(tokio::spawn(async move {
                for round in 0..200_u64 {
                    // Some waits are too short on purpose: the refusals and the
                    // cancellations race with the removals too.
                    let wait = if (task + round) % 3 == 0 {
                        Duration::from_micros(20)
                    } else {
                        Duration::from_secs(10)
                    };
                    let Ok(permit) = limit.acquire(7_u8, wait).await else {
                        continue;
                    };
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(permit);
                    // Rest a little, so the number of users of the key swings between
                    // none and all of them: that is when an entry is removed and made.
                    tokio::time::sleep(Duration::from_millis((task + round) % 3)).await;
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(
            most.load(Ordering::SeqCst) <= MAX,
            "more requests than the limit were let in"
        );
        assert_eq!(limit.tracked(), 0);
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
    fn a_source_gets_one_line_a_minute_and_the_table_stays_small() {
        let lines = SourceLines::default();
        let start = Instant::now();
        let ip = |n: u8| IpAddr::from([192, 0, 2, n]);
        assert!(lines.check(ip(1), start));
        for _ in 0..1000 {
            assert!(!lines.check(ip(1), start + Duration::from_secs(59)));
        }
        // Another source gets its line all the same.
        assert!(lines.check(ip(2), start + Duration::from_secs(59)));
        // A minute after its line, not after its last attempt.
        assert!(lines.check(ip(1), start + Duration::from_secs(60)));
        // Many sources: the table stops at its size and is empty again after a minute.
        let later = start + Duration::from_secs(600);
        let given = (0..=255).filter(|n| lines.check(ip(*n), later)).count();
        assert_eq!(given, MAX_SOURCE_LINES);
        assert_eq!(lines.0.lock().unwrap().len(), MAX_SOURCE_LINES);
        assert!(lines.check(ip(255), later + Duration::from_secs(60)));
        assert_eq!(lines.0.lock().unwrap().len(), 1);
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
