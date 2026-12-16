//! Failed sign-in counters: backoff per username and per peer, and a global bucket.
//!
//! An attempt refused during a wait is not counted and does not extend the wait.

use std::collections::HashMap;

use crate::consts::{
    BACKOFF_CAP, FORGET_AFTER, GLOBAL_BUCKET, GLOBAL_REFILL_SECS, PEER_FREE_FAILURES,
    USER_FREE_FAILURES, USER_TABLE_CAP,
};

/// Seconds to wait before the next attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryAfter(pub u32);

/// What to audit once per backoff window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitNote {
    /// Which limit: `global`, `user` or `peer`.
    pub limit: &'static str,
    /// Failures counted for that key (the bucket size for `global`).
    pub failures: u32,
}

/// An attempt that a limit refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    /// How long to wait.
    pub retry: RetryAfter,
    /// Set only for the first refusal in a backoff window.
    pub note: Option<LimitNote>,
}

/// The shared key for usernames that did not fit in a full table.
const OVERFLOW_KEY: &str = "\0overflow";

#[derive(Debug, Clone, Copy)]
struct Backoff {
    failures: u32,
    last_failure: i64,
    /// `last_failure` of the window already noted in the audit log.
    notified_for: Option<i64>,
}

impl Backoff {
    const fn new(now: i64) -> Self {
        Self {
            failures: 0,
            last_failure: now,
            notified_for: None,
        }
    }

    /// Remaining wait: `2^(failures - free)` seconds after the last failure, capped.
    fn remaining(&self, free: u32, now: i64) -> i64 {
        if self.failures < free {
            return 0;
        }
        let exp = (self.failures - free).min(10);
        let wait = (1_i64 << exp).min(BACKOFF_CAP);
        (self.last_failure + wait - now).max(0)
    }

    const fn stale(&self, now: i64) -> bool {
        now - self.last_failure >= FORGET_AFTER
    }

    fn record(&mut self, now: i64) {
        if self.stale(now) {
            self.failures = 0;
        }
        self.failures = self.failures.saturating_add(1);
        self.last_failure = now;
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: u32,
    refilled_at: i64,
    notified: bool,
}

/// Counters, kept in memory.
#[derive(Debug)]
pub struct LoginLimiter {
    global: Bucket,
    users: HashMap<String, Backoff>,
    peers: HashMap<Option<u32>, Backoff>,
    user_cap: usize,
}

impl LoginLimiter {
    /// An empty limiter.
    #[must_use]
    pub fn new(now: i64) -> Self {
        Self::with_user_cap(now, USER_TABLE_CAP)
    }

    /// An empty limiter with a smaller username table, for tests.
    #[must_use]
    pub fn with_user_cap(now: i64, user_cap: usize) -> Self {
        Self {
            global: Bucket {
                tokens: GLOBAL_BUCKET,
                refilled_at: now,
                notified: false,
            },
            users: HashMap::new(),
            peers: HashMap::new(),
            user_cap,
        }
    }

    fn secs(v: i64) -> u32 {
        u32::try_from(v.max(1)).unwrap_or(u32::MAX)
    }

    fn refill(&mut self, now: i64) {
        let elapsed = now - self.global.refilled_at;
        if elapsed < 0 {
            self.global.refilled_at = now;
            return;
        }
        let add = u32::try_from(elapsed / GLOBAL_REFILL_SECS).unwrap_or(u32::MAX);
        if add > 0 {
            self.global.tokens = self.global.tokens.saturating_add(add).min(GLOBAL_BUCKET);
            self.global.refilled_at += i64::from(add) * GLOBAL_REFILL_SECS;
            if self.global.tokens == GLOBAL_BUCKET {
                self.global.refilled_at = now;
            }
        }
    }

    fn evictable(&self, now: i64) -> Option<String> {
        self.users
            .iter()
            .filter(|(k, b)| {
                k.as_str() != OVERFLOW_KEY && b.remaining(USER_FREE_FAILURES, now) == 0
            })
            .min_by_key(|(_, b)| b.last_failure)
            .map(|(k, _)| k.clone())
    }

    /// The key a name is counted under: itself, or the shared overflow key.
    fn key_for(&self, key: &str, now: i64) -> String {
        if self.users.contains_key(key)
            || self.users.len() < self.user_cap
            || self.evictable(now).is_some()
        {
            key.to_owned()
        } else {
            OVERFLOW_KEY.to_owned()
        }
    }

    /// Checks both backoffs, then the global bucket, and takes one token.
    /// A refused attempt takes no token.
    pub fn check(&mut self, user_key: &str, peer: Option<u32>, now: i64) -> Result<(), Refused> {
        self.refill(now);
        let ukey = self.key_for(user_key, now);
        let user_wait = self
            .users
            .get(&ukey)
            .map_or(0, |b| b.remaining(USER_FREE_FAILURES, now));
        let peer_wait = self
            .peers
            .get(&peer)
            .map_or(0, |b| b.remaining(PEER_FREE_FAILURES, now));
        if user_wait > 0 || peer_wait > 0 {
            let note = if user_wait >= peer_wait {
                self.users
                    .get_mut(&ukey)
                    .and_then(|b| Self::note(b, "user"))
            } else {
                self.peers
                    .get_mut(&peer)
                    .and_then(|b| Self::note(b, "peer"))
            };
            return Err(Refused {
                retry: RetryAfter(Self::secs(user_wait.max(peer_wait))),
                note,
            });
        }
        if self.global.tokens == 0 {
            let wait = GLOBAL_REFILL_SECS - (now - self.global.refilled_at);
            let note = (!self.global.notified).then_some(LimitNote {
                limit: "global",
                failures: GLOBAL_BUCKET,
            });
            self.global.notified = true;
            return Err(Refused {
                retry: RetryAfter(Self::secs(wait)),
                note,
            });
        }
        self.global.tokens -= 1;
        self.global.notified = false;
        Ok(())
    }

    fn note(b: &mut Backoff, limit: &'static str) -> Option<LimitNote> {
        if b.notified_for == Some(b.last_failure) {
            return None;
        }
        b.notified_for = Some(b.last_failure);
        Some(LimitNote {
            limit,
            failures: b.failures,
        })
    }

    /// Counts a failed attempt. Unknown names count like known ones.
    pub fn failure(&mut self, user_key: &str, peer: Option<u32>, now: i64) {
        let key = self.key_for(user_key, now);
        if !self.users.contains_key(&key)
            && self.users.len() >= self.user_cap
            && let Some(victim) = self.evictable(now)
        {
            self.users.remove(&victim);
        }
        self.users
            .entry(key)
            .or_insert(Backoff::new(now))
            .record(now);
        self.peers
            .entry(peer)
            .or_insert(Backoff::new(now))
            .record(now);
    }

    /// Resets the username's count after a successful sign-in.
    pub fn success(&mut self, user_key: &str) {
        self.users.remove(user_key);
    }

    /// Entries in the username table (the overflow entry included).
    #[must_use]
    pub fn user_entries(&self) -> usize {
        self.users.len()
    }
}
