//! The lifecycle of a variable: enabled or disabled, an optional expiry and the reminders
//! before it (ADR 0024).
//!
//! This module holds the rules and nothing that touches the database: what counts as
//! served, how a change is validated, and the queue of refusals to audit. The rows live in
//! `variable_lifecycle` and are access data (table 7 of ADR 0019's row and set MACs); the
//! operations that write them are on [`Store`](crate::Store).
//!
//! Time is serafd's wall clock only. A clock that jumps is not corrected here.

use std::collections::{HashMap, VecDeque};

use seraf_core::{EnvironmentName, IdentityId, RepositorySlug, Scope, VariableName, format_utc};

/// The reminder presets, in days before the expiry, longest first.
pub const REMINDER_DAYS: [u32; 5] = [30, 14, 7, 3, 1];

/// The expiry presets, in days from saving.
pub const EXPIRY_PRESET_DAYS: [u32; 3] = [30, 90, 365];

/// An expiry may be at most this far ahead: 10 years of 365 days.
pub const MAX_EXPIRY_SECS: i64 = 3650 * 86_400;

/// Why a lifecycle change was refused. Every message says what to do next.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LifecycleError {
    /// A new or changed expiry that is not later than now.
    #[error(
        "The expiry must be in the future. {} UTC has already passed (now: {} UTC). Choose a later date, or No expiry.",
        format_utc(*.at),
        format_utc(*.now)
    )]
    ExpiryInPast {
        /// The expiry that was asked for, Unix seconds.
        at: i64,
        /// The server's time, Unix seconds.
        now: i64,
    },
    /// An expiry more than ten years ahead.
    #[error("The expiry must be within 10 years. Choose an earlier date, or No expiry.")]
    ExpiryTooFar,
    /// A preset that is not 30, 90 or 365.
    #[error(
        "{0} days is not an expiry preset: choose 30, 90 or 365 days, or a date and time, or No expiry."
    )]
    BadPreset(u32),
    /// A reminder that is not one of the presets.
    #[error("{0} days is not a reminder: choose from 30, 14, 7, 3 and 1 days before the expiry.")]
    BadReminder(u32),
    /// Reminders asked for with no expiry.
    #[error("Reminders need an expiry. Choose one above first.")]
    RemindersNeedExpiry,
}

/// A set of reminders: any subset of 30, 14, 7, 3 and 1 days before the expiry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reminders(u8);

impl Reminders {
    /// No reminders.
    pub const NONE: Self = Self(0);
    /// 30, 7 and 1 days before: what an expiry gets when none were chosen.
    pub const DEFAULT: Self = Self(0b1_0101);

    /// The set of these days. Only the presets 30, 14, 7, 3 and 1 are allowed; repeats are
    /// fine.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::BadReminder`] for any other number.
    pub fn from_days(days: &[u32]) -> Result<Self, LifecycleError> {
        let mut bits = 0_u8;
        for &d in days {
            bits |= Self::bit(d).ok_or(LifecycleError::BadReminder(d))?;
        }
        Ok(Self(bits))
    }

    /// The days in the set, longest first.
    #[must_use]
    pub fn days(self) -> Vec<u32> {
        REMINDER_DAYS
            .iter()
            .copied()
            .filter(|d| self.contains(*d))
            .collect()
    }

    /// Whether `days` before the expiry is one of the reminders.
    #[must_use]
    pub fn contains(self, days: u32) -> bool {
        Self::bit(days).is_some_and(|b| self.0 & b != 0)
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The bit of one preset: bit 0 is 1 day, then 3, 7, 14 and 30.
    const fn bit(days: u32) -> Option<u8> {
        match days {
            1 => Some(1),
            3 => Some(2),
            7 => Some(4),
            14 => Some(8),
            30 => Some(16),
            _ => None,
        }
    }

    /// The stored mask.
    pub(crate) const fn bits(self) -> u8 {
        self.0
    }

    /// The set of a stored mask, or `None` if it has bits that mean nothing.
    pub(crate) const fn from_bits(bits: u8) -> Option<Self> {
        if bits <= 31 { Some(Self(bits)) } else { None }
    }

    /// `30, 7, 1 days before`, or `none`.
    pub(crate) fn describe(self) -> String {
        if self.is_empty() {
            return "none".to_owned();
        }
        let days: Vec<String> = self.days().iter().map(ToString::to_string).collect();
        format!("{} days before", days.join(", "))
    }
}

/// Why a variable is not served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Withheld {
    /// Switched off. Wins over expired.
    Disabled,
    /// `now >= expires_at`.
    Expired {
        /// When it expired, Unix seconds.
        at: i64,
    },
}

impl Withheld {
    /// `disabled` or `expired`.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Expired { .. } => "expired",
        }
    }
}

/// The lifecycle of one variable. A variable without a stored row has [`Lifecycle::DEFAULT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifecycle {
    /// Whether the variable is switched on.
    pub enabled: bool,
    /// When it expires, Unix seconds (UTC); `None` if never.
    pub expires_at: Option<i64>,
    /// The reminders before the expiry.
    pub reminders: Reminders,
}

impl Lifecycle {
    /// Enabled, no expiry, no reminders: what a variable without a row has.
    pub const DEFAULT: Self = Self {
        enabled: true,
        expires_at: None,
        reminders: Reminders::NONE,
    };

    /// Whether the state is the default one, which is stored as no row.
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::DEFAULT
    }

    /// Why the variable is not served at `now`, or `None` if it is: disabled, or
    /// `now >= expires_at` (at the expiry second itself it is expired).
    #[must_use]
    pub fn withheld(&self, now: i64) -> Option<Withheld> {
        if self.enabled {
            self.expires_at
                .filter(|at| now >= *at)
                .map(|at| Withheld::Expired { at })
        } else {
            Some(Withheld::Disabled)
        }
    }

    /// The old and new state in words, for an audit entry.
    pub(crate) fn describe(&self) -> String {
        format!(
            "{}, expires {}, reminders {}",
            if self.enabled { "enabled" } else { "disabled" },
            self.expires_at
                .map_or_else(|| "never".to_owned(), |t| format!("{} UTC", format_utc(t))),
            self.reminders.describe()
        )
    }
}

/// What to do with the expiry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExpirySpec {
    /// Leave it as it is.
    #[default]
    Keep,
    /// No expiry.
    Never,
    /// 30, 90 or 365 days from now, with the seconds dropped.
    Days(u32),
    /// This time, Unix seconds. An unchanged time is kept even if it has passed; a changed
    /// one must be later than now and at most ten years ahead.
    At(i64),
}

/// A change to a variable's lifecycle. The default changes nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LifecycleChange {
    /// Switch on or off; `None` leaves it.
    pub enabled: Option<bool>,
    /// What to do with the expiry.
    pub expiry: ExpirySpec,
    /// The reminders; `None` keeps the chosen ones, or picks the default for a first expiry.
    pub reminders: Option<Reminders>,
}

impl LifecycleChange {
    /// Whether the change asks for nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none() && self.expiry == ExpirySpec::Keep && self.reminders.is_none()
    }

    /// The state that results from applying the change to `old` at `now` (the server's
    /// clock, Unix seconds).
    ///
    /// # Errors
    ///
    /// [`LifecycleError`] if the expiry is not later than now (and changed), more than ten
    /// years ahead, or not a preset, or if reminders are asked for without an expiry.
    pub fn apply(&self, old: Lifecycle, now: i64) -> Result<Lifecycle, LifecycleError> {
        let expires_at = match self.expiry {
            ExpirySpec::Keep => old.expires_at,
            ExpirySpec::Never => None,
            ExpirySpec::Days(d) => {
                if !EXPIRY_PRESET_DAYS.contains(&d) {
                    return Err(LifecycleError::BadPreset(d));
                }
                Some(now.div_euclid(60) * 60 + i64::from(d) * 86_400)
            }
            ExpirySpec::At(at) => {
                if old.expires_at != Some(at) {
                    if at <= now {
                        return Err(LifecycleError::ExpiryInPast { at, now });
                    }
                    if at > now.saturating_add(MAX_EXPIRY_SECS) {
                        return Err(LifecycleError::ExpiryTooFar);
                    }
                }
                Some(at)
            }
        };
        let reminders = match (self.reminders, expires_at) {
            (Some(r), None) if !r.is_empty() => {
                return Err(LifecycleError::RemindersNeedExpiry);
            }
            (_, None) => Reminders::NONE,
            (Some(r), Some(_)) => r,
            (None, Some(_)) if old.expires_at.is_none() => Reminders::DEFAULT,
            (None, Some(_)) => old.reminders,
        };
        Ok(Lifecycle {
            enabled: self.enabled.unwrap_or(old.enabled),
            expires_at,
            reminders,
        })
    }
}

/// What a lifecycle change did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifecycleOutcome {
    /// The state before.
    pub before: Lifecycle,
    /// The state after.
    pub after: Lifecycle,
    /// Whether runners get "not found" for it now, and why. `Some(Expired)` after enabling an
    /// expired variable is the cue to say that a new expiry is needed.
    pub withheld: Option<Withheld>,
}

/// A variable whose lifecycle is not the default, as an operator sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleEntry {
    /// The scope the variable lives in.
    pub scope: Scope,
    /// The repository; `None` for a global variable.
    pub repository: Option<RepositorySlug>,
    /// The environment; `None` for global and repository variables.
    pub environment: Option<EnvironmentName>,
    /// The variable's name. The variable itself may be gone: a row outlives it.
    pub name: VariableName,
    /// Its lifecycle.
    pub lifecycle: Lifecycle,
    /// When the row was last written, Unix seconds.
    pub updated_at: i64,
}

// ---- the audit queue of withheld names ----

/// At most this many entries wait for a flush; more are counted and dropped.
const QUEUE_CAPACITY: usize = 1024;
/// One entry per identity, variable and reason per this many seconds.
const THROTTLE_SECS: i64 = 60;

/// One queued `variable.withheld` entry.
pub(crate) struct QueuedEntry {
    pub at: i64,
    pub actor: String,
    pub subject: String,
    pub detail: String,
}

/// What a flush takes out of the queue.
pub(crate) struct Drained {
    pub entries: Vec<QueuedEntry>,
    /// Requests left out by the throttle since the last flush.
    pub suppressed: u64,
    /// Requests dropped because the queue was full since the last flush.
    pub overflow: u64,
}

/// Refusals of withheld names wait here, in memory, and are written by a flush (ADR 0024). A
/// synchronous commit would make the withheld path measurably slower than a missing name,
/// which is a timing oracle. Losing a few seconds of these entries in a crash is accepted:
/// nothing was disclosed.
#[derive(Default)]
pub(crate) struct WithheldQueue {
    entries: VecDeque<QueuedEntry>,
    last: HashMap<(IdentityId, String, &'static str), i64>,
    suppressed: u64,
    overflow: u64,
}

impl WithheldQueue {
    /// Queues an entry unless the same identity asked for the same variable for the same
    /// reason less than a minute ago, or the queue is full. `entry` runs only if it is queued.
    pub(crate) fn push(
        &mut self,
        identity: IdentityId,
        subject: &str,
        reason: &'static str,
        at: i64,
        entry: impl FnOnce() -> QueuedEntry,
    ) {
        let key = (identity, subject.to_owned(), reason);
        if self
            .last
            .get(&key)
            .is_some_and(|t| at >= *t && at - *t < THROTTLE_SECS)
        {
            self.suppressed = self.suppressed.saturating_add(1);
            return;
        }
        if self.entries.len() >= QUEUE_CAPACITY {
            self.overflow = self.overflow.saturating_add(1);
            return;
        }
        self.last.insert(key, at);
        self.entries.push_back(entry());
    }

    /// Takes everything, forgets throttle marks older than the window, and resets the counts.
    pub(crate) fn drain(&mut self, now: i64) -> Drained {
        self.last
            .retain(|_, t| now >= *t && now - *t < THROTTLE_SECS);
        Drained {
            entries: self.entries.drain(..).collect(),
            suppressed: std::mem::take(&mut self.suppressed),
            overflow: std::mem::take(&mut self.overflow),
        }
    }

    /// Forgets everything, at seal.
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const T: i64 = 1_800_000_000;

    fn lc(enabled: bool, expires_at: Option<i64>, reminders: Reminders) -> Lifecycle {
        Lifecycle {
            enabled,
            expires_at,
            reminders,
        }
    }

    #[test]
    fn expired_means_now_is_at_or_after_the_expiry() {
        let l = lc(true, Some(T), Reminders::NONE);
        assert_eq!(l.withheld(T - 1), None);
        assert_eq!(l.withheld(T), Some(Withheld::Expired { at: T }));
        assert_eq!(l.withheld(T + 1), Some(Withheld::Expired { at: T }));
    }

    #[test]
    fn disabled_wins_over_expired() {
        let l = lc(false, Some(T), Reminders::NONE);
        assert_eq!(l.withheld(T + 5), Some(Withheld::Disabled));
        assert_eq!(l.withheld(T - 5), Some(Withheld::Disabled));
        assert_eq!(Lifecycle::DEFAULT.withheld(i64::MAX), None);
    }

    #[test]
    fn reminders_are_only_the_presets() {
        let r = Reminders::from_days(&[1, 30, 7, 7]).unwrap();
        assert_eq!(r.days(), vec![30, 7, 1]);
        assert_eq!(r, Reminders::DEFAULT);
        for bad in [0, 2, 5, 10, 15, 31, 365] {
            assert_eq!(
                Reminders::from_days(&[bad]),
                Err(LifecycleError::BadReminder(bad))
            );
        }
        assert!(Reminders::from_days(&[]).unwrap().is_empty());
        assert_eq!(Reminders::from_bits(32), None);
        assert_eq!(
            Reminders::from_bits(31).unwrap().days(),
            vec![30, 14, 7, 3, 1]
        );
    }

    #[test]
    fn a_preset_counts_from_now_with_the_seconds_dropped() {
        let now = T + 37;
        let l = LifecycleChange {
            expiry: ExpirySpec::Days(30),
            ..LifecycleChange::default()
        }
        .apply(Lifecycle::DEFAULT, now)
        .unwrap();
        assert_eq!(l.expires_at, Some(T + 30 * 86_400));
        // The first expiry without a choice gets the default reminders.
        assert_eq!(l.reminders, Reminders::DEFAULT);
        assert!(l.enabled);
        assert_eq!(
            LifecycleChange {
                expiry: ExpirySpec::Days(31),
                ..LifecycleChange::default()
            }
            .apply(Lifecycle::DEFAULT, now),
            Err(LifecycleError::BadPreset(31))
        );
    }

    #[test]
    fn a_custom_time_must_be_in_the_future_and_within_ten_years() {
        let change = |at| LifecycleChange {
            expiry: ExpirySpec::At(at),
            ..LifecycleChange::default()
        };
        assert_eq!(
            change(T).apply(Lifecycle::DEFAULT, T),
            Err(LifecycleError::ExpiryInPast { at: T, now: T })
        );
        assert!(change(T + 1).apply(Lifecycle::DEFAULT, T).is_ok());
        assert!(
            change(T + MAX_EXPIRY_SECS)
                .apply(Lifecycle::DEFAULT, T)
                .is_ok()
        );
        assert_eq!(
            change(T + MAX_EXPIRY_SECS + 1).apply(Lifecycle::DEFAULT, T),
            Err(LifecycleError::ExpiryTooFar)
        );
        let text = LifecycleError::ExpiryInPast {
            at: T - 3600,
            now: T,
        }
        .to_string();
        assert!(text.contains("has already passed (now: "), "{text}");
        assert!(
            text.contains("Choose a later date, or No expiry."),
            "{text}"
        );
    }

    #[test]
    fn an_unchanged_expiry_is_kept_even_if_it_has_passed() {
        let old = lc(true, Some(T - 100), Reminders::DEFAULT);
        let same = LifecycleChange {
            expiry: ExpirySpec::At(T - 100),
            ..LifecycleChange::default()
        };
        assert_eq!(same.apply(old, T).unwrap(), old);
        // A different past time is refused.
        let other = LifecycleChange {
            expiry: ExpirySpec::At(T - 99),
            ..LifecycleChange::default()
        };
        assert!(other.apply(old, T).is_err());
    }

    #[test]
    fn changing_an_expiry_keeps_the_chosen_reminders() {
        let old = lc(true, Some(T + 1000), Reminders::from_days(&[14]).unwrap());
        let l = LifecycleChange {
            expiry: ExpirySpec::At(T + 2000),
            ..LifecycleChange::default()
        }
        .apply(old, T)
        .unwrap();
        assert_eq!(l.reminders.days(), vec![14]);
        // Removing the expiry removes the reminders.
        let l = LifecycleChange {
            expiry: ExpirySpec::Never,
            ..LifecycleChange::default()
        }
        .apply(old, T)
        .unwrap();
        assert!(l.is_default());
    }

    #[test]
    fn reminders_without_an_expiry_are_refused() {
        let ask = LifecycleChange {
            reminders: Some(Reminders::DEFAULT),
            ..LifecycleChange::default()
        };
        assert_eq!(
            ask.apply(Lifecycle::DEFAULT, T),
            Err(LifecycleError::RemindersNeedExpiry)
        );
        // Asking for none is fine.
        let none = LifecycleChange {
            reminders: Some(Reminders::NONE),
            ..LifecycleChange::default()
        };
        assert!(none.apply(Lifecycle::DEFAULT, T).unwrap().is_default());
    }

    #[test]
    fn enabling_an_expired_variable_changes_the_switch_only() {
        let old = lc(false, Some(T - 10), Reminders::NONE);
        let l = LifecycleChange {
            enabled: Some(true),
            ..LifecycleChange::default()
        }
        .apply(old, T)
        .unwrap();
        assert!(l.enabled);
        assert_eq!(l.expires_at, Some(T - 10));
        assert_eq!(l.withheld(T), Some(Withheld::Expired { at: T - 10 }));
    }

    #[test]
    fn the_queue_throttles_per_identity_variable_and_reason() {
        let a = IdentityId::from_random([1; 16]);
        let b = IdentityId::from_random([2; 16]);
        let mut q = WithheldQueue::default();
        let entry = || QueuedEntry {
            at: T,
            actor: "x".to_owned(),
            subject: "s".to_owned(),
            detail: "d".to_owned(),
        };
        q.push(a, "v", "disabled", T, entry);
        q.push(a, "v", "disabled", T + 59, entry);
        q.push(a, "v", "expired", T + 59, entry);
        q.push(b, "v", "disabled", T + 59, entry);
        q.push(a, "w", "disabled", T + 59, entry);
        assert_eq!(q.len(), 4);
        q.push(a, "v", "disabled", T + 60, entry);
        assert_eq!(q.len(), 5);
        let d = q.drain(T + 61);
        assert_eq!(d.entries.len(), 5);
        assert_eq!(d.suppressed, 1);
        assert_eq!(d.overflow, 0);
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn a_full_queue_counts_what_it_drops() {
        let id = IdentityId::from_random([3; 16]);
        let mut q = WithheldQueue::default();
        for i in 0..(QUEUE_CAPACITY + 5) {
            q.push(id, &format!("v{i}"), "disabled", T, || QueuedEntry {
                at: T,
                actor: String::new(),
                subject: String::new(),
                detail: String::new(),
            });
        }
        let d = q.drain(T);
        assert_eq!(d.entries.len(), QUEUE_CAPACITY);
        assert_eq!(d.overflow, 5);
    }
}
