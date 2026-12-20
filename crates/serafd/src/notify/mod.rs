//! The notification scheduler (ADR 0024): expiry reminders and the expiry notice, and the
//! flush of the withheld-name audit queue.
//!
//! One thread, `notify`, wakes every second and does three things on its own timers:
//! - every 60 seconds, and at once when the store has just been unsealed, it asks the store
//!   to plan the notices that are due ([`seraf_store::Store::plan_notices`]), logs one line
//!   for each notice to be sent, and hands the result to the [`Sink`];
//! - every 10 seconds it writes the queued `variable.withheld` audit entries;
//! - every 60 seconds it compares the wall clock with the monotonic clock and reports a jump.
//!
//! While the store is sealed, or the access data has failed its check, nothing is evaluated,
//! recorded or sent: the lifecycle is not known. The first pass after the unseal catches up.
//!
//! Time is the host's wall clock as the container sees it. A jump is reported, in the log and
//! in `serafd status` until the next unseal, and is not corrected: a clock set back serves
//! recently expired values again and a clock set forward withholds values early (ADR 0024,
//! "Time").
//!
//! Delivery is a seam. A [`Sink`] is told after each planning pass; [`RecordOnly`], the only
//! one so far, delivers nothing, so notices are planned, recorded and audited and that is all.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use seraf_store::{AccessError, Notice, NoticePlan, NoticeState, SealState, Store, StoreError};
use tracing::{debug, error, info, warn};

#[cfg(test)]
mod tests;

/// How often the planner runs.
pub const TICK: Duration = Duration::from_secs(60);
/// How often the withheld-name audit queue is written.
pub const FLUSH: Duration = Duration::from_secs(10);
/// How often the thread looks at its timers and at the seal state. It is also the longest
/// a fresh unseal waits for its first pass.
pub const POLL: Duration = Duration::from_secs(1);
/// A wall clock that moved by more than this much beyond the time that passed is a jump.
pub const JUMP_THRESHOLD: Duration = Duration::from_secs(120);

/// The timers of the scheduler. Tests shorten them; the daemon uses [`Schedule::default`].
#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    /// How often the planner and the clock check run.
    pub tick: Duration,
    /// How often the withheld-name audit queue is written.
    pub flush: Duration,
    /// How often the thread wakes to look at its timers.
    pub poll: Duration,
    /// The smallest wall-clock jump that is reported.
    pub jump_threshold: Duration,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            tick: TICK,
            flush: FLUSH,
            poll: POLL,
            jump_threshold: JUMP_THRESHOLD,
        }
    }
}

/// Whether the scheduler has been asked to stop. Clones share the flag. A [`Sink`] looks at it
/// between two slow steps (one delivery after the other), so that a stop does not wait for a
/// whole pass.
#[derive(Clone, Debug, Default)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    /// A signal that is not set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks for the stop.
    pub fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether a stop was asked for.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// The two clocks the scheduler reads. Tests drive them by hand.
pub trait Clock: Send + 'static {
    /// The wall clock, Unix seconds (UTC): what expiry is judged by.
    fn wall(&self) -> i64;
    /// A monotonic time since some fixed start: what timers are measured by.
    fn mono(&self) -> Duration;
}

/// The host's clocks.
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// The clocks, with the monotonic one starting now.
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
    fn wall(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0)
    }

    fn mono(&self) -> Duration {
        self.start.elapsed()
    }
}

/// What happens to a notice after it was planned and recorded.
///
/// This is the whole seam between the scheduler and a delivery channel. The scheduler calls
/// [`Sink::deliver`] after every planning pass that succeeded, also when it recorded nothing,
/// so a sink that retries (the webhook of ADR 0024) gets its turn on every tick.
pub trait Sink: Send + 'static {
    /// Called before each planning pass, so that [`Sink::queues`] reflects the delivery
    /// channel as it is now (a webhook that was just set or switched off).
    fn prepare(&mut self, _store: &Store) {}

    /// Whether a notice that is to be sent waits for delivery. If so, the store records it as
    /// `pending`, to be tried from the moment it was planned; if not, as `none`.
    fn queues(&self) -> bool;

    /// Delivers what the pass recorded, and anything an earlier pass left pending. It runs
    /// after the planning transaction has committed, never inside it, and must not block the
    /// thread for long. A sink that works through several slow steps looks at `stop` between
    /// them and leaves the rest for after the next unseal.
    fn deliver(&mut self, store: &Store, plan: &NoticePlan, now: i64, stop: &Stop);
}

/// The sink that delivers nothing: notices are planned, recorded and audited, and the
/// container log has its line. The webhook replaces it.
#[derive(Clone, Copy, Debug, Default)]
pub struct RecordOnly;

impl Sink for RecordOnly {
    fn queues(&self) -> bool {
        false
    }

    fn deliver(&mut self, _store: &Store, _plan: &NoticePlan, _now: i64, _stop: &Stop) {}
}

/// A wall clock that moved by more than the time that passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockJump {
    /// By how much, in seconds: positive if the clock ran ahead of the time that passed,
    /// negative if it went back.
    pub secs: i64,
}

impl ClockJump {
    /// The warning for the log and for `serafd status`: what moved, how far and what to do.
    #[must_use]
    pub fn message(self) -> String {
        let direction = if self.secs >= 0 { "forward" } else { "back" };
        format!(
            "the system clock jumped {direction} by {} s more than the time that passed: expiry uses this clock, so values may be withheld early or served after they expired; check time synchronisation on the host",
            self.secs.unsigned_abs()
        )
    }
}

/// Compares the progress of the wall clock with that of the monotonic clock between two
/// looks.
#[derive(Debug)]
pub struct ClockWatch {
    last: Option<(i64, Duration)>,
    threshold: i64,
}

impl ClockWatch {
    /// A watch that reports differences of more than `threshold`.
    #[must_use]
    pub fn new(threshold: Duration) -> Self {
        Self {
            last: None,
            threshold: i64::try_from(threshold.as_secs()).unwrap_or(i64::MAX),
        }
    }

    /// Looks at both clocks. The first look only records them. Later ones return the jump if
    /// the wall clock's progress and the monotonic clock's differ by more than the threshold.
    pub fn observe(&mut self, wall: i64, mono: Duration) -> Option<ClockJump> {
        let (last_wall, last_mono) = self.last.replace((wall, mono))?;
        let passed = i64::try_from(mono.saturating_sub(last_mono).as_secs()).unwrap_or(i64::MAX);
        let diff = wall.saturating_sub(last_wall).saturating_sub(passed);
        (diff.saturating_abs() > self.threshold).then_some(ClockJump { secs: diff })
    }
}

/// The scheduler's state and its [`step`](Notifier::step). The thread calls `step` once per
/// poll; tests call it with a clock they set.
pub struct Notifier<C, S> {
    clock: C,
    sink: S,
    schedule: Schedule,
    watch: ClockWatch,
    last_tick: Option<Duration>,
    last_flush: Option<Duration>,
    was_unsealed: bool,
    blocked: bool,
    stop: Stop,
}

impl<C: Clock, S: Sink> Notifier<C, S> {
    /// A scheduler that has not run yet.
    pub fn new(clock: C, sink: S, schedule: Schedule) -> Self {
        Self {
            watch: ClockWatch::new(schedule.jump_threshold),
            clock,
            sink,
            schedule,
            last_tick: None,
            last_flush: None,
            was_unsealed: false,
            blocked: false,
            stop: Stop::new(),
        }
    }

    /// Uses `stop` as the signal that a pass looks at: once it is set, no pass plans or
    /// delivers anything, and a sink ends its delivery between two notices.
    #[must_use]
    pub fn with_stop(mut self, stop: Stop) -> Self {
        self.stop = stop;
        self
    }

    /// Does what is due now: writes the queued withheld-name entries, and on a tick (or just
    /// after the store was unsealed) checks the clock and plans the notices.
    pub fn step(&mut self, store: &Store) {
        let mono = self.clock.mono();
        if due(self.last_flush, mono, self.schedule.flush) {
            self.last_flush = Some(mono);
            store.flush_withheld();
        }
        let unsealed = store.state() == SealState::Unsealed;
        let just_unsealed = unsealed && !self.was_unsealed;
        self.was_unsealed = unsealed;
        // Once a stop was asked for, nothing new is planned or sent: the seal is coming.
        if self.stop.is_set() || !(due(self.last_tick, mono, self.schedule.tick) || just_unsealed) {
            return;
        }
        self.last_tick = Some(mono);
        let wall = self.clock.wall();
        if let Some(jump) = self.watch.observe(wall, mono) {
            let message = jump.message();
            warn!("{message}");
            store.set_clock_warning(Some(message));
        }
        if unsealed {
            self.plan(store, wall);
        } else {
            // Sealed: the lifecycle is unknown. Say so again when the access data next fails.
            self.blocked = false;
        }
    }

    /// Writes what is still queued. The thread calls it once more before it ends.
    pub fn finish(&mut self, store: &Store) {
        store.flush_withheld_final();
    }

    fn plan(&mut self, store: &Store, now: i64) {
        self.sink.prepare(store);
        match store.plan_notices(now, self.sink.queues()) {
            Ok(plan) => {
                self.blocked = false;
                for notice in &plan.recorded {
                    log_notice(notice);
                }
                if plan.pruned > 0 {
                    debug!(
                        pruned = plan.pruned,
                        "removed notices of expiries that no longer apply"
                    );
                }
                self.sink.deliver(store, &plan, now, &self.stop);
            }
            Err(AccessError::AccessIntegrity) => {
                if !self.blocked {
                    self.blocked = true;
                    warn!(
                        "expiry notices are paused: the access data failed its integrity check, so the expiry times are not known; run `serafd access verify`, then `serafd access accept` or `serafd access reset`"
                    );
                }
            }
            // Sealed between the check and the call: the next pass after the unseal catches up.
            Err(AccessError::Sealed | AccessError::Store(StoreError::Sealed)) => {}
            // Logged once until a pass succeeds: the same failure every minute says nothing new.
            Err(e) if !self.blocked => {
                self.blocked = true;
                if matches!(e, AccessError::Store(StoreError::Integrity)) {
                    error!(
                        "cannot plan the expiry notices: stored data failed an integrity check: run `serafd access verify`, then `serafd access accept` or `serafd access reset`; serafd tries again every minute and says nothing more until it works"
                    );
                } else {
                    error!(
                        "cannot plan the expiry notices: {e}: check free space and the permissions of the database volume; serafd tries again every minute and says nothing more until it works"
                    );
                }
            }
            Err(_) => {}
        }
    }
}

/// Whether a timer that last ran at `last` is due at `now`.
fn due(last: Option<Duration>, now: Duration, every: Duration) -> bool {
    last.is_none_or(|t| now.saturating_sub(t) >= every)
}

/// The container log line of a notice that is to be sent, with the next step. Skipped
/// notices are in the audit log and the variable's history, not in the log.
fn log_notice(notice: &Notice) {
    if notice.state != NoticeState::Sent {
        debug!(
            variable = %notice.name,
            days = notice.days,
            "an expiry notice was recorded as skipped"
        );
        return;
    }
    let when = seraf_core::format_utc(notice.expires_at);
    let (name, place, options) = (notice.name.as_str(), notice.place(), notice.place_options());
    if notice.is_expiry() {
        warn!(
            "variable {name} ({place}) expired on {when} UTC: runners now get \"not found\" for it; set a new expiry with `serafd var expire {options} --in 90d {name}`, and a new value with `serafd var set {options} --stdin {name}` if the old one is no longer valid"
        );
    } else {
        info!(
            "variable {name} ({place}) expires on {when} UTC, in {} day(s): set a new expiry with `serafd var expire {options} --in 90d {name}`, or a new value and expiry with `serafd var set {options} --stdin --expires 90d {name}`, before then",
            notice.days
        );
    }
}

/// The running scheduler thread. Stopping it is idempotent, and dropping it stops it.
pub struct NotifyHandle {
    shared: Arc<Shared>,
    join: Mutex<Option<JoinHandle<()>>>,
}

struct Shared {
    stopped: Mutex<bool>,
    wake: Condvar,
    /// The same request as `stopped`, for the sink.
    stop: Stop,
    /// Set when the thread has ended, however it ended.
    ended: Mutex<bool>,
    ended_wake: Condvar,
}

/// Marks the thread as ended when it is dropped, also when the thread panics.
struct Ended(Arc<Shared>);

impl Drop for Ended {
    fn drop(&mut self) {
        *self.0.ended.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.0.ended_wake.notify_all();
    }
}

impl NotifyHandle {
    /// Asks the thread to end, without waiting. A pass that is delivering ends after the
    /// notice it is sending; nothing new starts. Follow it with [`NotifyHandle::wait_until`]
    /// or [`NotifyHandle::stop`].
    pub fn request_stop(&self) {
        self.shared.stop.set();
        *self
            .shared
            .stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
        self.shared.wake.notify_all();
    }

    /// Waits until `deadline` for the thread to end (after [`NotifyHandle::request_stop`]).
    /// Returns whether it has ended. A thread that panicked is reported, as in
    /// [`NotifyHandle::stop`].
    #[must_use]
    pub fn wait_until(&self, deadline: Instant) -> bool {
        let mut ended = self
            .shared
            .ended
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while !*ended {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            ended = self
                .shared
                .ended_wake
                .wait_timeout(ended, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        drop(ended);
        self.reap();
        true
    }

    /// Asks the thread to end and waits for it, as long as it takes. It writes the
    /// withheld-name entries still queued before it ends. Call it before the store is sealed,
    /// so that no pass runs during the seal.
    pub fn stop(&self) {
        self.request_stop();
        // The lock is held across the join, so a second caller waits until the thread has
        // ended: after `stop` returns, no pass is running, whoever called it.
        self.reap();
    }

    /// Joins the thread if nobody has yet, and reports a panic.
    fn reap(&self) {
        let mut join = self.join.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(handle) = join.take()
            && handle.join().is_err()
        {
            error!(
                "the notification scheduler stopped unexpectedly: expiry notices are not planned until serafd restarts; restart serafd"
            );
        }
    }
}

impl Drop for NotifyHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts the scheduler with the host's clocks, the default timers and no delivery.
///
/// # Errors
///
/// If the thread cannot be created.
pub fn start(store: Arc<Store>) -> std::io::Result<NotifyHandle> {
    start_with(store, SystemClock::new(), RecordOnly, Schedule::default())
}

/// Starts the scheduler with these clocks, sink and timers.
///
/// # Errors
///
/// If the thread cannot be created.
pub fn start_with<C: Clock, S: Sink>(
    store: Arc<Store>,
    clock: C,
    sink: S,
    schedule: Schedule,
) -> std::io::Result<NotifyHandle> {
    let shared = Arc::new(Shared {
        stopped: Mutex::new(false),
        wake: Condvar::new(),
        stop: Stop::new(),
        ended: Mutex::new(false),
        ended_wake: Condvar::new(),
    });
    let thread_shared = Arc::clone(&shared);
    let notifier = Notifier::new(clock, sink, schedule).with_stop(shared.stop.clone());
    let join = thread::Builder::new()
        .name("notify".into())
        .spawn(move || {
            let _ended = Ended(Arc::clone(&thread_shared));
            // Declared after `_ended`, so it is dropped before: a sink that is slow to drop
            // counts as not ended, and the bounded wait never joins a thread that still works.
            let mut notifier = notifier;
            loop {
                notifier.step(&store);
                let stopped = thread_shared
                    .stopped
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let (stopped, _) = thread_shared
                    .wake
                    .wait_timeout_while(stopped, schedule.poll, |stopped| !*stopped)
                    .unwrap_or_else(PoisonError::into_inner);
                if *stopped {
                    break;
                }
            }
            notifier.finish(&store);
        })?;
    Ok(NotifyHandle {
        shared,
        join: Mutex::new(Some(join)),
    })
}
