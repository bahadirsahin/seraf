//! The scheduler against a store and a clock the test sets: no real waiting.

#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use seraf_auth::audit::Actor;
use seraf_core::{IdentityId, VariableName};
use seraf_store::{
    Delivery, ExpirySpec, KdfParams, LifecycleChange, NoticePlan, Passphrase, RecoveryKey,
    Reminders, SecuredChoice, Store, Target, TargetName,
};

use super::{Clock, ClockJump, ClockWatch, Notifier, RecordOnly, Schedule, Sink, Stop, start_with};

const DAY: i64 = 86_400;
const PASS: &[u8] = b"a long enough test passphrase";

/// A clock the test moves by hand. Clones share the time.
#[derive(Clone, Default)]
struct ManualClock {
    wall: Arc<AtomicI64>,
    mono_ms: Arc<AtomicU64>,
}

impl ManualClock {
    fn at(wall: i64) -> Self {
        let c = Self::default();
        c.wall.store(wall, Ordering::SeqCst);
        c
    }

    /// Sets both clocks: the wall to `wall`, the monotonic to `mono_secs` since the start.
    fn set(&self, wall: i64, mono_secs: u64) {
        self.wall.store(wall, Ordering::SeqCst);
        self.mono_ms.store(mono_secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn wall(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }

    fn mono(&self) -> Duration {
        Duration::from_millis(self.mono_ms.load(Ordering::SeqCst))
    }
}

fn store() -> Store {
    let store = Store::open_in_memory().unwrap();
    store
        .initialize(
            &Passphrase::from_bytes(PASS).unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store
}

fn unseal(store: &Store) {
    store
        .unseal(&Passphrase::from_bytes(PASS).unwrap())
        .unwrap();
}

fn real_now() -> i64 {
    super::SystemClock::new().wall()
}

/// A global variable that expires 40 days from now with every reminder. Returns the expiry.
fn expiring(store: &Store, name: &str) -> i64 {
    let name = VariableName::new(name).unwrap();
    store
        .put_variable(
            &Target::Global,
            &name,
            &seraf_core::SecretValue::new("v".to_owned()).unwrap(),
            SecuredChoice::Keep,
        )
        .unwrap();
    let expires_at = real_now() + 40 * DAY;
    store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &TargetName::Global,
            &name,
            &LifecycleChange {
                expiry: ExpirySpec::At(expires_at),
                reminders: Some(Reminders::from_days(&[30, 14, 7, 3, 1]).unwrap()),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    expires_at
}

fn held(store: &Store, name: &str) -> Vec<u32> {
    let mut days: Vec<u32> = store
        .notices_for(&TargetName::Global, &VariableName::new(name).unwrap())
        .unwrap()
        .iter()
        .map(|n| n.days)
        .collect();
    days.sort_unstable();
    days
}

fn withheld_entries(store: &Store) -> usize {
    store
        .audit_events(500)
        .unwrap()
        .iter()
        .filter(|e| e.action == "variable.withheld")
        .count()
}

#[test]
fn the_watch_reports_a_jump_either_way_and_ignores_small_drift() {
    let mut watch = ClockWatch::new(Duration::from_secs(120));
    let s = Duration::from_secs;
    // The first look only records.
    assert_eq!(watch.observe(1_000, s(0)), None);
    // A minute of both clocks, and a little drift either way.
    assert_eq!(watch.observe(1_060, s(60)), None);
    assert_eq!(watch.observe(1_130, s(120)), None);
    assert_eq!(watch.observe(1_170, s(180)), None);
    // Exactly the threshold is not yet a jump; one more second is.
    assert_eq!(watch.observe(1_170 + 60 + 120, s(240)), None);
    assert_eq!(
        watch.observe(1_170 + 60 + 120 + 60 + 121, s(300)),
        Some(ClockJump { secs: 121 })
    );
    // Back by an hour.
    assert_eq!(
        watch.observe(1_170 + 60 + 120 + 60 + 121 + 60 - 3_600, s(360)),
        Some(ClockJump { secs: -3_600 })
    );
    let text = ClockJump { secs: 3_600 }.message();
    assert!(text.contains("jumped forward by 3600 s"), "{text}");
    assert!(
        text.contains("check time synchronisation on the host"),
        "{text}"
    );
    assert!(
        ClockJump { secs: -5 }
            .message()
            .contains("jumped back by 5 s")
    );
}

#[test]
fn a_jump_is_warned_about_until_the_next_unseal_and_is_not_corrected() {
    let store = store();
    let e = expiring(&store, "API_KEY");
    let clock = ManualClock::at(e - 100 * DAY);
    let mut notifier = Notifier::new(clock.clone(), RecordOnly, Schedule::default());
    notifier.step(&store);
    clock.set(e - 100 * DAY + 60, 60);
    notifier.step(&store);
    assert_eq!(store.clock_warning(), None);
    // The wall clock leaps past the expiry while a minute passes.
    clock.set(e + 5, 120);
    notifier.step(&store);
    let warning = store.clock_warning().unwrap();
    assert!(warning.contains("jumped forward by"), "{warning}");
    // Not corrected: serafd goes by the clock it now has, so the expiry notice is due.
    assert_eq!(held(&store, "API_KEY"), vec![0, 1, 3, 7, 14, 30]);
    // The warning stays until the next unseal.
    store.seal();
    assert!(store.clock_warning().is_some());
    unseal(&store);
    assert_eq!(store.clock_warning(), None);
}

#[test]
fn it_plans_on_each_tick_idles_while_sealed_and_catches_up_at_unseal() {
    let store = store();
    let e = expiring(&store, "API_KEY");
    let clock = ManualClock::at(e - 30 * DAY);
    let mut notifier = Notifier::new(clock.clone(), RecordOnly, Schedule::default());
    notifier.step(&store);
    assert_eq!(held(&store, "API_KEY"), vec![30]);
    // Not a tick yet: nothing is looked at, whatever the wall clock says.
    clock.set(e - 14 * DAY, 30);
    notifier.step(&store);
    assert_eq!(held(&store, "API_KEY"), vec![30]);
    clock.set(e - 14 * DAY, 60);
    notifier.step(&store);
    assert_eq!(held(&store, "API_KEY"), vec![14, 30]);

    // Sealed: ticks pass and nothing is evaluated.
    store.seal();
    clock.set(e - 7 * DAY, 120);
    notifier.step(&store);
    clock.set(e - 7 * DAY, 180);
    notifier.step(&store);
    // The unseal wakes it, without waiting for the next tick, and it catches up.
    unseal(&store);
    clock.set(e - 7 * DAY, 181);
    notifier.step(&store);
    assert_eq!(held(&store, "API_KEY"), vec![7, 14, 30]);
    // And the same moment again records nothing more.
    clock.set(e - 7 * DAY, 241);
    notifier.step(&store);
    assert_eq!(held(&store, "API_KEY"), vec![7, 14, 30]);
}

#[test]
fn the_withheld_flush_runs_on_its_own_ten_second_timer_and_seal_still_flushes() {
    let store = store();
    let clock = ManualClock::at(real_now());
    let mut notifier = Notifier::new(clock.clone(), RecordOnly, Schedule::default());
    let id = IdentityId::from_random([7; 16]);
    let queue = |subject: &str| store.queue_withheld_for_test(id, subject, real_now());

    queue("variable:global:::ONE");
    notifier.step(&store);
    assert_eq!(withheld_entries(&store), 1);

    // Queued, and not written before ten seconds have passed.
    queue("variable:global:::TWO");
    clock.set(real_now(), 9);
    notifier.step(&store);
    assert_eq!(withheld_entries(&store), 1);
    clock.set(real_now(), 10);
    notifier.step(&store);
    assert_eq!(withheld_entries(&store), 2);

    // Seal writes what is queued, whatever the timer says.
    queue("variable:global:::THREE");
    clock.set(real_now(), 11);
    notifier.step(&store);
    assert_eq!(withheld_entries(&store), 2);
    store.seal();
    unseal(&store);
    assert_eq!(withheld_entries(&store), 3);
}

/// A sink that records what the scheduler told it, and asks for delivery.
#[derive(Clone, Default)]
struct Recording {
    calls: Arc<Mutex<Vec<(usize, i64)>>>,
}

impl Sink for Recording {
    fn queues(&self) -> bool {
        true
    }

    fn deliver(&mut self, _store: &Store, plan: &NoticePlan, now: i64, _stop: &Stop) {
        self.calls.lock().unwrap().push((plan.recorded.len(), now));
    }
}

#[test]
fn a_sink_is_told_after_every_pass_and_sent_notices_wait_for_it() {
    let store = store();
    let e = expiring(&store, "API_KEY");
    let clock = ManualClock::at(e - 7 * DAY);
    let sink = Recording::default();
    let mut notifier = Notifier::new(clock.clone(), sink.clone(), Schedule::default());
    notifier.step(&store);
    clock.set(e - 7 * DAY + 60, 60);
    notifier.step(&store);
    // Told on both passes, also the one that recorded nothing (a retrying sink needs it).
    assert_eq!(
        *sink.calls.lock().unwrap(),
        vec![(3, e - 7 * DAY), (0, e - 7 * DAY + 60)]
    );
    // The 7-day reminder waits for delivery; the older ones were skipped.
    let notices = store
        .notices_for(&TargetName::Global, &VariableName::new("API_KEY").unwrap())
        .unwrap();
    let delivery = |d: u32| notices.iter().find(|n| n.days == d).unwrap().delivery;
    assert_eq!(delivery(7), Delivery::Pending);
    assert_eq!(delivery(14), Delivery::None);
}

fn wait_until(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ok() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_thread_stops_cleanly_and_writes_what_is_queued() {
    let store = Arc::new(store());
    let id = IdentityId::from_random([9; 16]);
    store.queue_withheld_for_test(id, "variable:global:::ONE", real_now());
    let schedule = Schedule {
        poll: Duration::from_millis(5),
        ..Schedule::default()
    };
    let handle = start_with(
        Arc::clone(&store),
        super::SystemClock::new(),
        RecordOnly,
        schedule,
    )
    .unwrap();
    // The first pass writes the entry queued before the start.
    wait_until("the first flush", || withheld_entries(&store) == 1);
    // This one is not due for ten seconds; stopping writes it.
    store.queue_withheld_for_test(id, "variable:global:::TWO", real_now());
    handle.stop();
    assert_eq!(withheld_entries(&store), 2);
    // Stopping again, and dropping, are harmless.
    handle.stop();
    drop(handle);
}

#[test]
fn status_carries_the_clock_warning_until_the_next_unseal() {
    use crate::control::Request;
    use crate::control::records::StatusInfo;
    use crate::control::server::dispatch;
    let store = store();
    let status = |store: &Store| dispatch(store, KdfParams::insecure_for_tests(), Request::Status);
    let warning = |store: &Store| {
        StatusInfo::decode(&status(store).body)
            .unwrap()
            .clock_warning
    };
    assert_eq!(warning(&store), None);
    store.set_clock_warning(Some(ClockJump { secs: 3_600 }.message()));
    let text = warning(&store).unwrap();
    assert!(text.contains("jumped forward by 3600 s"), "{text}");
    store.seal();
    unseal(&store);
    assert_eq!(warning(&store), None);
}

#[test]
fn stop_waits_for_the_thread_whoever_calls_it() {
    let store = Arc::new(store());
    let handle = Arc::new(
        start_with(
            Arc::clone(&store),
            super::SystemClock::new(),
            RecordOnly,
            Schedule {
                poll: Duration::from_millis(5),
                ..Schedule::default()
            },
        )
        .unwrap(),
    );
    let second = Arc::clone(&handle);
    let other = std::thread::spawn(move || second.stop());
    handle.stop();
    other.join().unwrap();
    // Both callers returned, so the thread has ended: its stop flag is set and it is gone.
    assert!(handle.join.lock().unwrap().is_none());
}

/// A sink that holds the thread in `deliver` until the test lets it go.
struct Held {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

impl Sink for Held {
    fn queues(&self) -> bool {
        true
    }

    fn deliver(&mut self, _store: &Store, _plan: &NoticePlan, _now: i64, stop: &Stop) {
        self.entered.send(()).unwrap();
        self.release.recv().unwrap();
        // The stop was asked for while this ran.
        assert!(stop.is_set());
    }
}

#[test]
fn a_stop_request_does_not_wait_and_the_wait_ends_at_its_deadline_or_with_the_thread() {
    let store = Arc::new(store());
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let (release_tx, release) = std::sync::mpsc::channel();
    let handle = start_with(
        Arc::clone(&store),
        super::SystemClock::new(),
        Held {
            entered: entered_tx,
            release,
        },
        Schedule {
            poll: Duration::from_millis(5),
            ..Schedule::default()
        },
    )
    .unwrap();
    entered.recv_timeout(Duration::from_secs(5)).unwrap();
    handle.request_stop();
    // The thread is held in the sink: the wait gives up at its deadline.
    assert!(!handle.wait_until(std::time::Instant::now() + Duration::from_millis(100)));
    release_tx.send(()).unwrap();
    assert!(handle.wait_until(std::time::Instant::now() + Duration::from_secs(30)));
    // Asking again, and the blocking stop, are harmless.
    assert!(handle.wait_until(std::time::Instant::now()));
    handle.stop();
}

/// Takes a while to drop.
struct SlowDrop;

impl Drop for SlowDrop {
    fn drop(&mut self) {
        std::thread::sleep(Duration::from_millis(600));
    }
}

impl Sink for SlowDrop {
    fn queues(&self) -> bool {
        false
    }

    fn deliver(&mut self, _store: &Store, _plan: &NoticePlan, _now: i64, _stop: &Stop) {}
}

#[test]
fn the_bounded_wait_does_not_wait_for_a_sink_that_is_slow_to_drop() {
    let handle = start_with(
        Arc::new(store()),
        super::SystemClock::new(),
        SlowDrop,
        Schedule {
            poll: Duration::from_millis(5),
            ..Schedule::default()
        },
    )
    .unwrap();
    handle.request_stop();
    let now = std::time::Instant::now();
    assert!(!handle.wait_until(now + Duration::from_millis(50)));
    assert!(handle.wait_until(now + Duration::from_secs(10)));
}
