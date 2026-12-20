//! The signing keys of the OIDC issuers (ADR 0027, "Issuer keys"): fetching, caching and
//! refreshing them.
//!
//! The module knows nothing of the store. The caller hands over the enabled issuers with
//! [`IssuerKeys::configure`] and asks for the keys of one issuer by its row id. A token never
//! chooses a URL: the only addresses ever fetched are the discovery URL made from a configured
//! issuer and the `jwks_uri` in its discovery document, which must pass the issuer's
//! [`JwksRule`].
//!
//! # How it works
//!
//! - **Its own runtime.** While at least one issuer fetches keys, the module has a small tokio
//!   runtime of its own, as the webhook has (ADR 0024). The system resolver runs on a blocking
//!   thread, so a lookup can outlive the task that asked for it; ending the runtime in the
//!   background means a stop never waits for one. With no issuer that fetches there is no
//!   runtime, no thread, no timer and no connection.
//! - **One task per issuer** loads the keys at once, refreshes them every hour (plus up to five
//!   minutes of random delay) and retries after a failure. A fetch is made by that task alone,
//!   so there is at most one per issuer, and a caller that goes away cannot cancel it. A
//!   semaphore keeps at most [`MAX_PARALLEL_FETCHES`] fetches running over all issuers.
//! - **One state, one lock.** The keys, the limits and the bookkeeping of all issuers sit in
//!   one structure behind a `std` mutex that is never held across an await.
//! - **Waiting callers** subscribe to a per-issuer counter while they hold the lock, and wait on
//!   the module's runtime for at most [`CALLER_WAIT`]. Many callers wait for the same fetch.
//! - **Reconfiguring and stopping.** An issuer whose configuration changed is a new entry with a
//!   new generation, and a finished fetch is stored only if the entry it was started for is
//!   still there. [`IssuerKeys::clear`] and [`IssuerKeys::configure`] never wait for the
//!   network.
//!
//! # Rules
//!
//! The values of ADR 0027 and the named constants below. Old keys are used for at most
//! [`MAX_STALE`] after the last success. A key that is gone from a new set is gone at once. An
//! unknown key id causes at most one refetch per issuer and [`UNKNOWN_KEY_INTERVAL`], and a
//! failed one counts too. A pinned key set never causes a connection and has no age.
//!
//! Nothing from an answer, no key id and no address is put into an error, a log line or an
//! event: only fixed words ([`FetchError::code`]).

mod clock;
mod fetch;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use seraf_oidc::{KeySet, KeySetError};
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::{Notify, Semaphore, oneshot, watch};
use tokio::task::{AbortHandle, JoinError, JoinHandle};

pub use clock::{Clock, SystemClock};
pub use fetch::FetchError;

use crate::outbound::client::Client;

/// How often the keys are refreshed after a success.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The most that is added to [`REFRESH_INTERVAL`], at random, so that issuers do not all
/// refresh together.
pub const REFRESH_JITTER_MAX: Duration = Duration::from_secs(5 * 60);
/// How long old keys may be used after the last success.
pub const MAX_STALE: Duration = Duration::from_secs(24 * 60 * 60);
/// The shortest time between two refetches caused by an unknown key id, per issuer.
pub const UNKNOWN_KEY_INTERVAL: Duration = Duration::from_secs(60);
/// The longest one refresh (the discovery document and the key set) may take.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest a call waits for a fetch.
pub const CALLER_WAIT: Duration = Duration::from_secs(10);
/// The most fetches that run at once, over all issuers.
pub const MAX_PARALLEL_FETCHES: usize = 4;
/// The waits after the first, second, third and fourth failure in a row.
pub const RETRY_STEPS: [Duration; 4] = [
    Duration::from_secs(60),
    Duration::from_secs(2 * 60),
    Duration::from_secs(4 * 60),
    Duration::from_secs(8 * 60),
];
/// The wait after every further failure.
pub const RETRY_STEADY: Duration = Duration::from_secs(15 * 60);
/// The shortest time between two [`KeyEvents::refresh_failed`] calls (and log lines) per issuer.
pub const EVENT_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// One enabled issuer. Issuers that are disabled are not handed over.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuerSource {
    /// The row id. The cache key.
    pub id: [u8; 16],
    /// The exact `iss` of its tokens.
    pub url: String,
    /// Where the keys come from.
    pub keys: KeySource,
}

impl std::fmt::Debug for IssuerSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerSource")
            .field("id", &hex(&self.id))
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// Where an issuer's keys come from.
#[derive(Clone, PartialEq, Eq)]
pub enum KeySource {
    /// Fetched from the issuer: its discovery document, then the key set that names.
    Fetched {
        /// Whether private addresses may be connected to. Nothing else: the connection is
        /// HTTPS all the same.
        allow_private: bool,
        /// What the discovery document's `jwks_uri` must be.
        jwks: JwksRule,
    },
    /// The stored key set. No connection is ever made for this issuer.
    Pinned(Arc<[u8]>),
}

impl std::fmt::Debug for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeySource::Fetched {
                allow_private,
                jwks,
            } => f
                .debug_struct("Fetched")
                .field("allow_private", allow_private)
                .field("jwks", jwks)
                .finish(),
            KeySource::Pinned(bytes) => write!(f, "Pinned({} bytes)", bytes.len()),
        }
    }
}

/// What the `jwks_uri` of a discovery document must be.
///
/// `Debug` does not show the URL of [`JwksRule::Exact`].
#[derive(Clone, PartialEq, Eq)]
pub enum JwksRule {
    /// A preset's URL, compared as an exact string.
    Exact(String),
    /// A custom issuer: the same origin as the issuer, and a path of whole segments below the
    /// issuer's path. A query, a `%` escape, an empty segment and `.` or `..` are refused.
    UnderIssuer,
}

impl std::fmt::Debug for JwksRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JwksRule::Exact(_) => f.write_str("Exact(..)"),
            JwksRule::UnderIssuer => f.write_str("UnderIssuer"),
        }
    }
}

/// The keys to check a token with.
#[derive(Clone, Debug)]
pub struct KeysInUse {
    /// The keys.
    pub keys: Arc<KeySet>,
    /// The version of this set. It grows with every set that is stored, over all issuers, so
    /// a version is never seen twice, also not after the issuer was reconfigured.
    pub version: u64,
}

/// What [`IssuerKeys::after_unknown_key`] found.
#[derive(Clone, Debug)]
pub enum Refetched {
    /// A set newer than the one the caller checked with.
    Newer(KeysInUse),
    /// No newer set: the issuer is pinned, the minute is not over, the fetch failed or took too
    /// long, or its keys did not change.
    NothingNewer,
}

/// Why there are no keys to check a token with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeysUnavailable {
    /// No such issuer is configured (any more).
    NotConfigured,
    /// The first load had not finished when the call stopped waiting.
    Pending,
    /// There are no keys, and the last attempt failed with this.
    Failed(FetchError),
    /// The last keys are older than [`MAX_STALE`] and no refresh has succeeded since.
    Expired,
}

/// What `serafd status` and `serafd oidc issuer ls` show about one issuer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyStatus {
    /// The row id.
    pub id: [u8; 16],
    /// The number of keys in use now.
    pub keys: usize,
    /// Whether the key set is pinned.
    pub pinned: bool,
    /// When the keys were last fetched, in Unix seconds.
    pub last_success: Option<i64>,
    /// When the last attempt failed, in Unix seconds, and why. Cleared by a success.
    pub last_error: Option<(i64, FetchError)>,
}

/// What the module reports to its owner.
pub trait KeyEvents: Send + Sync {
    /// A refresh failed. Called at most once per issuer and [`EVENT_INTERVAL`], from a thread
    /// of the module, never while a lock of the module is held.
    ///
    /// It should return quickly: it runs on one of the module's two worker threads. It can
    /// arrive just after [`IssuerKeys::clear`] or [`IssuerKeys::configure`] returned, for a
    /// fetch that was already finishing, so it must not assume the issuer is still configured
    /// or the store is still unsealed, and it must not panic or block for long.
    fn refresh_failed(&self, id: [u8; 16], error: FetchError);
}

/// The keys of the configured issuers. Cheap to clone: clones share everything.
///
/// Dropping the last clone does what [`IssuerKeys::clear`] does.
#[derive(Clone)]
pub struct IssuerKeys {
    shared: Arc<Shared>,
}

struct Shared {
    core: Arc<Core>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.core.clear();
    }
}

impl std::fmt::Debug for IssuerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IssuerKeys")
    }
}

/// The data and the rules of the module. Tasks hold it; the runtime is in [`State`] and never
/// ends up dropped by a task of its own.
struct Core {
    client: Client,
    events: Arc<dyn KeyEvents>,
    clock: Arc<dyn Clock>,
    slots: Arc<Semaphore>,
    /// At most one probe at a time.
    probe_slot: Semaphore,
    /// Counts the calls of `clear`, so that a running probe can end.
    stop: watch::Sender<u64>,
    state: Mutex<State>,
}

struct State {
    next_generation: u64,
    next_version: u64,
    entries: HashMap<[u8; 16], Entry>,
    runtime: Option<Runtime>,
}

struct Loaded {
    set: Arc<KeySet>,
    /// A digest of the document the set was read from.
    digest: [u8; 32],
    version: u64,
    /// The monotonic and the wall-clock time of the fetch.
    mono: Duration,
    wall: i64,
}

/// What only an issuer that fetches has.
struct Fetching {
    /// A fetch has been planned or is running.
    in_flight: bool,
    /// An unknown key id asked for a fetch that has not been planned yet.
    forced: bool,
    /// Failures in a row.
    failures: u32,
    /// When the next fetch is due, monotonic. `Duration::MAX` if nothing will ever fetch.
    next_due: Duration,
    last_unknown: Option<Duration>,
    last_event: Option<Duration>,
    kick: Arc<Notify>,
    task: Option<AbortHandle>,
}

struct Entry {
    /// Changes whenever the entry is made anew, so that the result of a fetch that was
    /// started for an older entry is recognised and thrown away.
    generation: u64,
    source: IssuerSource,
    loaded: Option<Loaded>,
    /// Keys were dropped because they were too old.
    expired: bool,
    /// Present for an issuer that fetches; absent for a pinned one.
    fetching: Option<Fetching>,
    last_success: Option<i64>,
    last_error: Option<(i64, FetchError)>,
    /// Counts the ends of fetches and, by being dropped, the end of the entry.
    progress: watch::Sender<u64>,
}

impl Entry {
    /// Ends the entry's task. Dropping it wakes whoever waits for it.
    fn retire(self) {
        if let Some(task) = self.fetching.and_then(|f| f.task) {
            task.abort();
        }
    }

    /// Whether the entry is served: a pinned one always, a fetching one while its task runs.
    fn is_alive(&self) -> bool {
        self.fetching
            .as_ref()
            .is_none_or(|f| f.task.as_ref().is_some_and(|t| !t.is_finished()))
    }

    /// Drops keys that are too old, by the larger of the two ages.
    fn expire(&mut self, mono: Duration, wall: i64) {
        let too_old = self.fetching.is_some()
            && self
                .loaded
                .as_ref()
                .is_some_and(|l| age(l, mono, wall) > MAX_STALE);
        if too_old {
            self.loaded = None;
            self.expired = true;
            // Nothing is left to use, so a fetch is due now. Only after failures does the wait
            // for the next attempt stay, so that an issuer that is down is not hammered.
            if let Some(f) = self.fetching.as_mut().filter(|f| f.failures == 0) {
                f.next_due = mono;
                f.kick.notify_one();
            }
        }
    }

    fn in_use(&self) -> Option<KeysInUse> {
        self.loaded.as_ref().map(|l| KeysInUse {
            keys: Arc::clone(&l.set),
            version: l.version,
        })
    }

    fn unavailable(&self) -> KeysUnavailable {
        if self.expired {
            KeysUnavailable::Expired
        } else {
            KeysUnavailable::Failed(self.last_error.map_or(FetchError::Internal, |(_, e)| e))
        }
    }

    fn announce(&self) {
        self.progress.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// The age of a key set: the larger of the monotonic and the wall-clock age. A wall clock that
/// was set back counts as no age at all.
fn age(loaded: &Loaded, mono: Duration, wall: i64) -> Duration {
    let by_mono = mono.saturating_sub(loaded.mono);
    let by_wall = u64::try_from(wall.saturating_sub(loaded.wall)).unwrap_or(0);
    by_mono.max(Duration::from_secs(by_wall))
}

/// The wait after the `failures`-th failure in a row (one or more).
fn backoff(failures: u32) -> Duration {
    let step = usize::try_from(failures.saturating_sub(1)).unwrap_or(usize::MAX);
    RETRY_STEPS.get(step).copied().unwrap_or(RETRY_STEADY)
}

/// A random delay between zero and [`REFRESH_JITTER_MAX`].
fn jitter() -> Duration {
    const MAX_MS: u64 = 5 * 60 * 1000;
    let mut bytes = [0_u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return Duration::ZERO;
    }
    Duration::from_millis(u64::from_le_bytes(bytes) % (MAX_MS + 1))
}

fn hex(id: &[u8; 16]) -> String {
    id.iter().fold(String::with_capacity(32), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn runtime() -> Option<Runtime> {
    Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .thread_name("issuer-keys")
        .enable_all()
        .build()
        .ok()
}

/// The task that waits for a caller, on the module's runtime. Dropping it, which is what a
/// caller that goes away does, ends the task. It never touches a fetch: the fetch belongs to the
/// issuer's own task.
struct Waiting<T>(JoinHandle<T>);

impl<T> Future for Waiting<T> {
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl<T> Drop for Waiting<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What a caller should do next.
enum Step<T> {
    Done(T),
    Wait(watch::Receiver<u64>),
}

enum Plan {
    Gone,
    Fetch,
    Sleep(Duration),
}

impl Core {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn handle(&self) -> Option<Handle> {
        self.lock().runtime.as_ref().map(|r| r.handle().clone())
    }

    /// Replaces the whole set of issuers.
    fn configure(self: &Arc<Self>, issuers: Vec<IssuerSource>) {
        // A pinned set is parsed before the lock is taken.
        let issuers: Vec<(IssuerSource, Option<Result<KeySet, KeySetError>>)> = issuers
            .into_iter()
            .map(|source| {
                let parsed = match &source.keys {
                    KeySource::Pinned(bytes) => Some(KeySet::parse(bytes)),
                    KeySource::Fetched { .. } => None,
                };
                (source, parsed)
            })
            .collect();
        let needs_runtime = issuers.iter().any(|(s, _)| s.keys.is_fetched());
        let mut ended_runtime = None;
        let mut old = {
            let mut guard = self.lock();
            let state = &mut *guard;
            let mut old = std::mem::take(&mut state.entries);
            if needs_runtime {
                if state.runtime.is_none() {
                    state.runtime = runtime();
                }
            } else {
                ended_runtime = state.runtime.take();
            }
            let handle = state.runtime.as_ref().map(|r| r.handle().clone());
            let (mono, wall) = (self.clock.mono(), self.clock.wall());
            let mut entries: HashMap<[u8; 16], Entry> = HashMap::new();
            for (source, parsed) in issuers {
                let id = source.id;
                if entries.contains_key(&id) {
                    // The same id twice: the first one counts.
                    continue;
                }
                if let Some(kept) = old.remove(&id).and_then(|e| {
                    // Unchanged, and either pinned or with a task that still runs. An entry
                    // whose task has ended for some reason is made anew.
                    if e.source == source && e.is_alive() {
                        Some(e)
                    } else {
                        e.retire();
                        None
                    }
                }) {
                    entries.insert(id, kept);
                    continue;
                }
                let generation = state.next_generation;
                state.next_generation += 1;
                let entry = match parsed {
                    Some(parsed) => {
                        let version = state.next_version;
                        state.next_version += 1;
                        pinned_entry(generation, source, parsed, version, mono, wall)
                    }
                    None => self.fetched_entry(generation, source, handle.as_ref(), mono, wall),
                };
                entries.insert(id, entry);
            }
            state.entries = entries;
            old
        };
        for (_, entry) in old.drain() {
            entry.retire();
        }
        if let Some(runtime) = ended_runtime {
            runtime.shutdown_background();
        }
    }

    fn fetched_entry(
        self: &Arc<Self>,
        generation: u64,
        source: IssuerSource,
        handle: Option<&Handle>,
        mono: Duration,
        wall: i64,
    ) -> Entry {
        let id = source.id;
        let kick = Arc::new(Notify::new());
        let task = handle.map(|handle| {
            handle
                .spawn(run_issuer(
                    Arc::clone(self),
                    id,
                    generation,
                    Arc::clone(&kick),
                ))
                .abort_handle()
        });
        let started = task.is_some();
        Entry {
            generation,
            source,
            loaded: None,
            expired: false,
            fetching: Some(Fetching {
                in_flight: false,
                forced: false,
                failures: 0,
                // Due at once. Without a runtime nothing ever is.
                next_due: if started { mono } else { Duration::MAX },
                last_unknown: None,
                last_event: None,
                kick,
                task,
            }),
            last_success: None,
            last_error: if started {
                None
            } else {
                Some((wall, FetchError::Internal))
            },
            progress: watch::channel(0).0,
        }
    }

    /// Forgets every key and ends every task and the runtime, without waiting for the network.
    fn clear(&self) {
        // A running probe ends too.
        self.stop.send_modify(|n| *n = n.wrapping_add(1));
        let (entries, runtime) = {
            let mut state = self.lock();
            (std::mem::take(&mut state.entries), state.runtime.take())
        };
        for (_, entry) in entries {
            entry.retire();
        }
        if let Some(runtime) = runtime {
            runtime.shutdown_background();
        }
    }

    /// What a call for the keys of `id` does now. The clock is read under the lock, here and in
    /// the other steps, so that no call judges the keys by an older time than the one before it.
    fn current_step(&self, id: [u8; 16]) -> Step<Result<KeysInUse, KeysUnavailable>> {
        let mut state = self.lock();
        let (mono, wall) = (self.clock.mono(), self.clock.wall());
        let Some(entry) = state.entries.get_mut(&id) else {
            return Step::Done(Err(KeysUnavailable::NotConfigured));
        };
        entry.expire(mono, wall);
        if let Some(keys) = entry.in_use() {
            return Step::Done(Ok(keys));
        }
        match &entry.fetching {
            Some(f) if f.in_flight || f.forced || f.next_due <= mono => {
                Step::Wait(entry.progress.subscribe())
            }
            // A pinned set that did not parse, or an issuer in its wait after a failure.
            _ => Step::Done(Err(entry.unavailable())),
        }
    }

    /// Waits, on the module's runtime, until the keys of `id` are there or the time is up.
    async fn wait_current(
        &self,
        id: [u8; 16],
        mut rx: watch::Receiver<u64>,
    ) -> Result<KeysInUse, KeysUnavailable> {
        let deadline = self.clock.mono() + CALLER_WAIT;
        loop {
            tokio::select! {
                // An error means the entry ended; the step below says what that means.
                _ = rx.changed() => {}
                () = self.clock.sleep_until(deadline) => return Err(KeysUnavailable::Pending),
            }
            match self.current_step(id) {
                Step::Done(result) => return result,
                Step::Wait(next) => rx = next,
            }
        }
    }

    /// What a call after an unknown key id does now. Decides, and starts a refetch if it may.
    fn unknown_key_step(&self, id: [u8; 16], seen: u64) -> Step<Refetched> {
        let mut state = self.lock();
        let (mono, wall) = (self.clock.mono(), self.clock.wall());
        let Some(entry) = state.entries.get_mut(&id) else {
            return Step::Done(Refetched::NothingNewer);
        };
        entry.expire(mono, wall);
        if let Some(keys) = entry.in_use().filter(|k| k.version > seen) {
            return Step::Done(Refetched::Newer(keys));
        }
        let rx = entry.progress.subscribe();
        let Some(f) = entry.fetching.as_mut() else {
            return Step::Done(Refetched::NothingNewer);
        };
        // A fetch that is running, or that an earlier call has just asked for.
        if f.in_flight || f.forced {
            return Step::Wait(rx);
        }
        if f.last_unknown
            .is_some_and(|at| mono < at.saturating_add(UNKNOWN_KEY_INTERVAL))
        {
            return Step::Done(Refetched::NothingNewer);
        }
        f.last_unknown = Some(mono);
        f.forced = true;
        f.kick.notify_one();
        Step::Wait(rx)
    }

    /// The newer keys after a fetch, if there are any.
    fn newer_than(&self, id: [u8; 16], seen: u64) -> Refetched {
        let mut state = self.lock();
        let (mono, wall) = (self.clock.mono(), self.clock.wall());
        let Some(entry) = state.entries.get_mut(&id) else {
            return Refetched::NothingNewer;
        };
        entry.expire(mono, wall);
        entry
            .in_use()
            .filter(|k| k.version > seen)
            .map_or(Refetched::NothingNewer, Refetched::Newer)
    }

    async fn wait_unknown(
        &self,
        id: [u8; 16],
        seen: u64,
        mut rx: watch::Receiver<u64>,
    ) -> Refetched {
        let deadline = self.clock.mono() + CALLER_WAIT;
        tokio::select! {
            // Either way, the answer is whatever is stored now.
            _ = rx.changed() => {}
            () = self.clock.sleep_until(deadline) => {}
        }
        self.newer_than(id, seen)
    }

    /// The task's next move for the entry `(id, generation)`. Marks a fetch as planned.
    fn plan(&self, id: [u8; 16], generation: u64) -> Plan {
        let mut state = self.lock();
        let mono = self.clock.mono();
        let Some(f) = state
            .entries
            .get_mut(&id)
            .filter(|e| e.generation == generation)
            .and_then(|e| e.fetching.as_mut())
        else {
            return Plan::Gone;
        };
        if f.forced || mono >= f.next_due {
            f.forced = false;
            f.in_flight = true;
            Plan::Fetch
        } else {
            Plan::Sleep(f.next_due)
        }
    }

    /// One fetch for the entry, after [`Core::plan`] said so.
    async fn run_fetch(&self, id: [u8; 16], generation: u64) {
        let Some((url, allow_private, rule)) = ({
            let state = self.lock();
            state
                .entries
                .get(&id)
                .filter(|e| e.generation == generation)
                .and_then(|e| match &e.source.keys {
                    KeySource::Fetched {
                        allow_private,
                        jwks,
                    } => Some((e.source.url.clone(), *allow_private, jwks.clone())),
                    KeySource::Pinned(_) => None,
                })
        }) else {
            return;
        };
        let outcome = self.fetch_limited(&url, allow_private, &rule).await;
        self.finish_fetch(id, generation, outcome);
    }

    /// One refresh, holding one of the parallel slots, within [`FETCH_TIMEOUT`].
    async fn fetch_limited(
        &self,
        url: &str,
        allow_private: bool,
        rule: &JwksRule,
    ) -> Result<fetch::Fetched, FetchError> {
        let Ok(permit) = Arc::clone(&self.slots).acquire_owned().await else {
            return Err(FetchError::Internal);
        };
        // The age of what is fetched counts from here, before the first request.
        let started = (self.clock.mono(), self.clock.wall());
        let deadline = started.0 + FETCH_TIMEOUT;
        let outcome = tokio::select! {
            result = fetch::fetch_keys(&self.client, url, allow_private, rule, started) => result,
            () = self.clock.sleep_until(deadline) => Err(FetchError::Timeout),
        };
        drop(permit);
        outcome
    }

    /// Stores what a fetch found, if the entry it was started for is still there. Returns
    /// whether it was stored.
    fn finish_fetch(
        &self,
        id: [u8; 16],
        generation: u64,
        outcome: Result<fetch::Fetched, FetchError>,
    ) -> bool {
        let (mono, wall) = (self.clock.mono(), self.clock.wall());
        let mut report = None;
        {
            let mut guard = self.lock();
            let state = &mut *guard;
            let Some(entry) = state
                .entries
                .get_mut(&id)
                .filter(|e| e.generation == generation)
            else {
                return false;
            };
            let Some(f) = entry.fetching.as_mut() else {
                return false;
            };
            f.in_flight = false;
            match outcome {
                Ok(found) => {
                    f.failures = 0;
                    f.next_due = mono.saturating_add(REFRESH_INTERVAL + jitter());
                    match entry.loaded.as_mut() {
                        // The same document again: the keys and their version stay, and the
                        // age starts over, from the start of this fetch.
                        Some(loaded) if loaded.digest == found.digest => {
                            loaded.mono = found.started.0;
                            loaded.wall = found.started.1;
                        }
                        _ => {
                            let version = state.next_version;
                            state.next_version += 1;
                            entry.loaded = Some(Loaded {
                                set: Arc::new(found.set),
                                digest: found.digest,
                                version,
                                mono: found.started.0,
                                wall: found.started.1,
                            });
                        }
                    }
                    entry.expired = false;
                    entry.last_success = Some(wall);
                    entry.last_error = None;
                }
                Err(error) => {
                    f.failures = f.failures.saturating_add(1);
                    f.next_due = mono.saturating_add(backoff(f.failures));
                    entry.last_error = Some((wall, error));
                    if f.last_event
                        .is_none_or(|at| mono >= at.saturating_add(EVENT_INTERVAL))
                    {
                        f.last_event = Some(mono);
                        report = Some(error);
                    }
                }
            }
            entry.announce();
        }
        if let Some(error) = report {
            tracing::warn!(issuer = %hex(&id), code = error.code(), "refreshing the issuer's keys failed");
            self.events.refresh_failed(id, error);
        }
        true
    }

    fn status(&self) -> Vec<KeyStatus> {
        let mut state = self.lock();
        let (mono, wall) = (self.clock.mono(), self.clock.wall());
        let mut all: Vec<KeyStatus> = state
            .entries
            .iter_mut()
            .map(|(id, entry)| {
                entry.expire(mono, wall);
                KeyStatus {
                    id: *id,
                    keys: entry.loaded.as_ref().map_or(0, |l| l.set.len()),
                    pinned: entry.fetching.is_none(),
                    last_success: entry.last_success,
                    last_error: entry.last_error,
                }
            })
            .collect();
        all.sort_by_key(|s| s.id);
        all
    }
}

impl KeySource {
    fn is_fetched(&self) -> bool {
        matches!(self, KeySource::Fetched { .. })
    }
}

fn pinned_entry(
    generation: u64,
    source: IssuerSource,
    parsed: Result<KeySet, KeySetError>,
    version: u64,
    mono: Duration,
    wall: i64,
) -> Entry {
    let (loaded, last_error) = match parsed {
        Ok(set) => (
            Some(Loaded {
                set: Arc::new(set),
                digest: [0; 32],
                version,
                mono,
                wall,
            }),
            None,
        ),
        Err(e) => (None, Some((wall, FetchError::Keys(e)))),
    };
    Entry {
        generation,
        source,
        loaded,
        expired: false,
        fetching: None,
        last_success: None,
        last_error,
        progress: watch::channel(0).0,
    }
}

/// The task of one issuer that fetches: sleeps until a fetch is due or asked for, fetches,
/// repeats. It ends when its entry is gone.
async fn run_issuer(core: Arc<Core>, id: [u8; 16], generation: u64, kick: Arc<Notify>) {
    loop {
        match core.plan(id, generation) {
            Plan::Gone => return,
            Plan::Fetch => core.run_fetch(id, generation).await,
            Plan::Sleep(due) => {
                tokio::select! {
                    () = core.clock.sleep_until(due) => {}
                    () = kick.notified() => {}
                }
            }
        }
    }
}

impl IssuerKeys {
    /// An empty set of issuers that reads the real time. Nothing runs until
    /// [`IssuerKeys::configure`] is given an issuer that fetches.
    #[must_use]
    pub fn new(client: Client, events: Arc<dyn KeyEvents>) -> Self {
        Self::with_clock(client, events, Arc::new(SystemClock::new()))
    }

    /// As [`IssuerKeys::new`], with a given clock.
    #[must_use]
    pub fn with_clock(client: Client, events: Arc<dyn KeyEvents>, clock: Arc<dyn Clock>) -> Self {
        Self {
            shared: Arc::new(Shared {
                core: Arc::new(Core {
                    client,
                    events,
                    clock,
                    slots: Arc::new(Semaphore::new(MAX_PARALLEL_FETCHES)),
                    probe_slot: Semaphore::new(1),
                    stop: watch::channel(0).0,
                    state: Mutex::new(State {
                        next_generation: 1,
                        next_version: 1,
                        entries: HashMap::new(),
                        runtime: None,
                    }),
                }),
            }),
        }
    }

    /// Replaces the whole set of issuers: after the unseal and after every change of an issuer.
    ///
    /// An issuer that is gone or whose configuration changed loses its keys before this
    /// returns, and the result of a fetch that was started for the old configuration is thrown
    /// away. An unchanged issuer keeps its keys, their age and its limits. A new issuer that
    /// fetches starts loading at once, in the background. Never waits for the network; can be
    /// called from any thread, also from async code.
    ///
    /// Calls of `configure` and [`IssuerKeys::clear`] are not ordered among themselves by this
    /// module: the last one to take the module's lock wins. A caller that reads the issuer rows
    /// and then calls `configure`, while another thread seals and calls `clear`, must make the
    /// reading and the call one step under a lock of its own, together with the other, or a
    /// `configure` made from older rows can arrive after the `clear` and bring the keys back.
    pub fn configure(&self, issuers: Vec<IssuerSource>) {
        self.shared.core.configure(issuers);
    }

    /// The keys to check a token with. Waits for the first load if there are none yet, at most
    /// [`CALLER_WAIT`].
    ///
    /// Each waiting call is a small task of the module, which ends when the call is dropped, but
    /// a call can wait [`CALLER_WAIT`] long, so the caller must itself limit how many requests
    /// may wait here at once.
    ///
    /// # Errors
    ///
    /// [`KeysUnavailable`], with the reason.
    pub async fn current(&self, id: [u8; 16]) -> Result<KeysInUse, KeysUnavailable> {
        let core = &self.shared.core;
        match core.current_step(id) {
            Step::Done(result) => result,
            Step::Wait(rx) => {
                // No runtime although the issuer was there a moment ago: it was cleared.
                let Some(handle) = core.handle() else {
                    return Err(KeysUnavailable::NotConfigured);
                };
                let task = {
                    let core = Arc::clone(core);
                    Waiting(handle.spawn(async move { core.wait_current(id, rx).await }))
                };
                // A task that was ended by `clear` says the issuer is gone.
                task.await.unwrap_or(Err(KeysUnavailable::NotConfigured))
            }
        }
    }

    /// After `ErrorClass::UnknownKey`: `seen` is the version the token was checked with.
    ///
    /// If a newer set is stored it is returned at once; if a fetch for this issuer is running,
    /// this waits for it; if the last refetch for an unknown key was less than
    /// [`UNKNOWN_KEY_INTERVAL`] ago, or the issuer is pinned, the answer is
    /// [`Refetched::NothingNewer`] at once. Otherwise it starts a refetch and waits for it, at
    /// most [`CALLER_WAIT`]; the fetch goes on if the wait ends first.
    pub async fn after_unknown_key(&self, id: [u8; 16], seen: u64) -> Refetched {
        let core = &self.shared.core;
        match core.unknown_key_step(id, seen) {
            Step::Done(result) => result,
            Step::Wait(rx) => {
                let Some(handle) = core.handle() else {
                    return Refetched::NothingNewer;
                };
                let task = {
                    let core = Arc::clone(core);
                    Waiting(handle.spawn(async move { core.wait_unknown(id, seen, rx).await }))
                };
                task.await.unwrap_or(Refetched::NothingNewer)
            }
        }
    }

    /// Seal and stop: forgets all keys and ends all fetches, tasks and threads. Does not wait
    /// for the network, not even for a name lookup that never returns. Can be called from any
    /// thread, also from async code. A later [`IssuerKeys::configure`] starts again.
    ///
    /// See [`IssuerKeys::configure`] for the order of the two calls. A fetch that is just
    /// finishing may still call [`KeyEvents::refresh_failed`] after this returns.
    pub fn clear(&self) {
        self.shared.core.clear();
    }

    /// What is known about each configured issuer, in the order of their ids.
    #[must_use]
    pub fn status(&self) -> Vec<KeyStatus> {
        self.shared.core.status()
    }

    /// One fetch for `serafd oidc issuer test`, also for an issuer that is not stored: the
    /// number of keys it gives. Does not touch the cache, the limits or the events. A pinned
    /// source is only parsed.
    ///
    /// At most one probe runs at a time, and it takes one of the [`MAX_PARALLEL_FETCHES`] slots
    /// like any fetch, so there are never more than that many fetches at once, probes included.
    /// Waiting for the probe slot, waiting for the fetch slot and the fetch itself together may
    /// take [`FETCH_TIMEOUT`]; after that the error is [`FetchError::Timeout`].
    /// [`IssuerKeys::clear`] ends a running probe with [`FetchError::Internal`].
    ///
    /// The fetch runs on a thread of its own with a runtime of its own, which ends in the
    /// background, so a name lookup that never returns cannot hold the caller or the process.
    ///
    /// # Errors
    ///
    /// [`FetchError`], with the reason.
    pub async fn probe(&self, source: &IssuerSource) -> Result<usize, FetchError> {
        let (allow_private, rule) = match &source.keys {
            KeySource::Pinned(bytes) => {
                return KeySet::parse(bytes)
                    .map(|set| set.len())
                    .map_err(FetchError::Keys);
            }
            KeySource::Fetched {
                allow_private,
                jwks,
            } => (*allow_private, jwks.clone()),
        };
        let url = source.url.clone();
        let core = Arc::clone(&self.shared.core);
        let deadline = core.clock.mono() + FETCH_TIMEOUT;
        let mut stop = core.stop.subscribe();
        let (tx, rx) = oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("issuer-keys-probe".into())
            .spawn(move || {
                let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
                    let _ = tx.send(Err(FetchError::Internal));
                    return;
                };
                let outcome = runtime.block_on(async {
                    tokio::select! {
                        result = async {
                            let Ok(_one_at_a_time) = core.probe_slot.acquire().await else {
                                return Err(FetchError::Internal);
                            };
                            core.fetch_limited(&url, allow_private, &rule).await
                        } => result,
                        () = core.clock.sleep_until(deadline) => Err(FetchError::Timeout),
                        _ = stop.changed() => Err(FetchError::Internal),
                    }
                });
                // A lookup that is still running is left to finish alone.
                runtime.shutdown_background();
                let _ = tx.send(outcome.map(|found| found.set.len()));
            });
        if spawned.is_err() {
            return Err(FetchError::Internal);
        }
        rx.await.unwrap_or(Err(FetchError::Internal))
    }
}

#[cfg(test)]
impl IssuerKeys {
    /// The generation of the entry of `id`, for tests that finish a fetch by hand.
    fn generation_of(&self, id: [u8; 16]) -> Option<u64> {
        self.shared
            .core
            .lock()
            .entries
            .get(&id)
            .map(|e| e.generation)
    }

    /// Ends the task of the entry of `id`, as if it had failed.
    fn end_task_for_test(&self, id: [u8; 16]) -> Option<AbortHandle> {
        let mut state = self.shared.core.lock();
        let task = state
            .entries
            .get_mut(&id)?
            .fetching
            .as_mut()?
            .task
            .clone()?;
        task.abort();
        Some(task)
    }

    /// How many tasks are alive on the module's runtime.
    fn alive_tasks(&self) -> usize {
        self.shared
            .core
            .lock()
            .runtime
            .as_ref()
            .map_or(0, |r| r.metrics().num_alive_tasks())
    }

    /// Whether the module's runtime exists.
    fn has_runtime(&self) -> bool {
        self.shared.core.lock().runtime.is_some()
    }

    /// Finishes a fetch for the entry that had `generation`, as a fetch task would.
    fn finish_for_test(
        &self,
        id: [u8; 16],
        generation: u64,
        outcome: Result<KeySet, FetchError>,
        started: (Duration, i64),
    ) -> bool {
        let outcome = outcome.map(|set| fetch::Fetched {
            set,
            digest: [0xff; 32],
            started,
        });
        self.shared.core.finish_fetch(id, generation, outcome)
    }
}
