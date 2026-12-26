//! The runner API: gRPC over mutual TLS (ADRs 0003, 0009, 0018 and 0019).
//!
//! The API runs on its own thread with a small tokio runtime. A supervisor opens the
//! port only while the store is unsealed, the access data passed its check and a CA
//! exists, with a server key made at that unseal and never written to disk. It closes
//! the port at seal and opens it again, with a new key, at the next unseal.
//!
//! * [`tls`] and [`verifier`]: the TLS 1.3 configuration and the logging client verifier.
//! * [`listener`]: accepting connections with a cap and a handshake timeout.
//! * [`door`]: no new connections while the store derives keys for a change.
//! * [`layer`]: the revision check, the authentication and the response headers.
//! * [`job_token`]: a request with a job token (ADR 0027) instead of a certificate.
//! * [`issuers`]: the signing keys of the token issuers, kept in step with the store.
//! * [`variables`], [`identity`] and [`enrollment`]: the services.
//! * [`errors`]: the catalogue of everything a caller can be told.

pub mod door;
pub mod enrollment;
pub mod errors;
pub mod identity;
pub mod issuers;
pub mod job_token;
pub mod layer;
pub mod listener;
pub mod pki;
pub mod places;
pub mod ratelimit;
pub mod tls;
pub mod variables;
pub mod verifier;

mod cycle;

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls_pki_types::{ServerName, UnixTime};
use seraf_store::Store;
use tokio::runtime::Builder;
use tokio::sync::{Semaphore, oneshot, watch};

use crate::control::records::{Listener, ListenerReason};
use errors::ApiError;
use issuers::IssuerHub;

/// The default address of the runner API.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:8443";

/// The time source for the server certificate's renewal; tests replace it.
pub type Clock = Arc<dyn Fn() -> UnixTime + Send + Sync>;

/// How the runner API is set up.
#[derive(Clone)]
pub struct ApiConfig {
    /// The address to listen on.
    pub listen: SocketAddr,
    /// The names the server certificate covers, besides localhost.
    pub server_names: Vec<ServerName<'static>>,
    /// Most connections with a verified client certificate at once.
    pub max_connections: usize,
    /// Most handshakes in progress at once.
    pub max_handshakes: usize,
    /// How many of those one source may have. Many runners can share one address, so it is half
    /// of all.
    pub max_handshakes_per_source: usize,
    /// Most established connections at once that have no client certificate, while no issuer
    /// of job tokens is set up.
    pub max_unverified: usize,
    /// Most of those from one source (an IPv4 address or an IPv6 /56), while no issuer is set
    /// up.
    pub max_unverified_per_source: usize,
    /// The same as `max_unverified`, once an issuer is set up: jobs connect without a
    /// certificate until their token is accepted.
    pub max_unverified_with_issuer: usize,
    /// The same as `max_unverified_per_source`, once an issuer is set up.
    pub max_unverified_per_source_with_issuer: usize,
    /// How long a connection without a client certificate waits for a free place among
    /// them before it is dropped.
    pub unverified_wait: Duration,
    /// The most that a key derivation of the unsealed store waits, with new connections held back,
    /// for the handshakes and the connections without a certificate to end.
    pub door_wait: Duration,
    /// How long a connection without a client certificate may stay open, as long as no token
    /// on it was accepted and no `Enroll` call on it passed the enrollment rate limits.
    pub unverified_lifetime: Duration,
    /// How long such a connection may stay open once an `Enroll` call on it passed both
    /// enrollment rate limits.
    pub enroll_lifetime: Duration,
    /// How long before the end of such a connection a wait for an issuer's keys is given up,
    /// so that the answer can still be sent.
    pub unverified_key_margin: Duration,
    /// Most connections without a client certificate at once that moved to the main cap because
    /// a job token on them was accepted. The rest of `max_connections` stays for certificates.
    pub max_moved_job_connections: usize,
    /// How long a client has to finish its TLS handshake.
    pub handshake_timeout: Duration,
    /// How often the server certificate is checked for renewal.
    pub refresh_interval: Duration,
    /// How long requests in flight get after the port closes.
    pub shutdown_grace: Duration,
    /// The time source for certificate renewal.
    pub clock: Clock,
    /// Most `Enroll` calls a minute over all callers (`--enroll-limit`).
    pub enroll_per_minute: u32,
    /// Most `Enroll` calls a minute from one source, an IPv4 address or an IPv6 /56
    /// (`--enroll-limit-per-source`). Tests raise it.
    pub enroll_per_source: u32,
    /// The signing keys of the job-token issuers. Without them no job token is accepted: its
    /// issuer is unknown.
    pub issuers: Option<Arc<IssuerHub>>,
}

impl ApiConfig {
    /// The production settings for `listen` and `server_names`.
    #[must_use]
    pub fn new(listen: SocketAddr, server_names: Vec<ServerName<'static>>) -> Self {
        Self {
            listen,
            server_names,
            max_connections: 128,
            max_handshakes: MAX_HANDSHAKES,
            max_handshakes_per_source: MAX_HANDSHAKES_PER_SOURCE,
            max_unverified: MAX_UNVERIFIED,
            max_unverified_per_source: MAX_UNVERIFIED_PER_SOURCE,
            max_unverified_with_issuer: MAX_UNVERIFIED_WITH_ISSUER,
            max_unverified_per_source_with_issuer: MAX_UNVERIFIED_PER_SOURCE_WITH_ISSUER,
            unverified_wait: UNVERIFIED_WAIT,
            door_wait: DOOR_WAIT,
            unverified_lifetime: UNVERIFIED_LIFETIME,
            enroll_lifetime: ENROLL_LIFETIME,
            unverified_key_margin: UNVERIFIED_KEY_MARGIN,
            max_moved_job_connections: MAX_MOVED_JOB_CONNECTIONS,
            handshake_timeout: Duration::from_secs(5),
            refresh_interval: Duration::from_secs(3600),
            shutdown_grace: Duration::from_secs(5),
            clock: Arc::new(crate::ca::now),
            enroll_per_minute: ratelimit::ENROLLS_PER_MINUTE,
            enroll_per_source: ratelimit::ENROLLS_PER_SOURCE_PER_MINUTE,
            issuers: None,
        }
    }
}

/// Connections without a client certificate at once while no issuer of job tokens is set up.
pub const MAX_UNVERIFIED: usize = 16;
/// How many of those one source may have (an IPv4 address or an IPv6 /56).
pub const MAX_UNVERIFIED_PER_SOURCE: usize = 4;
/// Connections without a client certificate at once once an issuer is set up: every job starts
/// with one, until its token is accepted and the connection moves to the main cap.
pub const MAX_UNVERIFIED_WITH_ISSUER: usize = 64;
/// How many of those one source may have.
pub const MAX_UNVERIFIED_PER_SOURCE_WITH_ISSUER: usize = 16;
/// Handshakes in progress at once, over all sources. A connection that waits for a place after
/// its handshake counts as well.
pub const MAX_HANDSHAKES: usize = 256;
/// How many of those one source may have.
pub const MAX_HANDSHAKES_PER_SOURCE: usize = MAX_HANDSHAKES / 2;
/// Connections that moved to the main cap because a job token on them was accepted, at once:
/// half of the main cap, so that jobs never take all of it. One above it stays in the small pool
/// and is served until its short life ends.
pub const MAX_MOVED_JOB_CONNECTIONS: usize = 64;
/// How long a connection waits for a free place among those without a client certificate, keeping
/// its place among the handshakes, before it is dropped. The server sends nothing on it until
/// then, so a client can tell a dropped connection from a served one by the server's first bytes.
/// `seraf` waits 10 seconds for a connection (`CONNECT_TIMEOUT` in `crates/seraf/src/client.rs`),
/// so this must stay well below that.
pub const UNVERIFIED_WAIT: Duration = Duration::from_secs(5);
/// How long a key derivation of the unsealed store waits at most, with new connections held back, for
/// the handshakes and the connections without a certificate to end. `seraf` waits 10 seconds
/// for a connection, so this and the derivations must stay well below that.
pub const DOOR_WAIT: Duration = Duration::from_secs(5);
/// How long a connection without a client certificate lives, as long as no job token on it was
/// accepted and it enrolled nothing. A connection whose token was accepted moves to the main cap
/// and has no such limit.
pub const UNVERIFIED_LIFETIME: Duration = Duration::from_secs(10);
/// How long such a connection lives once an `Enroll` call on it passed both rate limits.
pub const ENROLL_LIFETIME: Duration = Duration::from_secs(30);
/// How long before its end a connection that has not moved gives up a wait for an issuer's keys.
pub const UNVERIFIED_KEY_MARGIN: Duration = Duration::from_millis(500);
/// Requests in progress at once from authenticated callers, over all connections.
pub const MAX_IN_FLIGHT: usize = 64;
/// Requests in progress at once from one identity: a quarter of [`MAX_IN_FLIGHT`], so
/// one runner with stuck jobs cannot use every permit.
pub const MAX_IN_FLIGHT_PER_IDENTITY: usize = MAX_IN_FLIGHT / 4;
/// How long a request waits for a permit of its identity before it is refused.
pub const IDENTITY_WAIT: Duration = Duration::from_secs(10);
/// Signature checks (and the sign-in that follows) of job tokens at once. The others wait; none
/// is refused for it. A caller that waits for an issuer's keys holds none of these.
pub const MAX_TOKEN_CHECKS: usize = 4;
/// Requests with a job token that wait for an issuer's first keys at once; above it they are
/// answered `issuer-unavailable`.
pub const MAX_KEY_WAITERS: usize = 128;
/// How many of those one issuer may use, so that one issuer cannot use them all.
pub const MAX_KEY_WAITERS_PER_ISSUER: usize = MAX_KEY_WAITERS / 2;
/// Requests with a job token that wait for a refetch of keys after an unknown key id at once.
/// They have places of their own, so that they never use up the places of the requests that
/// wait for an issuer's first keys.
pub const MAX_UNKNOWN_KEY_WAITERS: usize = 128;
/// How many of those one issuer may use.
pub const MAX_UNKNOWN_KEY_WAITERS_PER_ISSUER: usize = MAX_UNKNOWN_KEY_WAITERS / 2;
/// How many places for waiting for keys (of either kind) one source may hold, counted only for
/// connections that have not moved to the main cap.
pub const MAX_WAITERS_PER_SOURCE: usize = 16;
/// `Enroll` calls in progress at once. They come from callers without a certificate and
/// have their own limit, so they never take permits that authenticated calls need.
pub const MAX_ENROLLS_IN_FLIGHT: usize = 4;

/// What every connection and every request shares.
pub struct Shared {
    /// The store.
    pub store: Arc<Store>,
    /// Told when a request finds that the access check failed, so the port closes.
    wake: Option<Notifier>,
    /// Permits for authenticated requests.
    calls: Arc<Semaphore>,
    /// Permits for `Enroll`.
    enrolls: Arc<Semaphore>,
    /// The limit on `Enroll` calls per minute, over all callers.
    enroll_rate: ratelimit::TokenBucket,
    /// What `enroll_rate` allows, for the log lines.
    enroll_per_minute: u32,
    /// The limit on `Enroll` calls per minute from one source.
    enroll_source_rate: ratelimit::KeyedLimit<std::net::IpAddr>,
    /// What `enroll_source_rate` allows, for the log lines.
    enroll_per_source_per_minute: u32,
    /// The limit on `Renew` calls per identity.
    renew_rate: ratelimit::KeyedLimit<seraf_core::IdentityId>,
    /// Permits per identity for authenticated requests. A request takes its identity's
    /// permit before the shared one, so a waiting request holds no shared permit.
    identity_calls: Arc<ratelimit::InFlightPerKey<seraf_core::IdentityId>>,
    /// How long a request waits for its identity's permit; tests shorten it.
    identity_wait: Duration,
    /// The limit on the log lines about that limit being reached, apart from
    /// `rate_log` so neither can suppress the other's lines.
    identity_log: ratelimit::LogLimiter,
    /// The limit on the log lines about those limits being reached.
    rate_log: ratelimit::LogLimiter,
    /// The CAs of this cycle, which sign client certificates. None only in tests of the
    /// layer; a call that needs it then answers `internal`.
    ca: Option<Arc<pki::CaSet>>,
    /// The signing keys of the token issuers. None: no issuer is known, and no token is
    /// accepted.
    issuers: Option<Arc<IssuerHub>>,
    /// Permits for the checks of job tokens.
    token_checks: Arc<Semaphore>,
    /// Places for requests that wait for an issuer's first keys.
    key_waiters: Arc<places::Places>,
    /// Places for requests that wait for a refetch after an unknown key id.
    unknown_key_waiters: Arc<places::Places>,
    /// The limit on the log lines about tokens that no known issuer can check: one bucket
    /// for all of them, so that an unknown issuer cannot cost memory or fill the log.
    unknown_issuer_log: ratelimit::LogLimiter,
    /// The same for tokens that cannot be read: one bucket for all of them.
    unreadable_token_log: ratelimit::LogLimiter,
}

impl Shared {
    /// Shared state over `store`; `wake` is the supervisor's notifier, if there is one.
    #[must_use]
    pub fn new(store: Arc<Store>, wake: Option<Notifier>) -> Self {
        Self {
            store,
            wake,
            calls: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            enrolls: Arc::new(Semaphore::new(MAX_ENROLLS_IN_FLIGHT)),
            enroll_rate: ratelimit::TokenBucket::enroll(ratelimit::ENROLLS_PER_MINUTE),
            enroll_per_minute: ratelimit::ENROLLS_PER_MINUTE,
            enroll_source_rate: ratelimit::enroll_per_source(
                ratelimit::ENROLLS_PER_SOURCE_PER_MINUTE,
            ),
            enroll_per_source_per_minute: ratelimit::ENROLLS_PER_SOURCE_PER_MINUTE,
            renew_rate: ratelimit::renew_per_identity(),
            identity_calls: ratelimit::InFlightPerKey::new(MAX_IN_FLIGHT_PER_IDENTITY),
            identity_wait: IDENTITY_WAIT,
            identity_log: ratelimit::LogLimiter::new(1, Duration::from_secs(60)),
            rate_log: ratelimit::LogLimiter::new(1, Duration::from_secs(60)),
            ca: None,
            issuers: None,
            token_checks: Arc::new(Semaphore::new(MAX_TOKEN_CHECKS)),
            key_waiters: places::Places::new(
                MAX_KEY_WAITERS,
                MAX_KEY_WAITERS_PER_ISSUER,
                MAX_WAITERS_PER_SOURCE,
            ),
            unknown_key_waiters: places::Places::new(
                MAX_UNKNOWN_KEY_WAITERS,
                MAX_UNKNOWN_KEY_WAITERS_PER_ISSUER,
                MAX_WAITERS_PER_SOURCE,
            ),
            unknown_issuer_log: ratelimit::LogLimiter::new(1, Duration::from_secs(60)),
            unreadable_token_log: ratelimit::LogLimiter::new(1, Duration::from_secs(60)),
        }
    }

    /// The same, with the signing keys of the job-token issuers.
    #[must_use]
    pub fn with_issuers(mut self, issuers: Option<Arc<IssuerHub>>) -> Self {
        self.issuers = issuers;
        self
    }

    /// The same, with at most `per_minute` `Enroll` calls a minute from one source.
    #[must_use]
    pub fn with_enroll_per_source(mut self, per_minute: u32) -> Self {
        self.enroll_source_rate = ratelimit::enroll_per_source(per_minute);
        self.enroll_per_source_per_minute = per_minute;
        self
    }

    /// The same, with at most `per_minute` `Enroll` calls a minute over all callers.
    #[must_use]
    pub fn with_enroll_per_minute(mut self, per_minute: u32) -> Self {
        self.enroll_rate = ratelimit::TokenBucket::enroll(per_minute);
        self.enroll_per_minute = per_minute;
        self
    }

    /// The same, with requests waiting `wait` for their identity's permit (for tests; the
    /// production wait is [`IDENTITY_WAIT`]).
    #[must_use]
    pub fn with_identity_wait(mut self, wait: Duration) -> Self {
        self.identity_wait = wait;
        self
    }

    /// The same, with the CAs that sign the client certificates of `Enroll` and `Renew`.
    #[must_use]
    pub fn with_ca(mut self, ca: Arc<pki::CaSet>) -> Self {
        self.ca = Some(ca);
        self
    }

    /// Runs store work on a blocking thread, so a slow disk never stalls the runtime. The
    /// work keeps the permits of the request it belongs to until it ends, even if the
    /// request is cancelled meanwhile; otherwise cancelled requests could queue work
    /// without limit.
    ///
    /// # Errors
    ///
    /// [`ApiError::Internal`] if the thread panicked.
    pub async fn blocking<T, F>(&self, work: F) -> Result<T, ApiError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.blocking_with(layer::current_permits(), work).await
    }

    /// [`Self::blocking`] with the permits given, for work before the request is served.
    async fn blocking_with<T, F>(
        &self,
        permits: Option<Arc<layer::Admitted>>,
        work: F,
    ) -> Result<T, ApiError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        tokio::task::spawn_blocking(move || {
            let _permits = permits;
            work()
        })
        .await
        .map_err(|e| ApiError::internal("blocking task", &e))
    }
}

/// What the supervisor is told after a control request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Signal {
    /// Counts the requests that can change the master key (init, unseal, seal, recover).
    /// The listener cycle restarts when it changes, so every unseal gets a new key.
    session: u64,
    /// Counts every control request.
    tick: u64,
}

/// Tells the supervisor that something may have changed, and the key cache of the job-token
/// issuers, which then reads the issuer rows again.
#[derive(Clone)]
pub struct Notifier {
    signal: Arc<watch::Sender<Signal>>,
    issuers: Option<Arc<IssuerHub>>,
}

impl Notifier {
    /// Call after every control request; `key_changed` for init, unseal, seal and recover.
    ///
    /// The key cache is refreshed first, in this thread and without waiting for the network:
    /// after a request that unsealed, sealed or changed the issuers, the cache is already right
    /// when the answer is written.
    pub fn poke(&self, key_changed: bool) {
        if let Some(issuers) = &self.issuers {
            issuers.refresh_issuers();
        }
        self.signal.send_modify(|s| {
            s.tick = s.tick.wrapping_add(1);
            if key_changed {
                s.session = s.session.wrapping_add(1);
            }
        });
    }
}

/// Whether the runner API listens, for `serafd status` and for tests.
#[derive(Debug)]
pub struct ListenerStatus {
    state: Mutex<(Listener, Option<SocketAddr>)>,
}

impl ListenerStatus {
    fn new() -> Self {
        Self {
            state: Mutex::new((Listener::Closed(ListenerReason::NotStarted), None)),
        }
    }

    /// The current state.
    #[must_use]
    pub fn get(&self) -> Listener {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).0
    }

    /// The address the port is bound to, while it listens.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1
    }

    fn set(&self, listener: Listener, addr: Option<SocketAddr>) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = (listener, addr);
    }
}

/// The parts of the runner API the control socket needs.
#[derive(Clone)]
pub struct ApiControl {
    /// Poked after every control request.
    pub notifier: Notifier,
    /// Read by `status`.
    pub status: Arc<ListenerStatus>,
}

/// A running runner API. Dropping it stops the thread (used by tests; the daemon runs it
/// until the process exits).
pub struct RunnerApi {
    #[cfg(test)]
    door: Arc<door::Door>,
    control: ApiControl,
    issuers: Option<Arc<IssuerHub>>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl RunnerApi {
    /// What to hand to the control server.
    #[must_use]
    pub fn control(&self) -> ApiControl {
        self.control.clone()
    }
}

impl Drop for RunnerApi {
    fn drop(&mut self) {
        // The keys first and without waiting, so that a request that waits for them ends at
        // once and the join below does not wait for it.
        if let Some(issuers) = &self.issuers {
            issuers.stop();
        }
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Starts the runner API's thread. The port opens when the store is unsealed.
///
/// Call it after the process blocked its signals, so the threads of the runtime inherit
/// the mask.
///
/// # Errors
///
/// An I/O error if the runtime or the thread cannot be created.
pub fn start(store: Arc<Store>, config: ApiConfig) -> io::Result<RunnerApi> {
    let runtime = Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .thread_name("api-worker")
        .enable_all()
        .build()?;
    let (tx, rx) = watch::channel(Signal::default());
    let issuers = config.issuers.clone();
    let control = ApiControl {
        notifier: Notifier {
            signal: Arc::new(tx),
            issuers: issuers.clone(),
        },
        status: Arc::new(ListenerStatus::new()),
    };
    // Before the thread, so that no operation can come first. The same door for every cycle.
    let door = door::Door::new(config.door_wait);
    store.set_door(Arc::new(door::StoreDoor(Arc::clone(&door))));
    let (stop, stopped) = oneshot::channel();
    #[cfg(test)]
    let door_for_tests = Arc::clone(&door);
    let thread = {
        let control = control.clone();
        thread::Builder::new().name("api".into()).spawn(move || {
            runtime.block_on(cycle::supervise(store, config, door, control, rx, stopped));
        })?
    };
    Ok(RunnerApi {
        #[cfg(test)]
        door: door_for_tests,
        control,
        issuers,
        stop: Some(stop),
        thread: Some(thread),
    })
}

#[cfg(test)]
mod tests;
