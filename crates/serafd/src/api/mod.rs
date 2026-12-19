//! The runner API: gRPC over mutual TLS (ADRs 0003, 0009, 0018 and 0019).
//!
//! The API runs on its own thread with a small tokio runtime. A supervisor opens the
//! port only while the store is unsealed, the access data passed its check and a CA
//! exists, with a server key made at that unseal and never written to disk. It closes
//! the port at seal and opens it again, with a new key, at the next unseal.
//!
//! * [`tls`] and [`verifier`]: the TLS 1.3 configuration and the logging client verifier.
//! * [`listener`]: accepting connections with a cap and a handshake timeout.
//! * [`layer`]: the revision check, the authentication and the response headers.
//! * [`variables`], [`identity`] and [`enrollment`]: the services.
//! * [`errors`]: the catalogue of everything a caller can be told.

pub mod enrollment;
pub mod errors;
pub mod identity;
pub mod layer;
pub mod listener;
pub mod pki;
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
    /// Most handshakes in progress at once. There is no cap per source: many runners can
    /// share one address.
    pub max_handshakes: usize,
    /// Most established connections at once that have no client certificate.
    pub max_unverified: usize,
    /// Most of those from one source (an IPv4 address or an IPv6 /56).
    pub max_unverified_per_source: usize,
    /// How long a connection without a client certificate may stay open.
    pub unverified_lifetime: Duration,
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
}

impl ApiConfig {
    /// The production settings for `listen` and `server_names`.
    #[must_use]
    pub fn new(listen: SocketAddr, server_names: Vec<ServerName<'static>>) -> Self {
        Self {
            listen,
            server_names,
            max_connections: 128,
            max_handshakes: 256,
            max_unverified: 16,
            max_unverified_per_source: 4,
            unverified_lifetime: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(5),
            refresh_interval: Duration::from_secs(3600),
            shutdown_grace: Duration::from_secs(5),
            clock: Arc::new(crate::ca::now),
            enroll_per_minute: ratelimit::ENROLLS_PER_MINUTE,
            enroll_per_source: ratelimit::ENROLLS_PER_SOURCE_PER_MINUTE,
        }
    }
}

/// Requests in progress at once from authenticated callers, over all connections.
pub const MAX_IN_FLIGHT: usize = 64;
/// Requests in progress at once from one identity: a quarter of [`MAX_IN_FLIGHT`], so
/// one runner with stuck jobs cannot use every permit.
pub const MAX_IN_FLIGHT_PER_IDENTITY: usize = MAX_IN_FLIGHT / 4;
/// How long a request waits for a permit of its identity before it is refused.
pub const IDENTITY_WAIT: Duration = Duration::from_secs(10);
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
        }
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

/// Tells the supervisor that something may have changed.
#[derive(Clone)]
pub struct Notifier(Arc<watch::Sender<Signal>>);

impl Notifier {
    /// Call after every control request; `key_changed` for init, unseal, seal and recover.
    pub fn poke(&self, key_changed: bool) {
        self.0.send_modify(|s| {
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
    control: ApiControl,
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
    let control = ApiControl {
        notifier: Notifier(Arc::new(tx)),
        status: Arc::new(ListenerStatus::new()),
    };
    let (stop, stopped) = oneshot::channel();
    let thread = {
        let control = control.clone();
        thread::Builder::new().name("api".into()).spawn(move || {
            runtime.block_on(cycle::supervise(store, config, control, rx, stopped));
        })?
    };
    Ok(RunnerApi {
        control,
        stop: Some(stop),
        thread: Some(thread),
    })
}

#[cfg(test)]
mod tests;
