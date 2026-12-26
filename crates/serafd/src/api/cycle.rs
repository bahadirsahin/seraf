//! The listener cycle: when the port is open, and what is in memory while it is.
//!
//! On every control request the supervisor looks at the store again:
//! * sealed, or the access data failed its check, or no CA, or a damaged CA: closed,
//!   with the reason in `serafd status`;
//! * otherwise it loads the CAs, issues a server certificate with a fresh key, binds the
//!   port and serves. The key, the CAs and the TLS configuration exist only for this
//!   cycle; at seal, or at the next unseal, they are dropped.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::sign::CertifiedKey;
use rustls_pki_types::UnixTime;
use seraf_core::format_utc;
use seraf_pki::Validity;
use seraf_proto::v1::{
    enrollment_service_server::EnrollmentServiceServer,
    identity_service_server::IdentityServiceServer, variable_service_server::VariableServiceServer,
};
use seraf_proto::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
use seraf_store::{AccessError, AccessStatus, SealState, Store};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{oneshot, watch};
use tokio::time::{interval_at, timeout};
use tokio_rustls::TlsAcceptor;
use tonic::transport::Server;
use tracing::{error, info, warn};

use super::door::Door;
use super::layer::AuthLayer;
use super::listener::{AcceptLimits, Incoming, PoolSize, SeatTimes, spawn_accept};
use super::pki::{self, LoadError};
use super::ratelimit::LogLimiter;
use super::tls::{self, CertResolver};
use super::{ApiConfig, ApiControl, Shared, Signal, enrollment, identity, variables};
use crate::control::records::{Listener, ListenerReason};

/// Requests in flight on one connection, and streams open on it.
const MAX_PER_CONNECTION: u32 = 4;
/// Streams that the server reset because of an error, before h2 sends GOAWAY.
const MAX_LOCAL_ERROR_RESET_STREAMS: usize = 256;
/// Streams reset by the client before the server accepted them, before h2 sends GOAWAY.
const MAX_PENDING_ACCEPT_RESET_STREAMS: usize = 20;
/// How long a connection lives before the server asks the client to reconnect.
const MAX_CONNECTION_AGE: Duration = Duration::from_secs(3600);
/// How long a request in progress gets after that.
const MAX_CONNECTION_AGE_GRACE: Duration = Duration::from_secs(30);
/// The most a request's headers may add up to.
const MAX_HEADER_LIST_BYTES: u32 = 16 * 1024;
/// How long a request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// The HTTP/2 flow-control window of one stream.
/// Small windows bound what a client can make the server buffer per stream (the library's default
/// is 1 MiB), and are far above the size of any request or response of an honest client.
const STREAM_WINDOW_BYTES: u32 = 128 * 1024;
/// The HTTP/2 flow-control window of one connection, over all its streams. See also
/// [`STREAM_WINDOW_BYTES`].
const CONNECTION_WINDOW_BYTES: u32 = 256 * 1024;
/// How often a closed port is tried again after a failed bind.
const BIND_RETRY: Duration = Duration::from_secs(30);

/// Everything that exists while the port is open.
struct Session {
    listener: TcpListener,
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    resolver: Arc<CertResolver>,
    ca: pki::CaSet,
    validity: Validity,
    /// The limit on log lines that clients without credentials can trigger.
    log: Arc<LogLimiter>,
}

/// Runs until `stopped` fires or the notifier is gone.
pub(super) async fn supervise(
    store: Arc<Store>,
    config: ApiConfig,
    door: Arc<Door>,
    control: ApiControl,
    mut changes: watch::Receiver<Signal>,
    mut stopped: oneshot::Receiver<()>,
) {
    let config = Arc::new(config);
    loop {
        let seen = *changes.borrow_and_update();
        let retry = match open(&store, &config).await {
            Err(reason) => {
                control.status.set(Listener::Closed(reason), None);
                reason == ListenerReason::BindFailed
            }
            Ok(session) => {
                control.status.set(Listener::Listening, Some(session.addr));
                let ended = run(
                    session,
                    &store,
                    &config,
                    &door,
                    &control,
                    &mut changes,
                    seen.session,
                    &mut stopped,
                )
                .await;
                if ended == Ended::Stop {
                    return;
                }
                // The change that ended the cycle is handled by the next round.
                continue;
            }
        };
        tokio::select! {
            woke = changes.changed() => if woke.is_err() { return },
            () = async {
                if retry { tokio::time::sleep(BIND_RETRY).await } else { std::future::pending().await }
            } => {}
            _ = &mut stopped => return,
        }
    }
}

/// Why [`run`] returned.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// The cycle is over; look at the store again.
    Cycle,
    /// The runner API is being stopped.
    Stop,
}

/// Whether the store still allows the cycle that began at `session`.
fn still_valid(store: &Store, changes: &watch::Receiver<Signal>, session: u64) -> bool {
    changes.borrow().session == session
        && store.state() == SealState::Unsealed
        && !matches!(store.access_status(), AccessStatus::Failed(_))
}

/// Whether the stored CAs are still the ones this cycle was built from. A store that
/// cannot be read (sealed, or the access data failed its check) is not a change of the
/// CAs: the seal and access paths close the port, on their own signal, and a request in
/// flight must be answered by them (Sealed), not cut by this check on a refresh tick.
/// Any other error fails closed: the cycle ends and the port is rebuilt from the store.
async fn cas_unchanged(store: &Arc<Store>, epoch: &pki::CaEpoch, now: i64) -> bool {
    let store = Arc::clone(store);
    let seen = epoch.clone();
    match tokio::task::spawn_blocking(move || pki::epoch(&store, now)).await {
        Ok(Ok(current)) => current == seen,
        Ok(Err(AccessError::Sealed | AccessError::AccessIntegrity)) => true,
        Ok(Err(_)) | Err(_) => false,
    }
}

/// Checks the store and builds everything the open port needs.
async fn open(store: &Arc<Store>, config: &ApiConfig) -> Result<Session, ListenerReason> {
    if store.state() != SealState::Unsealed {
        return Err(ListenerReason::Sealed);
    }
    if matches!(store.access_status(), AccessStatus::Failed(_)) {
        return Err(ListenerReason::AccessFailed);
    }
    let loading = Arc::clone(store);
    // The daemon's clock, for the roots (which CA still has certificates in use) and for the
    // server certificate.
    let now = (config.clock)();
    let now_secs = pki::unix_secs(now);
    let ca = match tokio::task::spawn_blocking(move || pki::load(&loading, now_secs)).await {
        Ok(Ok(ca)) => ca,
        Ok(Err(LoadError::Missing)) => {
            error!("no CA in the store: the runner API stays closed; run `serafd ca init`");
            return Err(ListenerReason::NoCa);
        }
        Ok(Err(LoadError::Damaged)) => {
            error!(
                "cannot use the CA: the runner API stays closed; run `serafd ca show`, then `serafd ca replace`, or restore the database from a backup"
            );
            return Err(ListenerReason::CaDamaged);
        }
        Ok(Err(LoadError::Store(AccessError::AccessIntegrity))) => {
            return Err(ListenerReason::AccessFailed);
        }
        Ok(Err(LoadError::Store(AccessError::Sealed))) => return Err(ListenerReason::Sealed),
        Ok(Err(LoadError::Store(e))) => {
            error!("cannot read the CA: {e}: the runner API stays closed");
            return Err(ListenerReason::CaDamaged);
        }
        Err(e) => {
            error!("cannot read the CA: {e}: the runner API stays closed");
            return Err(ListenerReason::CaDamaged);
        }
    };
    let (key, validity) = new_certificate(&ca, config, now).map_err(|why| {
        error!("cannot make the runner API's certificate: {why}: the runner API stays closed; run `serafd ca show`");
        ListenerReason::CaDamaged
    })?;
    let resolver = Arc::new(CertResolver::new(key));
    let log = Arc::new(LogLimiter::per_minute());
    let tls_config = tls::server_config(&ca.roots, Arc::clone(&resolver), Arc::clone(&log))
        .map_err(|why| {
            error!("cannot set up TLS: {why}: the runner API stays closed");
            ListenerReason::CaDamaged
        })?;
    let listener = bind(config.listen).map_err(|e| {
        error!(
            "cannot listen on {}: {e}: free the port or choose another address with --listen; the runner API stays closed",
            config.listen
        );
        ListenerReason::BindFailed
    })?;
    let addr = listener.local_addr().map_err(|e| {
        error!("cannot read the listening address: {e}: the runner API stays closed");
        ListenerReason::BindFailed
    })?;
    info!(
        "runner API listening on {addr} with server certificate valid until {} UTC",
        format_utc(i64::try_from(validity.not_after.as_secs()).unwrap_or(0))
    );
    Ok(Session {
        listener,
        addr,
        acceptor: TlsAcceptor::from(Arc::new(tls_config)),
        resolver,
        ca,
        validity,
        log,
    })
}

/// Issues a server certificate with a new key and loads it into rustls.
fn new_certificate(
    ca: &pki::CaSet,
    config: &ApiConfig,
    now: UnixTime,
) -> Result<(CertifiedKey, Validity), String> {
    let credentials =
        pki::issue_server(&ca.issuer, &config.server_names, now).map_err(|e| e.to_string())?;
    let key = tls::certified_key(&credentials).map_err(|e| e.to_string())?;
    Ok((key, credentials.validity))
}

fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

/// The limits of the listener, from the configuration.
fn accept_limits(config: &ApiConfig) -> AcceptLimits {
    AcceptLimits {
        max_connections: config.max_connections,
        handshakes: PoolSize {
            total: config.max_handshakes,
            per_source: config.max_handshakes_per_source,
        },
        unverified: PoolSize {
            total: config.max_unverified,
            per_source: config.max_unverified_per_source,
        },
        unverified_with_issuer: PoolSize {
            total: config.max_unverified_with_issuer,
            per_source: config.max_unverified_per_source_with_issuer,
        },
        unverified_wait: config.unverified_wait,
        max_moved_jobs: config.max_moved_job_connections,
        handshake_timeout: config.handshake_timeout,
        times: SeatTimes {
            lifetime: config.unverified_lifetime,
            enroll_lifetime: config.enroll_lifetime,
            key_margin: config.unverified_key_margin,
            max_age: MAX_CONNECTION_AGE,
        },
    }
}

/// Serves until the cycle ends.
#[allow(clippy::too_many_arguments)]
async fn run(
    session: Session,
    store: &Arc<Store>,
    config: &Arc<ApiConfig>,
    door: &Arc<Door>,
    control: &ApiControl,
    changes: &mut watch::Receiver<Signal>,
    session_id: u64,
    stopped: &mut oneshot::Receiver<()>,
) -> Ended {
    let Session {
        listener,
        acceptor,
        resolver,
        ca,
        mut validity,
        log,
        ..
    } = session;
    let limits = accept_limits(config);
    let (cut, cut_rx) = watch::channel(false);
    let (accepting, incoming) = spawn_accept(
        listener,
        acceptor,
        limits,
        &cut_rx,
        log,
        config.issuers.clone(),
        Arc::clone(door),
    );
    drop(cut_rx);
    let (stop_server, stop_signal) = oneshot::channel();
    let epoch = ca.epoch.clone();
    let ca = Arc::new(ca);
    let shared = Arc::new(
        Shared::new(Arc::clone(store), Some(control.notifier.clone()))
            .with_ca(Arc::clone(&ca))
            .with_enroll_per_minute(config.enroll_per_minute)
            .with_enroll_per_source(config.enroll_per_source)
            .with_issuers(config.issuers.clone()),
    );
    let mut server = tokio::spawn(serve(shared, incoming, stop_signal));
    let mut refresh = interval_at(
        tokio::time::Instant::now() + config.refresh_interval,
        config.refresh_interval,
    );
    let mut server_done = false;
    let ended = loop {
        tokio::select! {
            woke = changes.changed() => {
                if woke.is_err() { break Ended::Stop; }
                if !still_valid(store, changes, session_id) { break Ended::Cycle; }
                // Any change of the CAs ends the cycle, whoever made it (ADR 0023).
                let now = pki::unix_secs((config.clock)());
                if !cas_unchanged(store, &epoch, now).await { break Ended::Cycle; }
            }
            _ = refresh.tick() => {
                let now = (config.clock)();
                // A retired CA stops being a root when no certificate that names it is
                // accepted any more, with no request to say so: look at it here too.
                if !cas_unchanged(store, &epoch, pki::unix_secs(now)).await {
                    break Ended::Cycle;
                }
                if validity.renewal_due(now) {
                    match new_certificate(&ca, config, now) {
                        Ok((key, fresh_validity)) => {
                            resolver.replace(key);
                            validity = fresh_validity;
                            info!(
                                "runner API server certificate replaced, valid until {} UTC",
                                format_utc(i64::try_from(validity.not_after.as_secs()).unwrap_or(0))
                            );
                        }
                        Err(why) => log_refresh_failure(&why, &validity),
                    }
                }
            }
            result = &mut server => {
                server_done = true;
                match result {
                    Ok(Ok(())) => warn!("the runner API server stopped by itself"),
                    Ok(Err(e)) => error!("the runner API server failed: {e}"),
                    Err(e) => error!("the runner API server task failed: {e}"),
                }
                break Ended::Cycle;
            }
            _ = &mut *stopped => break Ended::Stop,
        }
    };
    // Close the port first, then give requests in flight a moment to finish.
    accepting.abort();
    control
        .status
        .set(Listener::Closed(closed_reason(store)), None);
    if !server_done {
        let _ = stop_server.send(());
        if timeout(config.shutdown_grace, &mut server).await.is_err() {
            server.abort();
        }
    }
    // Whatever is still open after the grace period is cut, so that nothing of this
    // cycle (the connections hold the TLS configuration, and with it the key) outlives it.
    cut.send_replace(true);
    info!("runner API closed");
    ended
}

fn closed_reason(store: &Store) -> ListenerReason {
    if store.state() != SealState::Unsealed {
        ListenerReason::Sealed
    } else if matches!(store.access_status(), AccessStatus::Failed(_)) {
        ListenerReason::AccessFailed
    } else {
        ListenerReason::NotStarted
    }
}

fn log_refresh_failure(why: &str, current: &Validity) {
    error!(
        "cannot replace the runner API's certificate: {why}: the current one is valid until {} UTC; restart serafd if this repeats",
        format_utc(i64::try_from(current.not_after.as_secs()).unwrap_or(0))
    );
}

/// The gRPC server: the services behind the authentication layer, with the limits.
async fn serve(
    shared: Arc<Shared>,
    incoming: Incoming,
    stop: oneshot::Receiver<()>,
) -> Result<(), tonic::transport::Error> {
    let variables = VariableServiceServer::new(variables::Variables::new(Arc::clone(&shared)))
        .max_decoding_message_size(MAX_REQUEST_BYTES)
        .max_encoding_message_size(MAX_RESPONSE_BYTES);
    let identity = IdentityServiceServer::new(identity::Identities::new(Arc::clone(&shared)))
        .max_decoding_message_size(MAX_REQUEST_BYTES)
        .max_encoding_message_size(MAX_RESPONSE_BYTES);
    let enrollment = EnrollmentServiceServer::new(enrollment::Enrollment::new(Arc::clone(&shared)))
        .max_decoding_message_size(MAX_REQUEST_BYTES)
        .max_encoding_message_size(MAX_RESPONSE_BYTES);
    Server::builder()
        .max_concurrent_streams(MAX_PER_CONNECTION)
        .initial_stream_window_size(Some(STREAM_WINDOW_BYTES))
        .initial_connection_window_size(Some(CONNECTION_WINDOW_BYTES))
        .http2_max_header_list_size(MAX_HEADER_LIST_BYTES)
        // tonic passes `None` to h2 when these are not set, and h2 reads `None` as "no
        // limit", which switches off its protection against the rapid-reset attack
        // (CVE-2025-8671, "MadeYouReset") and against floods of locally reset streams.
        // The limits are set here explicitly, to values that are far above what an
        // honest client does.
        .http2_max_local_error_reset_streams(Some(MAX_LOCAL_ERROR_RESET_STREAMS))
        .http2_max_pending_accept_reset_streams(Some(MAX_PENDING_ACCEPT_RESET_STREAMS))
        .http2_keepalive_interval(Some(Duration::from_secs(30)))
        .http2_keepalive_timeout(Some(Duration::from_secs(10)))
        // Long-lived connections are told to go away, and cut if they do not.
        .max_connection_age(MAX_CONNECTION_AGE)
        .max_connection_age_grace(MAX_CONNECTION_AGE_GRACE)
        .timeout(REQUEST_TIMEOUT)
        .concurrency_limit_per_connection(MAX_PER_CONNECTION as usize)
        // The limits over all connections are in the layer, after the certificate check.
        .layer(AuthLayer::new(shared))
        .add_service(variables)
        .add_service(identity)
        .add_service(enrollment)
        .serve_with_incoming_shutdown(incoming, async {
            let _ = stop.await;
        })
        .await
}
