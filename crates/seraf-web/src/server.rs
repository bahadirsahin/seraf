//! The router and the listener.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{ConnectInfo, DefaultBodyLimit};
use axum::middleware::{from_fn, from_fn_with_state};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tower::limit::GlobalConcurrencyLimitLayer;

use crate::guard::{self, BODY_LIMIT, CONCURRENCY};

/// Consecutive accept failures (about 5 minutes at the 1 s backoff) before `serve` gives up.
const MAX_ACCEPT_FAILURES: u32 = 300;
use crate::pages;
use crate::peer::PeerInfo;
use crate::state::AppState;

/// How often a refused peer is logged at most.
const REFUSED_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Whether a peer with `uid` may be served under `allowed`.
fn peer_allowed(allowed: Option<&[u32]>, uid: u32) -> bool {
    allowed.is_none_or(|list| list.contains(&uid))
}

/// Limits of the listener.
#[derive(Debug, Clone)]
pub struct ServeLimits {
    /// Open connections. When all are taken, new ones wait in the socket's backlog.
    pub max_connections: usize,
    /// Time a client has to send its request head. A slower connection is closed.
    pub header_timeout: Duration,
    /// Time that open requests get to finish after shutdown starts.
    pub shutdown_grace: Duration,
    /// Peer uids (`SO_PEERCRED`) that may connect. `None`: any peer that can open the socket,
    /// so its file permissions are the only gate. With a list, a connection from any other uid
    /// is closed before a byte is read.
    pub allowed_uids: Option<Vec<u32>>,
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            max_connections: 128,
            header_timeout: Duration::from_secs(10),
            shutdown_grace: Duration::from_secs(10),
            allowed_uids: None,
        }
    }
}

/// The whole UI. Layers are listed innermost first, so the last one runs first.
pub fn router(state: AppState) -> Router {
    build(state, None)
}

/// Like [`router`], with extra routes that skip the access table (tests only).
#[cfg(test)]
pub fn router_with(state: AppState, extra: Router<AppState>) -> Router {
    build(state, Some(extra))
}

fn build(state: AppState, extra: Option<Router<AppState>>) -> Router {
    let mut r = pages::routes().route_layer(from_fn_with_state(state.clone(), guard::authorize));
    if let Some(e) = extra {
        r = r.merge(e);
    }
    r.fallback(pages::not_found)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(from_fn_with_state(state.clone(), guard::post_guard))
        .layer(from_fn_with_state(state.clone(), guard::session_loader))
        .layer(from_fn_with_state(state.clone(), guard::sealed_guard))
        .layer(from_fn(guard::method_guard))
        .layer(from_fn(guard::host_guard))
        .layer(from_fn(guard::timeout))
        .layer(GlobalConcurrencyLimitLayer::new(CONCURRENCY))
        // Outermost, so that refusals from the layers above carry the headers too.
        .layer(from_fn(guard::security_headers))
        .with_state(state)
}

/// Ends the task when dropped, also if `serve` itself is dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Serves the UI on `listener` until `shutdown` completes, with the default [`ServeLimits`].
/// Every peer's uid (`SO_PEERCRED`) reaches the authenticator. Also purges expired sessions
/// once a minute.
pub async fn serve(
    listener: UnixListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    serve_with(listener, state, shutdown, ServeLimits::default()).await
}

/// [`serve`] with explicit limits.
pub async fn serve_with(
    listener: UnixListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
    limits: ServeLimits,
) -> std::io::Result<()> {
    let auth = state.auth.clone();
    let _purge = AbortOnDrop(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let a = auth.clone();
            let _ = tokio::task::spawn_blocking(move || a.purge_expired()).await;
        }
    }));
    let app = router(state);
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let graceful = GracefulShutdown::new();
    let mut conns = tokio::task::JoinSet::new();
    let mut failures: u32 = 0;
    let mut refused_logged: Option<Instant> = None;
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        // Reap finished connection tasks so the set does not grow.
        while conns.try_join_next().is_some() {}
        // A slot is taken before accepting, so a full server leaves new clients in the backlog.
        let permit = tokio::select! {
            () = &mut shutdown => break,
            p = slots.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        let (stream, _) = tokio::select! {
            () = &mut shutdown => break,
            r = listener.accept() => match r {
                Ok(c) => {
                    failures = 0;
                    c
                }
                Err(e) => {
                    // Log the first error of a run, back off up to 1 s, and give up
                    // after a long run so the caller notices a broken listener.
                    if failures == 0 {
                        tracing::warn!(error = %e, "accept failed");
                    }
                    failures += 1;
                    if failures >= MAX_ACCEPT_FAILURES {
                        drop(listener);
                        conns.abort_all();
                        return Err(e);
                    }
                    let backoff = 50u64.saturating_mul(1 << failures.min(5)).min(1000);
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                    continue;
                }
            },
        };
        let uid = match stream.peer_cred() {
            Ok(c) => c.uid(),
            Err(e) => {
                // Without the peer there is no session binding or rate-limit key: refuse.
                tracing::warn!(error = %e, "could not read the peer credentials; closing");
                continue;
            }
        };
        if !peer_allowed(limits.allowed_uids.as_deref(), uid) {
            // At most one warning per interval, so a loop of refused connects cannot flood the log.
            if refused_logged.is_none_or(|t| t.elapsed() >= REFUSED_LOG_INTERVAL) {
                tracing::warn!(
                    uid,
                    "closed a connection from a uid that is not allowed (--ui-allow-uid); \
                     the socket's group may be too broad"
                );
                refused_logged = Some(Instant::now());
            }
            continue;
        }
        let svc = TowerToHyperService::new(
            app.clone()
                .layer(axum::Extension(ConnectInfo(PeerInfo { uid: Some(uid) }))),
        );
        let mut http = hyper::server::conn::http1::Builder::new();
        http.timer(TokioTimer::new())
            .header_read_timeout(limits.header_timeout);
        let conn = graceful.watch(http.serve_connection(TokioIo::new(stream), svc));
        conns.spawn(async move {
            let _permit = permit;
            let _ = conn.await;
        });
    }
    // Stop accepting, then give open requests a limited time.
    drop(listener);
    let _ = tokio::time::timeout(limits.shutdown_grace, graceful.shutdown()).await;
    // Connections still open after the grace period must not outlive the server.
    conns.abort_all();
    while conns.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::peer_allowed;

    #[test]
    fn no_list_allows_everyone_and_a_list_only_its_members() {
        assert!(peer_allowed(None, 0));
        assert!(peer_allowed(Some(&[1000, 1001]), 1001));
        assert!(!peer_allowed(Some(&[1000, 1001]), 1002));
        // An empty list allows nobody: it is not the same as no list.
        assert!(!peer_allowed(Some(&[]), 1000));
        assert!(!peer_allowed(Some(&[1000]), 0), "root is not special");
    }
}
