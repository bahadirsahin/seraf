//! The router and the listener.

use std::future::Future;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::{from_fn, from_fn_with_state};
use tokio::net::UnixListener;
use tower::limit::GlobalConcurrencyLimitLayer;

use crate::guard::{self, BODY_LIMIT, CONCURRENCY};
use crate::pages;
use crate::peer::PeerInfo;
use crate::state::AppState;

/// The whole UI. Layers are listed innermost first, so the last one runs first.
pub fn router(state: AppState) -> Router {
    pages::routes()
        .route_layer(from_fn_with_state(state.clone(), guard::authorize))
        .fallback(pages::not_found)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(from_fn_with_state(state.clone(), guard::post_guard))
        .layer(from_fn_with_state(state.clone(), guard::session_loader))
        .layer(from_fn_with_state(state.clone(), guard::sealed_guard))
        .layer(from_fn(guard::method_guard))
        .layer(from_fn(guard::host_guard))
        .layer(from_fn(guard::security_headers))
        .layer(from_fn(guard::timeout))
        .layer(GlobalConcurrencyLimitLayer::new(CONCURRENCY))
        .with_state(state)
}

/// Serves the UI on `listener` until `shutdown` completes. Every peer's uid (`SO_PEERCRED`)
/// reaches the authenticator. Also purges expired sessions once a minute.
pub async fn serve(
    listener: UnixListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let auth = state.auth.clone();
    let purge = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let a = auth.clone();
            let _ = tokio::task::spawn_blocking(move || a.purge_expired()).await;
        }
    });
    let app = router(state).into_make_service_with_connect_info::<PeerInfo>();
    let r = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;
    purge.abort();
    r
}
