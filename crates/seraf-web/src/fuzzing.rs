//! Entry points for the fuzz targets in `fuzz/`.
//!
//! Compiled only with `--cfg fuzzing`, which cargo-fuzz sets. A normal build, a test build and a
//! release build do not contain it.

// A panic is how a target reports a problem, a failed setup included.
#![allow(clippy::expect_used, clippy::missing_panics_doc)]

use std::sync::OnceLock;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, header};
use axum::middleware::from_fn;
use axum::routing::get;
use tokio::runtime::{Builder, Runtime};
use tower::ServiceExt;

use crate::{cookie, guard};

/// The session cookie parser, on the values of the request's `Cookie` headers.
///
/// # Panics
///
/// When a value that the parser lets through is not shaped like a session token.
pub fn cookie_values(values: &[Vec<u8>]) {
    let mut headers = HeaderMap::new();
    for value in values {
        if let Ok(value) = HeaderValue::from_bytes(value) {
            headers.append(header::COOKIE, value);
        }
    }
    for token in cookie::presented(&headers) {
        // A token that passes is shaped exactly like a session token.
        assert!(
            token.len() == 43,
            "a cookie value of the wrong length passed"
        );
    }
}

/// The check of a Host value.
pub fn host_value(text: &str) {
    let _ = guard::host_ok(text);
}

/// The Host guard on a whole request: the request target and any number of Host headers.
pub fn host_guard(target: &[u8], hosts: &[Vec<u8>]) {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    let runtime = RUNTIME.get_or_init(|| {
        Builder::new_current_thread()
            .build()
            .expect("a runtime can be made")
    });
    let mut builder = Request::builder().uri(target);
    for host in hosts {
        if let Ok(value) = HeaderValue::from_bytes(host) {
            builder = builder.header(HeaderName::from_static("host"), value);
        }
    }
    let Ok(request) = builder.body(Body::empty()) else {
        return;
    };
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .fallback(|| async { "ok" })
        .layer(from_fn(guard::host_guard));
    let _ = runtime.block_on(app.oneshot(request));
}
