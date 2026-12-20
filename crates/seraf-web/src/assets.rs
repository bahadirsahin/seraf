//! Embedded static files.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// (path under /static, content type, bytes)
pub const FILES: &[(&str, &str, &[u8])] = &[
    (
        "htmx.min.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/htmx.min.js"),
    ),
    (
        "value-field.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/value-field.js"),
    ),
    (
        "note-field.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/note-field.js"),
    ),
    (
        "tokens.css",
        "text/css; charset=utf-8",
        include_bytes!("../assets/tokens.css"),
    ),
    (
        "seraf.css",
        "text/css; charset=utf-8",
        include_bytes!("../assets/seraf.css"),
    ),
    (
        "favicon.svg",
        "image/svg+xml",
        include_bytes!("../assets/favicon.svg"),
    ),
    (
        "seraf-logo.svg",
        "image/svg+xml",
        include_bytes!("../assets/seraf-logo.svg"),
    ),
    (
        "seraf-logo-dark.svg",
        "image/svg+xml",
        include_bytes!("../assets/seraf-logo-dark.svg"),
    ),
];

/// FNV-1a, only to make an `ETag`; not a security measure.
fn etag(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("\"{h:016x}\"")
}

/// Serves a file with `no-cache` (ADR 0020) and an `ETag`, so revalidation is cheap.
pub fn serve(name: &str, req_headers: &HeaderMap) -> Response {
    let Some((_, ct, bytes)) = FILES.iter().find(|(n, _, _)| *n == name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let tag = etag(bytes);
    let mut resp = if req_headers
        .get(header::IF_NONE_MATCH)
        .is_some_and(|v| v.as_bytes() == tag.as_bytes())
    {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        (StatusCode::OK, *bytes).into_response()
    };
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(ct) {
        h.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&tag) {
        h.insert(header::ETAG, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}
