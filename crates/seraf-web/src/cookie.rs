//! The session cookie, written and parsed by hand.

use axum::http::{HeaderMap, header};

/// Cookie name.
pub const NAME: &str = "seraf_session";
const TOKEN_CHARS: usize = 43;

/// `seraf_session=<token>; Path=/; HttpOnly; SameSite=Strict`, with no `Secure`, `Domain` or `Max-Age`.
pub fn set(token: &str) -> String {
    format!("{NAME}={token}; Path=/; HttpOnly; SameSite=Strict")
}

/// A cookie that deletes the session cookie.
pub fn clear() -> String {
    format!("{NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

fn token_shaped(v: &str) -> bool {
    v.len() == TOKEN_CHARS
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Every token-shaped `seraf_session` value of the request. Anything else counts as no session.
pub fn presented(headers: &HeaderMap) -> Vec<String> {
    let mut out = Vec::new();
    for h in headers.get_all(header::COOKIE) {
        let Ok(s) = h.to_str() else { continue };
        for part in s.split(';') {
            if let Some((k, v)) = part.trim().split_once('=')
                && k == NAME
                && token_shaped(v)
                && !out.iter().any(|o| o == v)
            {
                out.push(v.to_owned());
            }
        }
    }
    out
}
