//! What the admin UI's socket takes from a browser or from anything else on the machine: the
//! `Cookie` and `Host` headers, a request target, a session token and a stored password hash.
//!
//! The first byte picks the entry. Properties: no panic; a cookie value that passes has the
//! exact shape of a session token. `Origin` and the content type are private to the UI crate
//! and are not reached (see README).
#![no_main]

use libfuzzer_sys::fuzz_target;
use seraf_auth::SessionToken;
use seraf_auth::password::{PasswordHash, normalize_password};
use seraf_web::fuzzing::{cookie_values, host_guard, host_value};

/// Splits on 0xff: one header value, or the next, each.
fn parts(body: &[u8]) -> Vec<Vec<u8>> {
    body.split(|b| *b == 0xff).map(<[u8]>::to_vec).collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, body)) = data.split_first() else {
        return;
    };
    match kind % 6 {
        0 => cookie_values(&parts(body)),
        1 => {
            if let Ok(text) = std::str::from_utf8(body) {
                host_value(text);
            }
        }
        2 => {
            let mut values = parts(body);
            let target = values.remove(0);
            host_guard(&target, &values);
        }
        3 => {
            if let Ok(text) = std::str::from_utf8(body) {
                if let Some(token) = SessionToken::parse(text) {
                    assert!(token.as_str() == text, "a session token changed");
                }
            }
        }
        4 => {
            if let Ok(text) = std::str::from_utf8(body) {
                if let Ok(hash) = PasswordHash::parse(text) {
                    assert!(hash.as_str() == text, "a password hash changed");
                    let _ = hash.params();
                }
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(body) {
                let _ = normalize_password(text);
            }
        }
    }
});
