//! The webhook's HTTP client (ADR 0024, "Delivery"): [`crate::outbound::client`] with the
//! webhook's fixed choices on top.
//!
//! The connection, the TLS, the address checks, the redirect, proxy and cookie rules and the
//! timeouts are the shared client's (see its module comment). What is the webhook's own:
//!
//! - **Method and body.** Always `POST`. At most 4 KiB of the answer's body is read, then the
//!   connection is closed. The body is never stored, logged or shown.
//! - **Reasons.** [`Reason`] and its codes are what the history and the notice rows keep.
//! - **`Retry-After`**, read from the answer as a number of seconds.

#[cfg(test)]
use std::sync::Arc;

use hyper::header::RETRY_AFTER;

#[cfg(test)]
use super::address::Resolver;
use super::address::{Blocked, Target};
use crate::outbound::client as shared;
use shared::{BodyHandling, Method};

pub use shared::{HEAD_LIMIT, Limits};

/// The most of the answer's body that is read.
pub const BODY_LIMIT: usize = 4 * 1024;

/// Why a send failed. The code is what the history and the notice rows keep: a fixed word,
/// never a response body or an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// An address check refused the target; nothing was sent.
    Blocked,
    /// The name did not resolve.
    DnsFailed,
    /// Nobody accepted a connection.
    ConnectFailed,
    /// A timeout.
    Timeout,
    /// The TLS handshake failed: the certificate does not verify, or the protocol.
    TlsFailed,
    /// The answer was not HTTP, or its head was over the limit.
    BadResponse,
    /// The receiver answered with a status other than 2xx and 3xx.
    HttpStatus,
    /// The receiver answered with a redirect.
    Redirect,
    /// The URL no longer passes the URL rules.
    UrlInvalid,
    /// serafd could not build the request.
    Internal,
}

impl Reason {
    /// The fixed code, with underscores (`blocked_address`, `dns_failed`, ...): the same text
    /// in the history, the audit log, the log and the answers of `serafd webhook`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Blocked => "blocked_address",
            Self::DnsFailed => "dns_failed",
            Self::ConnectFailed => "connect_failed",
            Self::Timeout => "timeout",
            Self::TlsFailed => "tls_failed",
            Self::BadResponse => "bad_response",
            Self::HttpStatus => "http_status",
            Self::Redirect => "redirect",
            Self::UrlInvalid => "url_invalid",
            Self::Internal => "internal",
        }
    }
}

impl From<shared::Reason> for Reason {
    fn from(reason: shared::Reason) -> Self {
        match reason {
            shared::Reason::Blocked => Self::Blocked,
            shared::Reason::DnsFailed => Self::DnsFailed,
            shared::Reason::ConnectFailed => Self::ConnectFailed,
            shared::Reason::Timeout => Self::Timeout,
            shared::Reason::TlsFailed => Self::TlsFailed,
            // The webhook discards the body, so it never sees "too large": if it did, the
            // answer is not one it can use, which is what `BadResponse` says.
            shared::Reason::BadResponse | shared::Reason::BodyTooLarge => Self::BadResponse,
            shared::Reason::Internal => Self::Internal,
        }
    }
}

/// A failed send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendError {
    /// The reason.
    pub reason: Reason,
    /// The refused address, for [`Reason::Blocked`].
    pub blocked: Option<Blocked>,
}

impl From<Reason> for SendError {
    fn from(reason: Reason) -> Self {
        Self {
            reason,
            blocked: None,
        }
    }
}

impl From<shared::Error> for SendError {
    fn from(e: shared::Error) -> Self {
        Self {
            reason: e.reason.into(),
            blocked: e.blocked.map(Blocked),
        }
    }
}

/// What the receiver answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The status code.
    pub status: u16,
    /// `Retry-After` in seconds, if it was a number of seconds.
    pub retry_after: Option<u64>,
}

impl Reply {
    /// 2xx is delivered; anything else is a failure: a 3xx is a [`Reason::Redirect`] (its
    /// `Location` is not followed, stored or logged).
    ///
    /// # Errors
    ///
    /// The reason it is not a delivery.
    pub const fn result(self) -> Result<(), Reason> {
        match self.status {
            200..=299 => Ok(()),
            300..=399 => Err(Reason::Redirect),
            _ => Err(Reason::HttpStatus),
        }
    }
}

/// A request ready to go: the parsed URL, the fixed headers and the body.
pub struct Prepared {
    /// Where.
    pub target: Target,
    /// Whether private ranges are allowed.
    pub allow_internal: bool,
    /// The headers, in order. `Host` is added from the target.
    pub headers: Vec<(&'static str, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// The webhook client. Cheap to share: it holds the TLS configuration and the resolver.
#[derive(Clone)]
pub struct Client {
    inner: shared::Client,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Client")
    }
}

impl Client {
    /// The client of the daemon: the system resolver, the public web roots, the default
    /// timeouts.
    ///
    /// # Errors
    ///
    /// If rustls refuses its configuration.
    pub fn new() -> Result<Self, rustls::Error> {
        Ok(Self {
            inner: shared::Client::new()?,
        })
    }

    /// A client for tests: a given resolver and timeouts, one more trusted root, and
    /// loopback reachable (the receiver is in the test process). It exists only in test
    /// builds.
    #[cfg(test)]
    pub(crate) fn for_tests(
        resolver: Arc<dyn Resolver>,
        limits: Limits,
        extra_root: Option<rustls_pki_types::CertificateDer<'static>>,
    ) -> Result<Self, rustls::Error> {
        Ok(Self {
            inner: shared::Client::for_tests(resolver, limits, extra_root)?,
        })
    }

    /// Sends one request and returns what the receiver answered, or why nothing was
    /// delivered. It never follows a redirect.
    ///
    /// # Errors
    ///
    /// [`SendError`], with a fixed reason.
    pub async fn send(&self, prepared: Prepared) -> Result<Reply, SendError> {
        let request = shared::Request {
            target: prepared.target,
            allow_internal: prepared.allow_internal,
            method: Method::Post,
            headers: prepared.headers,
            body: prepared.body,
            answer_body: BodyHandling::Discard { limit: BODY_LIMIT },
        };
        let response = self.inner.send(&request).await?;
        Ok(Reply {
            status: response.status,
            retry_after: response
                .headers
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok()),
        })
    }
}
