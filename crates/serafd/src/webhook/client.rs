//! The webhook's HTTP client (ADR 0024, "Delivery").
//!
//! Its own HTTP/1.1 client on hyper's connection API and `tokio-rustls`, one request per
//! connection, and nothing else: no client library that reads proxy variables or follows
//! redirects by default.
//!
//! - **TLS** 1.2 or 1.3 with rustls (aws-lc-rs), verified against the public web roots compiled
//!   in with `webpki-roots` and the URL's host name. No client certificate, cookies,
//!   compression or session resumption.
//! - **Addresses.** The name is resolved once; every address is checked
//!   ([`super::address`]); the connection goes to those addresses only, so there is no second
//!   resolution to rebind.
//! - **Timeouts.** Resolving 5 s; connecting 5 s per address and 10 s in all; the TLS
//!   handshake, the request and the answer 15 s in all.
//! - **Answer limits.** The status line and headers may take 16 KiB; at most 4 KiB of the body
//!   is read, then the connection is closed. The body is never stored, logged or shown.
//! - **Redirects** are not followed. A `Location` header is never read.
//! - **Proxies.** No proxy setting is read, in any case: an environment variable must not be
//!   able to send signed requests elsewhere, or around the address checks.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::header::{HeaderName, HeaderValue, RETRY_AFTER};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::version::{TLS12, TLS13};
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsConnector;

use super::address::{
    Blocked, Host, Policy, Resolver, Scheme, SystemResolver, Target, check_all, check_all_http,
};

/// The most a status line and the headers may take.
pub const HEAD_LIMIT: usize = 16 * 1024;
/// The most of the answer's body that is read.
pub const BODY_LIMIT: usize = 4 * 1024;

/// The timeouts of one request.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Name resolution.
    pub resolve: Duration,
    /// One connection attempt.
    pub connect_each: Duration,
    /// All connection attempts.
    pub connect_total: Duration,
    /// The TLS handshake, the request and the answer.
    pub exchange: Duration,
}

impl Limits {
    /// The timeouts of ADR 0024.
    pub const DEFAULT: Self = Self {
        resolve: Duration::from_secs(5),
        connect_each: Duration::from_secs(5),
        connect_total: Duration::from_secs(10),
        exchange: Duration::from_secs(15),
    };
}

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
    /// The fixed code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Blocked => "blocked-address",
            Self::DnsFailed => "dns-failed",
            Self::ConnectFailed => "connect-failed",
            Self::Timeout => "timeout",
            Self::TlsFailed => "tls-failed",
            Self::BadResponse => "bad-response",
            Self::HttpStatus => "http-status",
            Self::Redirect => "redirect",
            Self::UrlInvalid => "url-invalid",
            Self::Internal => "internal",
        }
    }
}

impl Reason {
    /// The same code in underscore form (`blocked_address`, `dns_failed`, ...), for the
    /// admin UI's structured results. [`Reason::code`] keeps the hyphen form of the history.
    #[must_use]
    pub const fn audit_code(self) -> &'static str {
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
    tls: Arc<ClientConfig>,
    resolver: Arc<dyn Resolver>,
    limits: Limits,
    #[cfg(test)]
    allow_loopback: bool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Client")
    }
}

/// The TLS configuration: TLS 1.2 and 1.3, the public web roots and `extra` roots (tests only),
/// ALPN `http/1.1`, no client certificate, no resumption.
fn tls_config(
    extra: Vec<rustls_pki_types::CertificateDer<'static>>,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra {
        roots.add(cert)?;
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13, &TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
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
            tls: tls_config(Vec::new())?,
            resolver: Arc::new(SystemResolver),
            limits: Limits::DEFAULT,
            #[cfg(test)]
            allow_loopback: false,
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
            tls: tls_config(extra_root.into_iter().collect())?,
            resolver,
            limits,
            allow_loopback: true,
        })
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    fn policy(&self, allow_internal: bool) -> Policy {
        Policy::new(allow_internal)
    }

    #[cfg(test)]
    fn policy(&self, allow_internal: bool) -> Policy {
        let mut policy = Policy::new(allow_internal);
        policy.allow_loopback = self.allow_loopback;
        policy
    }

    /// Sends one request and returns what the receiver answered, or why nothing was
    /// delivered. It never follows a redirect.
    ///
    /// # Errors
    ///
    /// [`SendError`], with a fixed reason.
    pub async fn send(&self, prepared: &Prepared) -> Result<Reply, SendError> {
        let target = &prepared.target;
        let addrs = self
            .addresses(target, self.policy(prepared.allow_internal))
            .await?;
        let tcp = self.connect(&addrs, target.port).await?;
        let request = request(prepared)?;
        let deadline = Instant::now() + self.limits.exchange;
        let run = async {
            match target.scheme {
                Scheme::Http => exchange(tcp, request, deadline).await,
                Scheme::Https => {
                    let name = match &target.host {
                        Host::Name(n) => {
                            ServerName::try_from(n.clone()).map_err(|_| Reason::Internal)?
                        }
                        Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
                    };
                    let tls = TlsConnector::from(Arc::clone(&self.tls))
                        .connect(name, tcp)
                        .await
                        .map_err(|_| Reason::TlsFailed)?;
                    exchange(tls, request, deadline).await
                }
            }
        };
        match timeout_at(deadline, run).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(reason)) => Err(reason.into()),
            Err(_) => Err(Reason::Timeout.into()),
        }
    }

    /// Resolves the name once and checks every address: if any one is blocked, nothing is
    /// sent.
    async fn addresses(&self, target: &Target, policy: Policy) -> Result<Vec<IpAddr>, SendError> {
        let addrs = match &target.host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(name) => {
                match timeout(
                    self.limits.resolve,
                    self.resolver.resolve(name, target.port),
                )
                .await
                {
                    Ok(Ok(addrs)) if !addrs.is_empty() => addrs,
                    Ok(_) => return Err(Reason::DnsFailed.into()),
                    Err(_) => return Err(Reason::Timeout.into()),
                }
            }
        };
        let checked = match target.scheme {
            Scheme::Https => check_all(&addrs, policy),
            Scheme::Http => check_all_http(&addrs, policy),
        };
        checked.map_err(|blocked| SendError {
            reason: Reason::Blocked,
            blocked: Some(blocked),
        })?;
        Ok(addrs)
    }

    /// Connects to the checked addresses, in order, and to nothing else.
    async fn connect(&self, addrs: &[IpAddr], port: u16) -> Result<TcpStream, SendError> {
        let end = Instant::now() + self.limits.connect_total;
        let mut timed_out = false;
        for ip in addrs {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                timed_out = true;
                break;
            }
            let each = self.limits.connect_each.min(left);
            match timeout(each, TcpStream::connect(SocketAddr::new(*ip, port))).await {
                Ok(Ok(stream)) => {
                    // A failure to set it only costs a little latency.
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(_)) => {}
                Err(_) => timed_out = true,
            }
        }
        Err(if timed_out {
            Reason::Timeout.into()
        } else {
            Reason::ConnectFailed.into()
        })
    }
}

/// The request: `POST`, the fixed headers, `Connection: close`.
///
/// Residual risk: hyper keeps the path and query in its `Uri`, a plain allocation that is
/// freed without being wiped. It lives for one request.
fn request(prepared: &Prepared) -> Result<Request<Full<Bytes>>, Reason> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(prepared.target.path_and_query.as_str())
        .header(hyper::header::HOST, prepared.target.host_header());
    for (name, value) in &prepared.headers {
        let value = HeaderValue::from_str(value).map_err(|_| Reason::Internal)?;
        builder = builder.header(HeaderName::from_static(name), value);
    }
    builder
        .body(Full::new(Bytes::from(prepared.body.clone())))
        .map_err(|_| Reason::Internal)
}

/// One request and its answer over an established connection.
async fn exchange<I>(
    io: I,
    request: Request<Full<Bytes>>,
    deadline: Instant,
) -> Result<Reply, Reason>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(HEAD_LIMIT)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|_| Reason::BadResponse)?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let result = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| Reason::BadResponse)?;
        let reply = Reply {
            status: response.status().as_u16(),
            retry_after: response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok()),
        };
        // Read a little of the body, then close: it is never stored, logged or shown.
        let mut body = response.into_body();
        let mut read = 0_usize;
        while read < BODY_LIMIT {
            match timeout_at(deadline, body.frame()).await {
                Ok(Some(Ok(frame))) => read += frame.data_ref().map_or(0, Bytes::len),
                _ => break,
            }
        }
        Ok(reply)
    }
    .await;
    driver.abort();
    result
}
