//! The request to GitHub for the job's OIDC token (M6 step 8).
//!
//! Inside a GitHub Actions job the runner offers a URL and a request token
//! (`ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`). One HTTPS GET,
//! with the audience added, returns `{"value": "<the job's token>"}`.
//!
//! This is a small client of its own, copied and reduced from the outbound client of
//! `serafd`, because `seraf` must not depend on `serafd`, and it differs on purpose:
//!
//! * **Trust.** The public web roots of `webpki-roots`, and nothing else. This file is the
//!   only place that names them, and they are used for GitHub only: the connection to
//!   `serafd` trusts its own CA ([`crate::tls`]).
//! * **Where it may go.** The URL comes from the environment, so it is checked
//!   ([`GithubUrl`]): `https`, port 443, no user information, and a host under
//!   `.actions.githubusercontent.com`. The request token is sent nowhere else. No address
//!   filter: the host is fixed and TLS proves its name, so a false DNS answer fails there.
//! * **TLS** 1.3 and 1.2, rustls' default aws-lc-rs provider (GitHub's certificates are
//!   RSA, which the restricted provider of `serafd` connections would refuse), ALPN
//!   `http/1.1`, no resumption, no client certificate.
//! * **Limits.** 5 s for the name and the connection, 10 s from the TLS handshake to the
//!   last byte, 16 KiB for the head and 16 KiB for the body. No proxy, no redirects.
//! * **Tries.** Up to 3, with the pauses of the [`RetryPolicy`], only when there was no
//!   connection (also one lost before the status line), on a timeout, on a body cut off,
//!   on 429 and on 5xx. The request is a GET, so repeating it is safe. A certificate or
//!   protocol failure of TLS is final.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Empty};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, HOST, HeaderValue, USER_AGENT};
use hyper_util::rt::TokioIo;
use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde::Deserialize;
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::client::RetryPolicy;
use crate::token::{JobToken, TokenError};

/// What every host of the request URL ends with. The first dot is part of it, so
/// `evilactions.githubusercontent.com` does not match.
pub const HOST_SUFFIX: &str = ".actions.githubusercontent.com";
/// The longest request URL, in bytes.
pub const MAX_URL_LEN: usize = 2048;
/// The most a status line and the headers of the answer may take.
pub const HEAD_LIMIT: usize = 16 * 1024;
/// The most the body of the answer may take.
pub const BODY_LIMIT: usize = 16 * 1024;
/// The most tries, whatever the policy says.
pub const MAX_TRIES: usize = 3;

/// Why a URL is not one that `seraf` sends the request token to. No wording: all of them
/// are one message. Only [`UrlError::Suffix`] carries something, the host name, because the
/// rest of the address (path, query, user information) may be secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UrlError {
    /// Empty, too long, or not printable ASCII without spaces.
    Form,
    /// Not `https://`.
    Scheme,
    /// A `#`.
    Fragment,
    /// An `@` in the authority.
    UserInfo,
    /// A `\`.
    Backslash,
    /// A port other than 443.
    Port,
    /// Not a valid host name.
    Host,
    /// A valid host name that is not under [`HOST_SUFFIX`]: the name, lower case, as a
    /// message may show it.
    Suffix(String),
    /// A path or query that hyper cannot send.
    Path,
}

/// The URL of the token request: checked, so only GitHub's token hosts can get the request
/// token. `Debug` shows the host and never the path or query.
#[derive(Clone)]
pub struct GithubUrl {
    host: String,
    path_and_query: String,
}

impl std::fmt::Debug for GithubUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GithubUrl({})", self.host)
    }
}

impl GithubUrl {
    /// Checks `url`.
    ///
    /// # Errors
    ///
    /// [`UrlError`], with the first rule that failed.
    pub fn parse(url: &str) -> Result<Self, UrlError> {
        if url.is_empty() || url.len() > MAX_URL_LEN || !url.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(UrlError::Form);
        }
        let rest = match url.get(..8) {
            Some(head) if head.eq_ignore_ascii_case("https://") => &url[8..],
            _ => return Err(UrlError::Scheme),
        };
        if rest.contains('#') {
            return Err(UrlError::Fragment);
        }
        if url.contains('\\') {
            return Err(UrlError::Backslash);
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.contains('@') {
            return Err(UrlError::UserInfo);
        }
        let host = match authority.split_once(':') {
            None => authority,
            Some((host, "443")) => host,
            Some(_) => return Err(UrlError::Port),
        };
        let host = host.to_ascii_lowercase();
        check_host(&host)?;
        let path = if tail.is_empty() {
            "/".to_owned()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_owned()
        };
        // What hyper would refuse to send is refused here, before anything is sent.
        path.parse::<hyper::http::uri::PathAndQuery>()
            .map_err(|_| UrlError::Path)?;
        Ok(Self {
            host,
            path_and_query: path,
        })
    }

    /// The same URL with `audience=` added, as GitHub wants it: after `&` if there is a
    /// query already, else after `?`. Every byte except `A-Za-z0-9-._~` is percent-encoded.
    #[must_use]
    pub fn with_audience(&self, audience: &str) -> Self {
        let mut path = self.path_and_query.clone();
        path.push(if path.contains('?') { '&' } else { '?' });
        path.push_str("audience=");
        for b in audience.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                path.push(char::from(b));
            } else {
                let _ = write!(path, "%{b:02X}");
            }
        }
        Self {
            host: self.host.clone(),
            path_and_query: path,
        }
    }

    /// The host, lower case.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The path and query, as sent.
    #[must_use]
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }
}

/// A DNS name under [`HOST_SUFFIX`] with something before the suffix.
fn check_host(host: &str) -> Result<(), UrlError> {
    if host.is_empty() || host.len() > 253 {
        return Err(UrlError::Host);
    }
    let labels_ok = host.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    if !labels_ok {
        return Err(UrlError::Host);
    }
    match host.strip_suffix(HOST_SUFFIX) {
        Some(front) if !front.is_empty() => Ok(()),
        _ => Err(UrlError::Suffix(host.to_owned())),
    }
}

/// Why the request gave no token. The variants are the causes a message may name
/// ([`FetchError::reason`]). No variant holds anything from the request or the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The name did not resolve.
    DnsFailed,
    /// No address accepted a connection, or the connection was lost with a plain I/O
    /// error before the status line (reset or closed during the handshake or while
    /// waiting for the answer).
    ConnectFailed,
    /// A time limit.
    Timeout,
    /// The certificate was not accepted: unknown issuer, wrong name, expired, and the like.
    CertificateRefused,
    /// Any other TLS failure: the protocol, an alert, a server that does not speak TLS.
    TlsFailed,
    /// Any status but 200, redirects included.
    Status(u16),
    /// The answer is not HTTP.
    NotHttp,
    /// The body of a 200 was cut off.
    CutOff,
    /// The head or the body is over its limit.
    TooLarge,
    /// The body is not JSON with a plain text field `value` (a missing, repeated, escaped or
    /// non-text one).
    NotJson,
    /// The token in the answer is over [`crate::token::MAX_LEN`].
    TokenTooLong,
    /// The token in the answer is not in the form of a token.
    TokenMalformed,
    /// The request token cannot be a header value.
    RequestTokenUnusable,
    /// rustls refused our own configuration.
    ConfigRefused,
}

impl FetchError {
    /// The REASON of "cannot get a token from GitHub (REASON)": the words the user
    /// approved. Causes on our own side share the words for a failed connection.
    #[must_use]
    pub fn reason(self) -> String {
        match self {
            Self::DnsFailed => "its name does not resolve".to_owned(),
            Self::ConnectFailed | Self::RequestTokenUnusable | Self::ConfigRefused => {
                "the connection failed".to_owned()
            }
            Self::Timeout => "no answer in time".to_owned(),
            Self::CertificateRefused => "its certificate is not trusted".to_owned(),
            Self::TlsFailed => "the TLS handshake failed".to_owned(),
            Self::Status(code) => format!("HTTP status {code}"),
            Self::NotHttp | Self::CutOff => "its answer broke off or is not HTTP".to_owned(),
            Self::TooLarge => "its answer is larger than 16 KiB".to_owned(),
            Self::NotJson => "its answer is not JSON with one text field `value`".to_owned(),
            Self::TokenTooLong => "the token in its answer is larger than 8 KiB".to_owned(),
            Self::TokenMalformed => {
                "the token in its answer does not have the form of a token".to_owned()
            }
        }
    }

    /// Whether another try may help: no connection, a timeout, a body cut off, 429 and 5xx.
    /// The request is a GET, so repeating it is safe.
    fn retryable(self) -> bool {
        match self {
            Self::DnsFailed | Self::ConnectFailed | Self::Timeout | Self::CutOff => true,
            Self::Status(code) => code == 429 || (500..=599).contains(&code),
            _ => false,
        }
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason())
    }
}

/// The `io::Error` kind somewhere in the chain of sources of `error`, if there is one.
fn io_kind(error: &(dyn std::error::Error + 'static)) -> Option<std::io::ErrorKind> {
    let mut at = Some(error);
    while let Some(e) = at {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return Some(io.kind());
        }
        at = e.source();
    }
    None
}

/// What a failed TLS handshake was, from the structure of the error and not its text.
fn classify_handshake(error: &std::io::Error) -> FetchError {
    // rustls hands its verdict over as the inner error of an `io::Error`. (`source()` of an
    // `io::Error` skips that inner error, so `get_ref` is the way in.)
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(_)) => FetchError::CertificateRefused,
        Some(_) => FetchError::TlsFailed,
        // No TLS verdict: the connection broke (reset, closed, ...). A temporary failure.
        None => FetchError::ConnectFailed,
    }
}

/// What a failed HTTP exchange was. `lost` is the answer to a plain I/O failure: before the
/// status line the connection is gone ([`FetchError::ConnectFailed`]); in the body the body
/// is cut ([`FetchError::CutOff`]). Garbled HTTP is [`FetchError::NotHttp`] in both.
fn classify_http(error: &hyper::Error, lost: FetchError) -> FetchError {
    if error.is_parse_too_large() {
        return FetchError::TooLarge;
    }
    if error.is_parse() || error.is_parse_status() {
        return FetchError::NotHttp;
    }
    if error.is_timeout() {
        return FetchError::Timeout;
    }
    let io = io_kind(error);
    if io == Some(std::io::ErrorKind::InvalidData) {
        // Hyper's own decoder (a bad chunk size, say), not the network.
        return FetchError::NotHttp;
    }
    if error.is_incomplete_message() || error.is_closed() || error.is_canceled() || io.is_some() {
        return lost;
    }
    FetchError::NotHttp
}

/// The time limits of one try.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The name and the connection.
    pub connect: Duration,
    /// The TLS handshake, the request and the answer.
    pub exchange: Duration,
}

impl Limits {
    /// 5 s and 10 s.
    pub const DEFAULT: Self = Self {
        connect: Duration::from_secs(5),
        exchange: Duration::from_secs(10),
    };
}

/// What `value` of the answer looks like. It borrows from the body, so no copy of the token
/// is made here, and a value with an escape (which cannot be borrowed) is refused. A
/// repeated `value` is refused by serde itself.
#[derive(Deserialize)]
struct Answer<'a> {
    #[serde(borrow)]
    value: &'a str,
}

/// The client of the token request.
pub struct Client {
    tls: Arc<ClientConfig>,
    limits: Limits,
    /// Tests only: where TCP goes instead of the host's address. The name that TLS
    /// checks stays the URL's.
    #[cfg(test)]
    redirect: Option<std::net::SocketAddr>,
}

impl Client {
    /// The client: the public web roots, the default limits.
    ///
    /// # Errors
    ///
    /// [`FetchError::ConfigRefused`] if rustls refuses its configuration.
    pub fn new() -> Result<Self, FetchError> {
        Ok(Self {
            tls: tls_config(None).map_err(|_| FetchError::ConfigRefused)?,
            limits: Limits::DEFAULT,
            #[cfg(test)]
            redirect: None,
        })
    }

    /// A client for tests: one more trusted root, other limits, and TCP to `addr`. It
    /// exists in test builds only, and changes nothing about the checks.
    #[cfg(test)]
    pub(crate) fn for_tests(
        addr: std::net::SocketAddr,
        extra_root: rustls_pki_types::CertificateDer<'static>,
        limits: Limits,
    ) -> Self {
        Self {
            tls: tls_config(Some(extra_root)).unwrap(),
            limits,
            redirect: Some(addr),
        }
    }

    /// Asks GitHub for the job's token, trying up to [`MAX_TRIES`] times.
    ///
    /// # Errors
    ///
    /// [`FetchError`] of the last try.
    pub async fn fetch(
        &self,
        url: &GithubUrl,
        request_token: &str,
        policy: &RetryPolicy,
    ) -> Result<JobToken, FetchError> {
        let tries = (1 + policy.delays.len()).min(MAX_TRIES);
        let mut made = 0;
        loop {
            made += 1;
            match self.once(url, request_token).await {
                Ok(token) => return Ok(token),
                Err(e) if e.retryable() && made < tries => sleep(policy.delays[made - 1]).await,
                Err(e) => return Err(e),
            }
        }
    }

    async fn once(&self, url: &GithubUrl, request_token: &str) -> Result<JobToken, FetchError> {
        let request = request(url, request_token)?;
        let name = ServerName::try_from(url.host.clone()).map_err(|_| FetchError::ConfigRefused)?;
        let tcp = timeout(self.limits.connect, self.connect(url))
            .await
            .map_err(|_| FetchError::Timeout)??;
        let run = async {
            let tls = TlsConnector::from(Arc::clone(&self.tls))
                .connect(name, tcp)
                .await
                .map_err(|e| classify_handshake(&e))?;
            exchange(tls, request, Instant::now() + self.limits.exchange).await
        };
        let body = timeout(self.limits.exchange, run)
            .await
            .map_err(|_| FetchError::Timeout)??;
        let answer: Answer<'_> = serde_json::from_slice(&body).map_err(|_| FetchError::NotJson)?;
        JobToken::parse(answer.value).map_err(|e| match e {
            TokenError::TooLong => FetchError::TokenTooLong,
            _ => FetchError::TokenMalformed,
        })
    }

    async fn connect(&self, url: &GithubUrl) -> Result<TcpStream, FetchError> {
        #[cfg(test)]
        {
            if let Some(addr) = self.redirect {
                return TcpStream::connect(addr)
                    .await
                    .map_err(|_| FetchError::ConnectFailed);
            }
        }
        let addrs = lookup_host((url.host.as_str(), 443))
            .await
            .map_err(|_| FetchError::DnsFailed)?;
        let mut resolved = false;
        for addr in addrs {
            resolved = true;
            if let Ok(stream) = TcpStream::connect(addr).await {
                // Only latency is lost if this fails.
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
        }
        Err(if resolved {
            FetchError::ConnectFailed
        } else {
            FetchError::DnsFailed
        })
    }
}

/// What GitHub's certificate is checked against: the public web roots, and nothing else.
/// `extra` (a test root) is added to them.
pub(crate) fn roots(
    extra: Option<rustls_pki_types::CertificateDer<'static>>,
) -> Result<RootCertStore, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(cert) = extra {
        roots.add(cert)?;
    }
    Ok(roots)
}

/// The TLS configuration. `extra` (a test root) is added to the public roots.
fn tls_config(
    extra: Option<rustls_pki_types::CertificateDer<'static>>,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let roots = roots(extra)?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13, &TLS12])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// The GET request. The request token goes in `Authorization`, marked sensitive so that
/// nothing shows or indexes it.
fn request(
    url: &GithubUrl,
    request_token: &str,
) -> Result<hyper::Request<Empty<Bytes>>, FetchError> {
    let bearer = Zeroizing::new(format!("Bearer {request_token}"));
    let mut auth = HeaderValue::from_str(&bearer).map_err(|_| FetchError::RequestTokenUnusable)?;
    auth.set_sensitive(true);
    hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri(url.path_and_query.as_str())
        .header(HOST, url.host.as_str())
        .header(AUTHORIZATION, auth)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, concat!("seraf/", env!("CARGO_PKG_VERSION")))
        .body(Empty::new())
        .map_err(|_| FetchError::ConfigRefused)
}

/// One request and its answer over a finished TLS connection. Returns the body of a 200;
/// the buffer is allocated once at the limit, so it is never copied, and it is wiped.
async fn exchange<I>(
    io: I,
    request: hyper::Request<Empty<Bytes>>,
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>, FetchError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(HEAD_LIMIT)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|e| classify_http(&e, FetchError::ConnectFailed))?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let result = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| classify_http(&e, FetchError::ConnectFailed))?;
        let status = response.status().as_u16();
        // A redirect is a status like any other: it is never followed, and its body and
        // `Location` are never read.
        if status != 200 {
            return Err(FetchError::Status(status));
        }
        // A declared size over the limit is refused before a byte is read.
        let declared = response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        if declared.is_some_and(|n| n > BODY_LIMIT as u64) {
            return Err(FetchError::TooLarge);
        }
        let mut body = response.into_body();
        let mut collected = Zeroizing::new(Vec::with_capacity(BODY_LIMIT));
        loop {
            match timeout_at(deadline, body.frame()).await {
                Err(_) => return Err(FetchError::Timeout),
                Ok(None) => break,
                Ok(Some(Err(e))) => return Err(classify_http(&e, FetchError::CutOff)),
                Ok(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        if data.len() > BODY_LIMIT - collected.len() {
                            return Err(FetchError::TooLarge);
                        }
                        collected.extend_from_slice(data);
                    }
                }
            }
        }
        Ok(collected)
    }
    .await;
    driver.abort();
    result
}

#[cfg(test)]
mod tests;
