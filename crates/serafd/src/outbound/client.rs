//! The HTTP client of outbound connections (ADR 0024, "Delivery"), shared by every part of
//! serafd that calls out.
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
//! - **Answer limits.** The status line and headers may take 16 KiB. The caller says what
//!   happens to the body ([`BodyHandling`]): [`BodyHandling::Discard`] reads at most the limit
//!   and closes the connection, so the body is never stored, logged or shown;
//!   [`BodyHandling::Collect`] returns the body only if it is complete and not over the limit.
//! - **Redirects** are not followed. A `Location` header is never read.
//! - **Request.** `GET` sends no body and no `Content-Length`; `POST` sends the body it is
//!   given. The headers are the caller's, plus `Host` from the target.
//! - **Proxies.** No proxy setting is read, in any case: an environment variable must not be
//!   able to send signed requests elsewhere, or around the address checks.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::header::{CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue};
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

/// Why a request failed. The code is a fixed word, never a response body or an address.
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
    /// The answer was not HTTP, its head was over the limit, or its body was cut short.
    BadResponse,
    /// The body is over the limit of [`BodyHandling::Collect`].
    BodyTooLarge,
    /// serafd could not build the request.
    Internal,
}

/// A failed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// The reason.
    pub reason: Reason,
    /// The refused address, for [`Reason::Blocked`].
    pub blocked: Option<Blocked>,
}

impl From<Reason> for Error {
    fn from(reason: Reason) -> Self {
        Self {
            reason,
            blocked: None,
        }
    }
}

/// The method of a request. Only these two are sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// No body, no `Content-Length`.
    Get,
    /// With the request's body.
    Post,
}

/// What happens to the body of the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyHandling {
    /// Read at most `limit` bytes, ignore errors, then close. Nothing is returned.
    Discard {
        /// The most that is read.
        limit: usize,
    },
    /// Return the whole body, which is at most `limit` bytes. A longer body, a body cut short,
    /// a read error and the deadline are errors.
    ///
    /// A connection cut under TLS is always noticed. One cut under plain `http://` is not if the
    /// answer has neither a `Content-Length` nor chunks: then the end of the connection is the
    /// end of the body.
    Collect {
        /// The most the body may be.
        limit: usize,
    },
}

/// A request ready to go: the parsed URL, the headers and the body. The path and query may
/// carry a token, so `Debug` shows neither them nor the headers or the body.
pub struct Request {
    /// Where.
    pub target: Target,
    /// Whether private ranges are allowed.
    pub allow_internal: bool,
    /// The method.
    pub method: Method,
    /// The headers, in order. `Host` is added from the target.
    pub headers: Vec<(&'static str, String)>,
    /// The body; empty and not sent for [`Method::Get`].
    pub body: Vec<u8>,
    /// What to do with the answer's body.
    pub answer_body: BodyHandling,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("origin", &self.target.origin())
            .field("allow_internal", &self.allow_internal)
            .field("method", &self.method)
            .field("headers", &self.headers.len())
            .field("body_len", &self.body.len())
            .field("answer_body", &self.answer_body)
            .finish()
    }
}

/// What the receiver answered.
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The headers of the answer.
    pub headers: HeaderMap,
    /// The body for [`BodyHandling::Collect`]; empty for [`BodyHandling::Discard`].
    pub body: Vec<u8>,
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("headers", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// The client. Cheap to share: it holds the TLS configuration and the resolver.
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
    /// [`Error`], with a fixed reason.
    pub async fn send(&self, prepared: &Request) -> Result<Response, Error> {
        let target = &prepared.target;
        let addrs = self
            .addresses(target, self.policy(prepared.allow_internal))
            .await?;
        let tcp = self.connect(&addrs, target.port).await?;
        let request = request(prepared)?;
        let handling = prepared.answer_body;
        let deadline = Instant::now() + self.limits.exchange;
        let run = async {
            match target.scheme {
                Scheme::Http => exchange(tcp, request, handling, deadline).await,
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
                    exchange(tls, request, handling, deadline).await
                }
            }
        };
        match timeout_at(deadline, run).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(reason)) => Err(reason.into()),
            Err(_) => Err(Reason::Timeout.into()),
        }
    }

    /// Resolves the name once and checks every address: if any one is blocked, nothing is
    /// sent.
    async fn addresses(&self, target: &Target, policy: Policy) -> Result<Vec<IpAddr>, Error> {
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
        checked.map_err(|blocked| Error {
            reason: Reason::Blocked,
            blocked: Some(blocked),
        })?;
        Ok(addrs)
    }

    /// Connects to the checked addresses, in order, and to nothing else.
    async fn connect(&self, addrs: &[IpAddr], port: u16) -> Result<TcpStream, Error> {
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

/// The request: the method, the caller's headers and, for `POST`, the body.
///
/// Residual risk: hyper keeps the path and query in its `Uri`, a plain allocation that is
/// freed without being wiped. It lives for one request.
fn request(prepared: &Request) -> Result<hyper::Request<Full<Bytes>>, Reason> {
    let mut builder = hyper::Request::builder()
        .method(match prepared.method {
            Method::Get => hyper::Method::GET,
            Method::Post => hyper::Method::POST,
        })
        .uri(prepared.target.path_and_query.as_str())
        .header(hyper::header::HOST, prepared.target.host_header());
    for (name, value) in &prepared.headers {
        let value = HeaderValue::from_str(value).map_err(|_| Reason::Internal)?;
        builder = builder.header(HeaderName::from_static(name), value);
    }
    let body = match prepared.method {
        Method::Get => Bytes::new(),
        Method::Post => Bytes::from(prepared.body.clone()),
    };
    builder.body(Full::new(body)).map_err(|_| Reason::Internal)
}

/// One request and its answer over an established connection.
async fn exchange<I>(
    io: I,
    request: hyper::Request<Full<Bytes>>,
    handling: BodyHandling,
    deadline: Instant,
) -> Result<Response, Reason>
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
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let mut body = response.into_body();
        let collected = match handling {
            BodyHandling::Discard { limit } => {
                // Read a little of the body, then close: it is never stored, logged or shown.
                let mut read = 0_usize;
                while read < limit {
                    match timeout_at(deadline, body.frame()).await {
                        Ok(Some(Ok(frame))) => read += frame.data_ref().map_or(0, Bytes::len),
                        _ => break,
                    }
                }
                Vec::new()
            }
            BodyHandling::Collect { limit } => {
                // A `Content-Length` over the limit is refused before a byte is read.
                let declared = headers
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok());
                if declared.is_some_and(|n| n > limit as u64) {
                    return Err(Reason::BodyTooLarge);
                }
                let mut collected: Vec<u8> = Vec::new();
                loop {
                    match timeout_at(deadline, body.frame()).await {
                        Err(_) => return Err(Reason::Timeout),
                        Ok(None) => break,
                        Ok(Some(Err(_))) => return Err(Reason::BadResponse),
                        Ok(Some(Ok(frame))) => {
                            if let Some(data) = frame.data_ref() {
                                if data.len() > limit - collected.len() {
                                    return Err(Reason::BodyTooLarge);
                                }
                                collected.extend_from_slice(data);
                            }
                        }
                    }
                }
                collected
            }
        };
        Ok(Response {
            status,
            headers,
            body: collected,
        })
    }
    .await;
    driver.abort();
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::too_many_lines)]
mod tests {
    //! The client against a plain-text receiver in the test process. It listens on loopback,
    //! which the address checks never allow, and is reached only through
    //! [`Client::for_tests`], which exists in test builds only. The webhook's tests cover TLS
    //! failures; here TLS is used where the end of a body depends on it.

    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::super::address::{Schemes, SystemResolver, parse};
    use super::*;

    /// What the receiver sends back: raw bytes, then an optional pause before it closes.
    #[derive(Clone)]
    struct Script {
        parts: Vec<Vec<u8>>,
        hold: Duration,
    }

    fn script(parts: &[&[u8]]) -> Script {
        Script {
            parts: parts.iter().map(|p| p.to_vec()).collect(),
            hold: Duration::ZERO,
        }
    }

    struct Receiver {
        addr: SocketAddr,
        heads: Arc<Mutex<Vec<String>>>,
        _runtime: tokio::runtime::Runtime,
    }

    impl Receiver {
        fn heads(&self) -> Vec<String> {
            self.heads.lock().unwrap().clone()
        }
    }

    fn receiver(script: Script) -> Receiver {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let addr = listener.local_addr().unwrap();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&heads);
        runtime.spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (script, log) = (script.clone(), Arc::clone(&log));
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let mut chunk = [0_u8; 1024];
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    // Whatever follows the head is the request body, if there is one.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let mut more = [0_u8; 1024];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(50), stream.read(&mut more))
                            .await
                    {
                        buf.extend_from_slice(&more[..n]);
                    }
                    log.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf).into_owned());
                    for part in &script.parts {
                        if stream.write_all(part).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    tokio::time::sleep(script.hold).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Receiver {
            addr,
            heads,
            _runtime: runtime,
        }
    }

    fn client(exchange: Duration) -> Client {
        let limits = Limits {
            exchange,
            ..Limits::DEFAULT
        };
        Client::for_tests(Arc::new(SystemResolver), limits, None).unwrap()
    }

    fn get(receiver: &Receiver, path: &str, answer_body: BodyHandling) -> Request {
        Request {
            target: parse(
                &format!("http://{}{path}", receiver.addr),
                Schemes::HttpsOrInternalHttp,
            )
            .unwrap(),
            allow_internal: true,
            method: Method::Get,
            headers: vec![
                ("accept", "application/json".to_owned()),
                ("connection", "close".to_owned()),
            ],
            body: Vec::new(),
            answer_body,
        }
    }

    fn run(client: &Client, request: &Request) -> Result<Response, Error> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(client.send(request))
    }

    fn reason(result: Result<Response, Error>) -> Reason {
        result.unwrap_err().reason
    }

    const OK_5: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Seen: yes\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";

    #[test]
    fn a_get_sends_its_headers_and_no_body_and_returns_the_answer() {
        let rx = receiver(script(&[OK_5]));
        let request = get(&rx, "/doc?x=1", BodyHandling::Collect { limit: 1024 });
        let response = run(&client(Duration::from_secs(5)), &request).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.headers.get("x-seen").unwrap(), "yes");
        assert_eq!(response.body, b"hello");

        let heads = rx.heads();
        assert_eq!(heads.len(), 1);
        let head = heads[0].to_ascii_lowercase();
        assert!(head.starts_with("get /doc?x=1 http/1.1\r\n"), "{head}");
        assert!(head.contains("\r\naccept: application/json\r\n"));
        assert!(head.contains(&format!("\r\nhost: {}\r\n", rx.addr)));
        assert!(!head.contains("content-length"), "{head}");
        assert!(!head.contains("transfer-encoding"), "{head}");
        assert!(
            head.ends_with("\r\n\r\n"),
            "a body followed the head: {head}"
        );
    }

    /// One TLS receiver for 127.0.0.1 that sends `answer` and closes, with or without the TLS
    /// `close_notify`. Returns what the client made of it.
    fn over_tls(answer: &'static [u8], close_notify: bool) -> Result<Response, Error> {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, &ca_key);
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13, &TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        let client = Client::for_tests(
            Arc::new(SystemResolver),
            Limits::DEFAULT,
            Some(ca.der().clone()),
        )
        .unwrap();

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("https://{}/doc", listener.local_addr().unwrap());
                tokio::spawn(async move {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
                        .accept(tcp)
                        .await
                        .unwrap();
                    let mut head = Vec::new();
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        let mut chunk = [0_u8; 1024];
                        let n = tls.read(&mut chunk).await.unwrap();
                        head.extend_from_slice(&chunk[..n]);
                    }
                    tls.write_all(answer).await.unwrap();
                    tls.flush().await.unwrap();
                    if close_notify {
                        tls.shutdown().await.unwrap();
                    } else {
                        // Closes the socket below TLS.
                        tls.get_mut().0.shutdown().await.unwrap();
                    }
                });
                let request = Request {
                    target: parse(&url, Schemes::HttpsOnly).unwrap(),
                    allow_internal: false,
                    method: Method::Get,
                    headers: Vec::new(),
                    body: Vec::new(),
                    answer_body: BodyHandling::Collect { limit: 1024 },
                };
                client.send(&request).await
            })
    }

    #[test]
    fn over_tls_a_body_without_a_length_is_complete_only_after_close_notify() {
        const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"keys\":[";
        let response = over_tls(ANSWER, true).unwrap();
        assert_eq!(response.body, b"{\"keys\":[");
        assert_eq!(reason(over_tls(ANSWER, false)), Reason::BadResponse);
    }

    #[test]
    fn a_post_sends_its_body_and_discard_returns_none() {
        let rx = receiver(script(&[OK_5]));
        let mut request = get(&rx, "/", BodyHandling::Discard { limit: 4096 });
        request.method = Method::Post;
        request.body = b"{\"a\":1}".to_vec();
        let response = run(&client(Duration::from_secs(5)), &request).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body.len(), 0);
        let head = rx.heads()[0].clone();
        assert!(head.starts_with("POST / HTTP/1.1\r\n"), "{head}");
        assert!(head.to_ascii_lowercase().contains("content-length: 7"));
        assert!(head.ends_with("{\"a\":1}"));
    }

    #[test]
    fn collect_returns_a_body_exactly_at_the_limit() {
        let rx = receiver(script(&[OK_5]));
        let request = get(&rx, "/", BodyHandling::Collect { limit: 5 });
        let response = run(&client(Duration::from_secs(5)), &request).unwrap();
        assert_eq!(response.body, b"hello");

        let chunked = receiver(script(&[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            b"3\r\nhel\r\n",
            b"2\r\nlo\r\n0\r\n\r\n",
        ]));
        let request = get(&chunked, "/", BodyHandling::Collect { limit: 5 });
        let response = run(&client(Duration::from_secs(5)), &request).unwrap();
        assert_eq!(response.body, b"hello");
    }

    #[test]
    fn collect_refuses_one_byte_over_the_limit() {
        // With a `Content-Length`: refused from the head, before any body byte.
        let rx = receiver(script(&[OK_5]));
        let request = get(&rx, "/", BodyHandling::Collect { limit: 4 });
        assert_eq!(
            reason(run(&client(Duration::from_secs(5)), &request)),
            Reason::BodyTooLarge
        );
        // Chunked: refused while reading.
        let chunked = receiver(script(&[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            b"3\r\nhel\r\n",
            b"2\r\nlo\r\n0\r\n\r\n",
        ]));
        let request = get(&chunked, "/", BodyHandling::Collect { limit: 4 });
        assert_eq!(
            reason(run(&client(Duration::from_secs(5)), &request)),
            Reason::BodyTooLarge
        );
        // No `Content-Length` and no chunks: the body runs to the end of the connection.
        let to_close = receiver(script(&[
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhel",
            b"lo",
        ]));
        let request = get(&to_close, "/", BodyHandling::Collect { limit: 4 });
        assert_eq!(
            reason(run(&client(Duration::from_secs(5)), &request)),
            Reason::BodyTooLarge
        );
    }

    #[test]
    fn collect_never_returns_a_body_that_was_cut_short() {
        let short = receiver(script(&[
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello",
        ]));
        let request = get(&short, "/", BodyHandling::Collect { limit: 1024 });
        assert_eq!(
            reason(run(&client(Duration::from_secs(5)), &request)),
            Reason::BadResponse
        );
        // Chunked, closed before the last chunk.
        let cut = receiver(script(&[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            b"5\r\nhello\r\n",
        ]));
        let request = get(&cut, "/", BodyHandling::Collect { limit: 1024 });
        assert_eq!(
            reason(run(&client(Duration::from_secs(5)), &request)),
            Reason::BadResponse
        );
    }

    #[test]
    fn a_stalled_body_ends_at_the_deadline() {
        let mut stalled =
            script(&[b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello"]);
        stalled.hold = Duration::from_secs(30);
        let rx = receiver(stalled);
        let request = get(&rx, "/", BodyHandling::Collect { limit: 1024 });
        let started = std::time::Instant::now();
        assert_eq!(
            reason(run(&client(Duration::from_secs(1)), &request)),
            Reason::Timeout
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_redirect_is_an_answer_and_is_not_followed() {
        let rx = receiver(script(&[
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ]));
        let request = get(&rx, "/start", BodyHandling::Collect { limit: 1024 });
        let response = run(&client(Duration::from_secs(5)), &request).unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(
            response.headers.get("location").unwrap(),
            "http://127.0.0.1:9/elsewhere"
        );
        assert_eq!(response.body.len(), 0);
        assert_eq!(rx.heads().len(), 1);
    }

    #[test]
    fn a_blocked_address_sends_nothing() {
        let rx = receiver(script(&[OK_5]));
        // The test client allows loopback; a plain client does not.
        let plain = Client::new().unwrap();
        let request = get(&rx, "/", BodyHandling::Collect { limit: 1024 });
        let err = run(&plain, &request).unwrap_err();
        assert_eq!(err.reason, Reason::Blocked);
        assert!(err.blocked.is_some_and(|b| b.never));
        assert_eq!(rx.heads().len(), 0);
    }

    #[test]
    fn debug_shows_no_path_query_header_value_or_body() {
        let rx = receiver(script(&[OK_5]));
        let mut request = get(
            &rx,
            "/secret-path?token=secret-query",
            BodyHandling::Discard { limit: 8 },
        );
        request.headers = vec![("authorization", "Bearer secret-header".to_owned())];
        request.method = Method::Post;
        request.body = b"secret-body".to_vec();
        let text = format!("{request:?}");
        for hidden in [
            "secret-path",
            "secret-query",
            "secret-header",
            "secret-body",
        ] {
            assert!(!text.contains(hidden), "{text}");
        }
        assert!(text.contains(&rx.addr.to_string()), "{text}");

        let mut response = Response {
            status: 200,
            headers: HeaderMap::new(),
            body: b"secret-answer".to_vec(),
        };
        response
            .headers
            .insert("x-token", HeaderValue::from_static("secret-answer-header"));
        let text = format!("{response:?}");
        assert!(!text.contains("secret-answer"), "{text}");
        assert!(!text.contains("x-token"), "{text}");
    }
}
