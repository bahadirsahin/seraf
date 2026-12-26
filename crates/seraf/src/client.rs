//! The connection to `serafd` and the calls over it (ADR 0019, "TLS" and B5).
//!
//! `seraf` makes the TCP connection and the TLS handshake itself, before gRPC starts, so
//! that every way a connection can fail is classified here and gets its own message
//! (C8 to C13) and exit code. gRPC then runs over the finished stream.
//!
//! Failures to connect are retried: twice, after one second and after two. A connection
//! counts as made once the server has sent its first bytes ([`server_speaks`]); until then
//! `seraf` sends nothing, so a connection closed before that is safe to make again. With a
//! job token, a read call answered `issuer-unavailable` is asked once more on a new
//! connection after 1.5 to 2.5 seconds, within the same 30 seconds as the first try
//! ([`IssuerRetry`]). Any other answer from the server, even an error, is never retried.

use std::error::Error as StdError;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::sign::SigningKey;
use rustls::{AlertDescription, CertificateError, ClientConfig, ClientConnection, RootCertStore};
use rustls_pki_types::CertificateDer;
use seraf_pki::{CaPin, PkiError};
use seraf_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use seraf_proto::v1::identity_service_client::IdentityServiceClient;
use seraf_proto::v1::variable_service_client::VariableServiceClient;
use seraf_proto::v1::{
    EnrollRequest, EnrollResponse, GetStatusRequest, GetStatusResponse, GetVariableRequest,
    ListVariableNamesRequest, ListVariablesRequest, RenewRequest, RenewResponse, UnenrollRequest,
    Variable, VariableInfo,
};
use seraf_proto::{
    API_REVISION, HEADER_API_REVISION, HEADER_CLIENT_VERSION, HEADER_ID_TOKEN, HEADER_IDENTITY,
    HEADER_SERVER_VERSION, MAX_RESPONSE_BYTES, MIN_SERVER_API_REVISION,
};
use tokio::net::{TcpStream, lookup_host};
use tokio::task::coop::consume_budget;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tonic::metadata::{Ascii, MetadataMap, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status};
use tower::service_fn;

use crate::config::ServerAddr;
use crate::context::RequestContext;
use crate::exit::Failure;
use crate::messages::{self, CallInfo, CallKind, SignedIn};
use crate::tls::{self, PinHandle, Trust};
use crate::token::JobToken;

/// How long the TCP connection, the TLS handshake and the wait for the server's first bytes
/// may take, each. `serafd` may keep a connection without a free place waiting for up to
/// 5 seconds before it closes it; the wait here must stay longer than that.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one request may take.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How often a failed connection is tried again, and after how long each time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// The pauses before the second, third, ... attempt.
    pub delays: Vec<Duration>,
}

impl Default for RetryPolicy {
    /// Twice: after one second, then after two.
    fn default() -> Self {
        Self {
            delays: vec![Duration::from_secs(1), Duration::from_secs(2)],
        }
    }
}

impl RetryPolicy {
    /// No retries.
    #[must_use]
    pub fn none() -> Self {
        Self { delays: Vec::new() }
    }
}

/// The one retry of a job's read call that was answered `issuer-unavailable`: the server had
/// no current keys of the token's issuer, which is often over in a moment (ADR 0019).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IssuerRetry {
    /// The shortest pause before the retry.
    pub pause_min: Duration,
    /// The longest pause before the retry.
    pub pause_max: Duration,
    /// How long the first try, the pause and the retry may take together.
    pub limit: Duration,
}

impl Default for IssuerRetry {
    /// A pause of 1.5 to 2.5 seconds, all within [`REQUEST_TIMEOUT`].
    fn default() -> Self {
        Self {
            pause_min: Duration::from_millis(1500),
            pause_max: Duration::from_millis(2500),
            limit: REQUEST_TIMEOUT,
        }
    }
}

impl IssuerRetry {
    /// The pause for `random`: from `pause_min` to `pause_max`, in whole milliseconds. Without
    /// a random number, the middle.
    #[must_use]
    pub fn pause(&self, random: Option<u32>) -> Duration {
        let span = self.pause_max.saturating_sub(self.pause_min);
        let span_ms = u64::try_from(span.as_millis()).unwrap_or(u64::MAX);
        let extra = match random {
            Some(r) => u64::from(r) % span_ms.saturating_add(1),
            None => span_ms / 2,
        };
        self.pause_min + Duration::from_millis(extra)
    }
}

/// A random number from the crypto provider that TLS uses; `None` if it has none to give.
fn random_u32() -> Option<u32> {
    let mut bytes = [0u8; 4];
    tls::provider().secure_random.fill(&mut bytes).ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Whether the server answered `issuer-unavailable`.
fn is_issuer_unavailable(status: &Status) -> bool {
    status
        .metadata()
        .get(seraf_proto::HEADER_REASON)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|reason| reason == seraf_proto::Reason::IssuerUnavailable.as_str())
}

/// A failure, and whether it was a failure to connect (and so may be tried again).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientError {
    /// What to tell the person.
    pub failure: Failure,
    /// True only for a connection that could not be made.
    pub retryable: bool,
}

impl ClientError {
    fn retry(failure: Failure) -> Self {
        Self {
            failure,
            retryable: true,
        }
    }

    fn fatal(failure: Failure) -> Self {
        Self {
            failure,
            retryable: false,
        }
    }
}

/// Runs `attempt` until it succeeds, fails with an error that is not retryable, or the
/// policy runs out. Returns the result and how many attempts were made.
pub async fn retry<T, F, Fut>(
    policy: &RetryPolicy,
    mut attempt: F,
) -> (Result<T, ClientError>, usize)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, ClientError>>,
{
    let mut made = 0;
    loop {
        made += 1;
        match attempt().await {
            Ok(v) => return (Ok(v), made),
            Err(e) if e.retryable && made <= policy.delays.len() => {
                sleep(policy.delays[made - 1]).await;
            }
            Err(e) => return (Err(e), made),
        }
    }
}

/// Where `seraf` connects, and the files to blame when it cannot.
#[derive(Clone, Debug)]
pub struct Target {
    /// The server.
    pub server: ServerAddr,
    /// `client.toml`, for messages.
    pub config_path: PathBuf,
    /// `ca.pem`, for messages.
    pub ca_path: PathBuf,
}

/// How `seraf` shows itself to the server, and what it trusts: the TLS setup with its
/// check of the server, ready to connect. Its fields are private and each constructor
/// builds a complete one, so no caller assembles a combination by hand.
#[derive(Clone)]
pub struct Link {
    target: Target,
    tls: Arc<ClientConfig>,
    /// Set for a pinned connection: what to tell when the pin check refused the server.
    pinned: Option<Pinned>,
    /// What every request carries besides the version headers: the job's token, for a job
    /// and for nothing else.
    headers: Headers,
    /// Whether this is a job: it shows no certificate, so an alert about "this machine's
    /// certificate" cannot be about us.
    job: bool,
}

/// The pin check of a pinned connection (an enrollment or a job).
#[derive(Clone)]
struct Pinned {
    handle: PinHandle,
    /// The pin as the person wrote it, for the message.
    shown: String,
    /// Whether the pin came from `SERAF_CA_PIN` (a job) and not from `--ca-pin`.
    job: bool,
}

impl Link {
    /// A machine: the server is trusted through `roots` (`ca.pem`), and this machine shows
    /// its certificate `chain` and proves it with `signer`.
    ///
    /// # Errors
    ///
    /// rustls refuses the configuration.
    pub fn machine(
        target: Target,
        roots: RootCertStore,
        chain: Vec<CertificateDer<'static>>,
        signer: Arc<dyn SigningKey>,
    ) -> Result<Self, rustls::Error> {
        Ok(Self {
            target,
            tls: tls::machine_config(roots, chain, signer)?,
            pinned: None,
            headers: Headers::default(),
            job: false,
        })
    }

    /// A job: it shows no certificate, and it sends `token` in the header of every request.
    /// The server is trusted through `trust` and nothing else. The token is only borrowed:
    /// what this keeps is a copy as a header value, marked sensitive, and the caller still
    /// holds (and drops) the token itself. It is sent on no connection whose server
    /// the TLS handshake has not verified first, because requests go only over the finished
    /// handshake.
    ///
    /// # Errors
    ///
    /// rustls refuses the configuration, or the token is not a header value.
    pub fn job(target: Target, trust: Trust, token: &JobToken) -> Result<Self, rustls::Error> {
        let shown = match &trust {
            Trust::Pin(pin) => Some(pin.to_string()),
            Trust::Bundle(_) => None,
        };
        let (tls, handle) = tls::job_config(trust)?;
        let headers = Headers::job(token)
            .ok_or_else(|| rustls::Error::General("the token is not a header value".to_owned()))?;
        Ok(Self {
            target,
            tls,
            pinned: handle.zip(shown).map(|(handle, shown)| Pinned {
                handle,
                shown,
                job: true,
            }),
            headers,
            job: true,
        })
    }

    /// Enrollment: no certificate is shown, and the server is trusted only through `pin`
    /// (`shown` is the pin as typed). The handle tells what the pin check concluded, for
    /// the answer's check.
    ///
    /// # Errors
    ///
    /// rustls refuses the protocol versions.
    pub fn enrollment(
        target: Target,
        pin: CaPin,
        shown: &str,
    ) -> Result<(Self, PinHandle), rustls::Error> {
        let (tls, handle) = tls::pinned_config(pin)?;
        let link = Self {
            target,
            tls,
            pinned: Some(Pinned {
                handle: handle.clone(),
                shown: shown.to_owned(),
                job: false,
            }),
            headers: Headers::default(),
            job: false,
        };
        Ok((link, handle))
    }

    /// Connects, with retries for failures to connect. `call` holds the facts that messages
    /// quote about this side.
    ///
    /// # Errors
    ///
    /// The failure of the last attempt (C8 to C13, C27, C30, C31, C82).
    pub async fn connect(&self, policy: &RetryPolicy, call: CallInfo) -> Result<Session, Failure> {
        let (result, _) = retry(policy, || self.attempt(None)).await;
        let (channel, peer) = result.map_err(|e| e.failure)?;
        // Only a job's read call is ever asked again, so only a job keeps the way back.
        let again = self.headers.has_token().then(|| Reconnect {
            link: self.clone(),
            policy: policy.clone(),
            peer,
        });
        Ok(Session::new(
            channel,
            call,
            self.target.server.display(),
            self.headers.clone(),
            again,
        ))
    }

    /// One attempt, with the pin's verdict if the pin check refused the server. `peer` is the
    /// address to use; without it the name is looked up.
    async fn attempt(
        &self,
        peer: Option<SocketAddr>,
    ) -> Result<(Channel, SocketAddr), ClientError> {
        connect_once_with(&self.target, Arc::clone(&self.tls), self.job, peer)
            .await
            .map_err(|e| match &self.pinned {
                Some(pinned) => refine(e, pinned, &self.target),
                None => e,
            })
    }
}

/// What a job needs to connect once more: the same link, so the same name, trust and token,
/// and the address that the first connection went to.
#[derive(Clone)]
struct Reconnect {
    link: Link,
    policy: RetryPolicy,
    peer: SocketAddr,
}

/// Replaces a connection failure with the pin's verdict when the pin check refused the
/// server. Such a failure is never retried.
fn refine(error: ClientError, pinned: &Pinned, target: &Target) -> ClientError {
    let Some(refusal) = pinned.handle.refusal() else {
        return error;
    };
    let addr = target.server.display();
    let failure = match refusal {
        PkiError::PinMismatch if pinned.job => messages::job_pin_mismatch(&pinned.shown),
        PkiError::PinMismatch => messages::pin_mismatch(&pinned.shown),
        PkiError::WrongServerName => {
            messages::wrong_server_name(&target.server.host, &[], &target.config_path)
        }
        PkiError::Expired | PkiError::NotYetValid | PkiError::CaExpired => {
            messages::server_certificate_not_valid_now(&addr)
        }
        _ => messages::tls_failed(
            &addr,
            "its certificate does not verify against the pinned CA",
        ),
    };
    ClientError {
        failure,
        retryable: false,
    }
}

/// Connects, with retries for failures to connect.
///
/// # Errors
///
/// The failure of the last attempt.
pub async fn connect(
    target: &Target,
    tls: &Arc<ClientConfig>,
    policy: &RetryPolicy,
) -> Result<Channel, Failure> {
    let (result, _) = retry(policy, || connect_once(target, Arc::clone(tls))).await;
    result.map_err(|e| e.failure)
}

/// One attempt: resolve, connect, handshake, wait for the server's first bytes, then gRPC
/// over the stream.
///
/// # Errors
///
/// A [`ClientError`] that says whether trying again could help.
pub async fn connect_once(target: &Target, tls: Arc<ClientConfig>) -> Result<Channel, ClientError> {
    connect_once_with(target, tls, false, None)
        .await
        .map(|(channel, _)| channel)
}

async fn connect_once_with(
    target: &Target,
    tls: Arc<ClientConfig>,
    job: bool,
    peer: Option<SocketAddr>,
) -> Result<(Channel, SocketAddr), ClientError> {
    let addr = target.server.display();
    let (tcp, peer) = tcp_connect(target, peer).await?;
    let mut stream = match timeout(
        CONNECT_TIMEOUT,
        TlsConnector::from(tls).connect(target.server.server_name(), tcp),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(classify_handshake(&e, target, job)),
        Err(_) => {
            return Err(ClientError::retry(messages::timeout(
                &addr,
                CONNECT_TIMEOUT.as_secs(),
            )));
        }
    };

    // In TLS 1.3 the client is done before the server has judged its certificate, and before
    // the server has a place for the connection.
    let (tcp, session) = stream.get_mut();
    match timeout(CONNECT_TIMEOUT, server_speaks(tcp, session)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) if is_closed(&e) => {
            return Err(ClientError::retry(messages::closed_before_answering(&addr)));
        }
        Ok(Err(e)) => return Err(classify_handshake(&e, target, job)),
        Err(_) => {
            return Err(ClientError::retry(messages::timeout(
                &addr,
                CONNECT_TIMEOUT.as_secs(),
            )));
        }
    }

    // The stream is ready: hand it to tonic, once.
    let slot = Arc::new(Mutex::new(Some(TokioIo::new(stream))));
    let lost = || ClientError::retry(messages::connection_lost(&addr));
    let endpoint = Endpoint::from_shared(format!("http://{addr}"))
        .map_err(|_| lost())?
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT);
    endpoint
        .connect_with_connector(service_fn(move |_uri: tonic::codegen::http::Uri| {
            let slot = Arc::clone(&slot);
            async move {
                slot.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .ok_or_else(|| io::Error::other("the connection was used up"))
            }
        }))
        .await
        .map(|channel| (channel, peer))
        .map_err(|_| lost())
}

/// Where the bytes of the server come from: the socket, or a test's own source.
trait Source {
    /// Waits until there may be something to read.
    async fn ready(&self) -> io::Result<()>;
    /// Reads without waiting: `WouldBlock` when nothing is there.
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize>;
}

impl Source for TcpStream {
    async fn ready(&self) -> io::Result<()> {
        self.readable().await
    }

    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        Self::try_read(self, buf)
    }
}

/// A synchronous view of a source that never blocks: `WouldBlock` when nothing is there.
struct NoWait<'a, S>(&'a S);

impl<S: Source> io::Read for NoWait<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.try_read(buf)
    }
}

/// Waits for the server's first bytes after the handshake. Nothing is sent before.
///
/// The server speaks first (HTTP/2 settings), as soon as the connection has a place. Until
/// then the handshake proves little: with TLS 1.3 the client finishes it before the server
/// checks the client's certificate, so a refusal arrives as an alert after `connect` has
/// returned, and a server without a free place closes the connection. A request written
/// before that would only be lost, and nobody could tell whether it was read.
///
/// Only application data counts: session tickets and other TLS messages say nothing about a
/// place. What is read here stays inside the TLS session for the request that follows.
///
/// # Errors
///
/// `UnexpectedEof` when the server closes first, the error of the socket, or the TLS error.
async fn server_speaks<S: Source>(source: &S, session: &mut ClientConnection) -> io::Result<()> {
    loop {
        // Reading a socket that always has more never yields by itself, and then no time limit
        // around this could end it. rustls accepts any number of session tickets.
        consume_budget().await;
        // First, for what came together with the end of the handshake.
        let state = session.process_new_packets().map_err(io::Error::other)?;
        if state.plaintext_bytes_to_read() > 0 {
            return Ok(());
        }
        if state.peer_has_closed() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        source.ready().await?;
        match session.read_tls(&mut NoWait(source)) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
}

/// Whether the other side ended the connection without a TLS error that says why.
fn is_closed(error: &io::Error) -> bool {
    rustls_cause(error).is_none()
        && matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
        )
}

/// Connects to `peer`, or to the first address of the target that answers. Returns the
/// address too.
async fn tcp_connect(
    target: &Target,
    peer: Option<SocketAddr>,
) -> Result<(TcpStream, SocketAddr), ClientError> {
    let host = target.server.host.as_str();
    let port = target.server.port;
    let addr = target.server.display();
    let work = async {
        let addrs: Vec<SocketAddr> = match peer {
            Some(peer) => vec![peer],
            None => lookup_host((host, port))
                .await
                .map_err(|_| {
                    ClientError::retry(messages::cannot_resolve(host, &target.config_path))
                })?
                .collect(),
        };
        if addrs.is_empty() {
            return Err(ClientError::retry(messages::cannot_resolve(
                host,
                &target.config_path,
            )));
        }
        let mut last = None;
        for candidate in addrs {
            match TcpStream::connect(candidate).await {
                Ok(stream) => {
                    // A failure to set it only costs a little latency.
                    let _ = stream.set_nodelay(true);
                    return Ok((stream, candidate));
                }
                Err(e) => last = Some(e),
            }
        }
        Err(classify_tcp(
            &last.unwrap_or_else(|| io::Error::other("no address")),
            &addr,
            &target.config_path,
        ))
    };
    match timeout(CONNECT_TIMEOUT, work).await {
        Ok(result) => result,
        Err(_) => Err(ClientError::retry(messages::timeout(
            &addr,
            CONNECT_TIMEOUT.as_secs(),
        ))),
    }
}

fn classify_tcp(error: &io::Error, addr: &str, config_path: &Path) -> ClientError {
    ClientError::retry(match error.kind() {
        io::ErrorKind::ConnectionRefused => messages::connection_refused(addr, config_path),
        io::ErrorKind::TimedOut => messages::timeout(addr, CONNECT_TIMEOUT.as_secs()),
        _ => messages::connection_lost(addr),
    })
}

/// Sorts a failed handshake into the messages of ADR 0019 (C8 to C13, C27, C30, C31).
fn classify_handshake(error: &io::Error, target: &Target, job: bool) -> ClientError {
    let addr = target.server.display();
    if let Some(tls) = rustls_cause(error) {
        return ClientError::fatal(classify_tls(tls, target, job));
    }
    match error.kind() {
        // Closed, reset or cut off during the handshake: the same as not connecting.
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => ClientError::retry(messages::connection_lost(&addr)),
        io::ErrorKind::TimedOut => {
            ClientError::retry(messages::timeout(&addr, CONNECT_TIMEOUT.as_secs()))
        }
        _ => ClientError::fatal(messages::tls_failed(&addr, "the handshake did not finish")),
    }
}

/// The TLS error somewhere in an error's chain of causes, if there is one.
fn rustls_cause<'a>(error: &'a (dyn StdError + 'static)) -> Option<&'a rustls::Error> {
    let mut current: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(e) = current {
        if let Some(tls) = e.downcast_ref::<rustls::Error>() {
            return Some(tls);
        }
        if let Some(io) = e.downcast_ref::<io::Error>()
            && let Some(inner) = io.get_ref()
            && let Some(tls) = inner.downcast_ref::<rustls::Error>()
        {
            return Some(tls);
        }
        current = e.source();
    }
    None
}

/// Whether a TLS alert from the server is about this machine's certificate.
const fn alert_is_about_our_certificate(alert: AlertDescription) -> bool {
    matches!(
        alert,
        AlertDescription::BadCertificate
            | AlertDescription::UnsupportedCertificate
            | AlertDescription::CertificateRevoked
            | AlertDescription::CertificateExpired
            | AlertDescription::CertificateUnknown
            | AlertDescription::UnknownCA
            | AlertDescription::AccessDenied
            | AlertDescription::CertificateRequired
    )
}

fn classify_tls(error: &rustls::Error, target: &Target, job: bool) -> Failure {
    let addr = target.server.display();
    match error {
        rustls::Error::InvalidCertificate(CertificateError::NotValidForName) => {
            messages::wrong_server_name(&target.server.host, &[], &target.config_path)
        }
        rustls::Error::InvalidCertificate(CertificateError::NotValidForNameContext {
            presented,
            ..
        }) => {
            let names: Vec<String> = presented.iter().map(|n| plain_name(n)).collect();
            messages::wrong_server_name(&target.server.host, &names, &target.config_path)
        }
        rustls::Error::InvalidCertificate(
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. },
        ) => messages::server_certificate_not_valid_now(&addr),
        rustls::Error::InvalidCertificate(_) => {
            messages::untrusted_server(&addr, &target.ca_path, &target.config_path)
        }
        // A job shows no certificate: an alert is not about "this machine's certificate".
        rustls::Error::AlertReceived(alert) if !job && alert_is_about_our_certificate(*alert) => {
            messages::certificate_refused(&format!("{alert:?}"))
        }
        other => messages::tls_failed(&addr, &describe(other)),
    }
}

/// A name from a certificate as plain text. rustls lists them as `DnsName("x")` or
/// `IpAddress(V4(1.2.3.4))`.
fn plain_name(listed: &str) -> String {
    if let Some(inner) = listed
        .strip_prefix("DnsName(\"")
        .and_then(|r| r.strip_suffix("\")"))
    {
        return inner.to_owned();
    }
    if let Some(inner) = listed
        .strip_prefix("IpAddress(")
        .and_then(|r| r.strip_suffix(')'))
    {
        let ip = inner
            .strip_prefix("V4(")
            .or_else(|| inner.strip_prefix("V6("))
            .and_then(|r| r.strip_suffix(')'))
            .unwrap_or(inner);
        return ip.to_owned();
    }
    listed.to_owned()
}

/// A short, fixed description of a TLS error: the variant, not its details.
fn describe(error: &rustls::Error) -> String {
    match error {
        rustls::Error::AlertReceived(a) => format!("the server sent the alert {a:?}"),
        rustls::Error::PeerIncompatible(_) => {
            "the server is not compatible with this client".to_owned()
        }
        rustls::Error::PeerMisbehaved(_) => "the server broke the protocol".to_owned(),
        rustls::Error::NoCertificatesPresented => "the server showed no certificate".to_owned(),
        _ => "the handshake did not finish".to_owned(),
    }
}

/// Adds the version headers to every request, and a job's token if there is one. Only
/// [`Link::job`] makes headers with a token.
#[derive(Clone, Default)]
pub struct Headers {
    /// The job's token as a header value, marked sensitive so that nothing shows or indexes
    /// it (HTTP/2 keeps it out of its compression table).
    token: Option<MetadataValue<Ascii>>,
}

impl std::fmt::Debug for Headers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Headers")
            .field("token", &self.token.as_ref().map(|_| "Sensitive"))
            .finish()
    }
}

impl Headers {
    /// The headers of a job. `None` if the token cannot be a header value, which the shape
    /// check of [`JobToken`] rules out.
    fn job(token: &JobToken) -> Option<Self> {
        let mut value = MetadataValue::<Ascii>::try_from(token.expose()).ok()?;
        value.set_sensitive(true);
        Some(Self { token: Some(value) })
    }

    /// Whether these headers carry a token.
    #[must_use]
    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }
}

impl Interceptor for Headers {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        let meta = request.metadata_mut();
        meta.insert(
            HEADER_CLIENT_VERSION,
            tonic::metadata::MetadataValue::from_static(env!("CARGO_PKG_VERSION")),
        );
        meta.insert(HEADER_API_REVISION, API_REVISION.into());
        if let Some(token) = &self.token {
            meta.insert(HEADER_ID_TOKEN, token.clone());
        }
        Ok(request)
    }
}

type Intercepted = InterceptedService<Channel, Headers>;

/// A connection that is ready for calls.
pub struct Session {
    /// `None` only while a job's read call waits to be asked again, and after it could not
    /// connect again.
    channel: Mutex<Option<Channel>>,
    call: CallInfo,
    addr: String,
    headers: Headers,
    issuer_retry: IssuerRetry,
    /// How to connect again; only a job has it.
    again: Option<Reconnect>,
}

/// The server's API revision in a response, checked against what this client needs (C24).
///
/// A response without the header is accepted: answers made before the layer ran (a
/// refused TLS connection) have none, and the check is for servers that are too old.
///
/// # Errors
///
/// C24 when the revision is lower than [`MIN_SERVER_API_REVISION`].
pub fn check_server_revision(meta: &MetadataMap) -> Result<(), Failure> {
    let revision = meta
        .get(HEADER_API_REVISION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u32>().ok());
    match revision {
        Some(r) if r < MIN_SERVER_API_REVISION => {
            Err(messages::server_too_old(r, MIN_SERVER_API_REVISION))
        }
        _ => Ok(()),
    }
}

/// The answer of `ListVariableNames`.
#[derive(Debug)]
pub struct NameList {
    /// The served names with their metadata.
    pub infos: Vec<VariableInfo>,
    /// Whether the server fills in `expires_at`. An older server leaves it false, and then
    /// a missing expiry means "not reported", not "none".
    pub reports_expiry: bool,
}

impl Session {
    /// A session over `channel`. `call` holds the facts that messages quote. Only a
    /// [`Link`] makes one, so every session went through a constructor's TLS setup.
    fn new(
        channel: Channel,
        call: CallInfo,
        addr: String,
        headers: Headers,
        again: Option<Reconnect>,
    ) -> Self {
        Self {
            channel: Mutex::new(Some(channel)),
            call,
            addr,
            headers,
            issuer_retry: IssuerRetry::default(),
            again,
        }
    }

    /// The same session with other timings for the retry after `issuer-unavailable`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_issuer_retry(mut self, issuer_retry: IssuerRetry) -> Self {
        self.issuer_retry = issuer_retry;
        self
    }

    /// One read call. With a job token, an answer `issuer-unavailable` is asked once more
    /// after a random pause, if the time left is longer than the pause.
    ///
    /// The retry goes over a new connection, because the server closes the old one soon after
    /// that answer: the old one is dropped before the pause, and the new one goes to the same
    /// address with the same checks of the server. Failures to connect are retried as always.
    /// The first try, the pause, the new connection and the retry together end within
    /// [`IssuerRetry::limit`].
    ///
    /// The answer of the retry, whatever it is, is the answer. If there is no new connection,
    /// the first answer stands, except after a failure that is never retried (the server did
    /// not pass the checks, or TLS failed in another way): that is what the person must hear
    /// about. Without a token, `call` runs once, as always.
    async fn read<T, F, Fut>(
        &self,
        info: &CallInfo,
        mut call: F,
    ) -> Result<tonic::Response<T>, Failure>
    where
        F: FnMut(Channel) -> Fut,
        Fut: Future<Output = Result<tonic::Response<T>, Status>>,
    {
        let channel = self.channel()?;
        let Some(again) = &self.again else {
            return call(channel).await.map_err(|s| self.fail(&s, info));
        };
        let deadline = Instant::now() + self.issuer_retry.limit;
        // The same code as the channel's own request timeout, so that `fail` gives the same
        // text ("no answer ... within 30 s"); it maps a timeout by the code alone.
        let timed_out = |_| Err(Status::deadline_exceeded("timeout"));
        let first = timeout_at(deadline, call(channel))
            .await
            .unwrap_or_else(timed_out);
        let status = match first {
            Err(status) if is_issuer_unavailable(&status) => status,
            answer => return answer.map_err(|s| self.fail(&s, info)),
        };
        let refused = self.fail(&status, info);
        let pause = self.issuer_retry.pause(random_u32());
        if deadline.saturating_duration_since(Instant::now()) <= pause {
            return Err(refused);
        }
        self.set_channel(None);
        sleep(pause).await;
        let connect = retry(&again.policy, || again.link.attempt(Some(again.peer)));
        let channel = match timeout_at(deadline, connect).await {
            Ok((Ok((channel, _)), _)) => channel,
            Ok((Err(e), _)) if !e.retryable => return Err(e.failure),
            Ok((Err(_), _)) | Err(_) => return Err(refused),
        };
        self.set_channel(Some(channel.clone()));
        timeout_at(deadline, call(channel))
            .await
            .unwrap_or_else(timed_out)
            .map_err(|s| self.fail(&s, info))
    }

    fn channel(&self) -> Result<Channel, Failure> {
        self.channel
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| messages::connection_lost(&self.addr))
    }

    fn set_channel(&self, channel: Option<Channel>) {
        *self.channel.lock().unwrap_or_else(PoisonError::into_inner) = channel;
    }

    fn variables(&self, channel: Channel) -> VariableServiceClient<Intercepted> {
        VariableServiceClient::with_interceptor(channel, self.headers.clone())
            .max_decoding_message_size(MAX_RESPONSE_BYTES)
    }

    fn identities(&self, channel: Channel) -> IdentityServiceClient<Intercepted> {
        IdentityServiceClient::with_interceptor(channel, self.headers.clone())
            .max_decoding_message_size(MAX_RESPONSE_BYTES)
    }

    fn enrollment(&self, channel: Channel) -> EnrollmentServiceClient<Intercepted> {
        EnrollmentServiceClient::with_interceptor(channel, self.headers.clone())
            .max_decoding_message_size(MAX_RESPONSE_BYTES)
    }

    /// `Enroll`: the token and the request for a certificate. The request is consumed,
    /// and its token is wiped when it is dropped.
    ///
    /// # Errors
    ///
    /// The failure to show, with its exit code.
    pub async fn enroll(&self, request: EnrollRequest) -> Result<EnrollResponse, Failure> {
        let call = CallInfo {
            kind: CallKind::Enroll,
            ..self.call.clone()
        };
        let response = self
            .enrollment(self.channel()?)
            .enroll(request)
            .await
            .map_err(|s| self.fail(&s, &call))?;
        check_server_revision(response.metadata())?;
        Ok(response.into_inner())
    }

    /// `Renew`: a request for a certificate for a new key.
    ///
    /// # Errors
    ///
    /// The failure to show, with its exit code.
    pub async fn renew(&self, csr: Vec<u8>) -> Result<RenewResponse, Failure> {
        let call = CallInfo {
            kind: CallKind::Renew,
            ..self.call.clone()
        };
        let response = self
            .identities(self.channel()?)
            .renew(RenewRequest { csr })
            .await
            .map_err(|s| self.fail(&s, &call))?;
        check_server_revision(response.metadata())?;
        Ok(response.into_inner())
    }

    /// `Unenroll`: the server revokes this machine's certificates.
    ///
    /// # Errors
    ///
    /// The failure to show, with its exit code.
    pub async fn unenroll(&self) -> Result<(), Failure> {
        let response = self
            .identities(self.channel()?)
            .unenroll(UnenrollRequest {})
            .await
            .map_err(|s| self.fail(&s, &self.call))?;
        check_server_revision(response.metadata())
    }

    /// The failure for a gRPC error, with what the response headers say about the server.
    fn fail(&self, status: &Status, call: &CallInfo) -> Failure {
        if let Err(too_old) = check_server_revision(status.metadata()) {
            return too_old;
        }
        let mut call = call.clone();
        call.server_version = status
            .metadata()
            .get(HEADER_SERVER_VERSION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        // The name of a job identity is the server's text: only a valid name is used.
        if matches!(call.signed_in, SignedIn::Job(_)) {
            call.job_identity = status
                .metadata()
                .get(HEADER_IDENTITY)
                .and_then(|v| v.to_str().ok())
                .filter(|name| seraf_core::IdentityName::new(name).is_ok())
                .map(str::to_owned);
        }
        if status.metadata().get(seraf_proto::HEADER_REASON).is_none()
            && let Some(transport) = transport_failure(status, &self.addr, &call)
        {
            return transport;
        }
        messages::from_status(status, &call)
    }

    /// `GetVariable`.
    ///
    /// # Errors
    ///
    /// The failure to show, with its exit code.
    pub async fn get_variable(
        &self,
        context: &RequestContext,
        name: &str,
        version: Option<u32>,
    ) -> Result<Variable, Failure> {
        let call = CallInfo {
            context: Some(context.words.clone()),
            name: Some(name.to_owned()),
            version,
            ..self.call.clone()
        };
        let request = GetVariableRequest {
            context: Some(context.wire.clone()),
            name: name.to_owned(),
            version,
        };
        let response = self
            .read(&call, |channel| {
                let mut client = self.variables(channel);
                let request = request.clone();
                async move { client.get_variable(request).await }
            })
            .await?;
        check_server_revision(response.metadata())?;
        response
            .into_inner()
            .variable
            .take()
            .ok_or_else(|| messages::unknown_reason(Code::Internal, "the answer holds no variable"))
    }

    /// `ListVariables`: the values of `names` (every visible name if empty), after scope
    /// precedence. A name that is not visible is left out of the answer, not an error.
    ///
    /// # Errors
    ///
    /// The failure to show, with its exit code.
    pub async fn list_variables(
        &self,
        context: &RequestContext,
        names: &[String],
        include_secured: bool,
    ) -> Result<Vec<Variable>, Failure> {
        let call = CallInfo {
            context: Some(context.words.clone()),
            ..self.call.clone()
        };
        let request = ListVariablesRequest {
            context: Some(context.wire.clone()),
            include_secured,
            names: names.to_vec(),
        };
        let response = self
            .read(&call, |channel| {
                let mut client = self.variables(channel);
                let request = request.clone();
                async move { client.list_variables(request).await }
            })
            .await?;
        check_server_revision(response.metadata())?;
        Ok(response.into_inner().variables)
    }

    /// `ListVariableNames`: names, scopes, versions, never values.
    ///
    /// # Errors
    ///
    /// The failure to show, with its exit code.
    pub async fn list_names(&self, context: &RequestContext) -> Result<NameList, Failure> {
        let call = CallInfo {
            context: Some(context.words.clone()),
            ..self.call.clone()
        };
        let request = ListVariableNamesRequest {
            context: Some(context.wire.clone()),
        };
        let response = self
            .read(&call, |channel| {
                let mut client = self.variables(channel);
                let request = request.clone();
                async move { client.list_variable_names(request).await }
            })
            .await?;
        check_server_revision(response.metadata())?;
        let answer = response.into_inner();
        Ok(NameList {
            infos: answer.variables,
            reports_expiry: answer.reports_expiry,
        })
    }

    /// `GetStatus`.
    ///
    /// # Errors
    ///
    /// The failure to show, with its exit code.
    pub async fn status(&self) -> Result<(GetStatusResponse, Option<String>), Failure> {
        let response = self
            .read(&self.call, |channel| {
                let mut client = self.identities(channel);
                async move { client.get_status(GetStatusRequest {}).await }
            })
            .await?;
        check_server_revision(response.metadata())?;
        let server_version = response
            .metadata()
            .get(HEADER_SERVER_VERSION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok((response.into_inner(), server_version))
    }
}

/// A gRPC error that came from the connection, not from the server's catalogue: an alert
/// about this machine's certificate (TLS 1.3 sends it after the client's handshake is
/// done), a broken connection or a timeout.
fn transport_failure(status: &Status, addr: &str, call: &CallInfo) -> Option<Failure> {
    let job = matches!(call.signed_in, SignedIn::Job(_));
    if let Some(tls) = rustls_cause(status) {
        return Some(match tls {
            rustls::Error::AlertReceived(alert)
                if !job && alert_is_about_our_certificate(*alert) =>
            {
                messages::certificate_refused(&format!("{alert:?}"))
            }
            _ => messages::connection_lost(addr),
        });
    }
    match status.code() {
        Code::DeadlineExceeded => Some(messages::timeout(addr, REQUEST_TIMEOUT.as_secs())),
        Code::Cancelled if status.message().to_ascii_lowercase().contains("timeout") => {
            Some(messages::timeout(addr, REQUEST_TIMEOUT.as_secs()))
        }
        Code::Unavailable | Code::Unknown | Code::Cancelled if status.source().is_some() => {
            Some(messages::connection_lost(addr))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::cipher::{MessageEncrypter, OutboundChunks, OutboundPlainMessage};
    use rustls::{ConnectionTrafficSecrets, ContentType, ProtocolVersion};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use rustls_pki_types::ServerName;
    use tonic::metadata::MetadataValue;

    use super::*;

    #[test]
    fn the_token_header_is_sensitive_and_never_in_debug_output() {
        let token = JobToken::parse("aaa.bbb.ccc").unwrap();
        let mut headers = Headers::job(&token).unwrap();
        assert!(headers.has_token());
        let request = headers.call(Request::new(())).unwrap();
        let value = request.metadata().get(HEADER_ID_TOKEN).unwrap();
        assert!(value.is_sensitive());
        assert!(value.to_str().unwrap() == "aaa.bbb.ccc");
        let shown = format!("{headers:?}");
        assert!(
            !shown.contains("aaa.bbb.ccc") && shown.contains("Sensitive"),
            "{shown}"
        );
        // Without a token the request has no such header: a certificate never has one.
        let plain = Headers::default().call(Request::new(())).unwrap();
        assert!(plain.metadata().get(HEADER_ID_TOKEN).is_none());
        assert!(!Headers::default().has_token());
    }

    fn name(host: &str) -> ServerName<'static> {
        ServerName::try_from(host.to_owned()).unwrap()
    }
    use crate::exit;

    fn target(server: &str) -> Target {
        Target {
            server: ServerAddr::parse(server).unwrap(),
            config_path: PathBuf::from("/c/client.toml"),
            ca_path: PathBuf::from("/c/ca.pem"),
        }
    }

    fn quick() -> RetryPolicy {
        RetryPolicy {
            delays: vec![Duration::ZERO, Duration::ZERO],
        }
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    // Test 65.
    #[test]
    fn connection_failures_are_retried_twice() {
        let attempts = AtomicUsize::new(0);
        let (result, made) = rt().block_on(retry(&quick(), || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>(ClientError::retry(Failure::new(4, "no"))) }
        }));
        assert!(result.is_err());
        assert!(made == 3 && attempts.load(Ordering::SeqCst) == 3);
    }

    #[test]
    fn nothing_else_is_retried() {
        let attempts = AtomicUsize::new(0);
        let (result, made) = rt().block_on(retry(&quick(), || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>(ClientError::fatal(Failure::new(1, "no"))) }
        }));
        assert!(result.is_err());
        assert!(made == 1 && attempts.load(Ordering::SeqCst) == 1);
        // No policy, no retry.
        let (_, made) = rt().block_on(retry(&RetryPolicy::none(), || async {
            Err::<(), _>(ClientError::retry(Failure::new(4, "no")))
        }));
        assert!(made == 1);
    }

    #[test]
    fn a_retry_that_works_stops() {
        let attempts = AtomicUsize::new(0);
        let (result, made) = rt().block_on(retry(&quick(), || {
            let n = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    Err(ClientError::retry(Failure::new(4, "no")))
                } else {
                    Ok(7)
                }
            }
        }));
        assert!(result.unwrap() == 7 && made == 2);
    }

    #[test]
    fn the_default_policy_is_one_second_then_two() {
        assert!(RetryPolicy::default().delays == [Duration::from_secs(1), Duration::from_secs(2)]);
    }

    #[test]
    fn the_pauses_are_taken() {
        let policy = RetryPolicy {
            delays: vec![Duration::from_millis(40), Duration::from_millis(40)],
        };
        let start = Instant::now();
        let _ = rt().block_on(retry(&policy, || async {
            Err::<(), _>(ClientError::retry(Failure::new(4, "no")))
        }));
        assert!(start.elapsed() >= Duration::from_millis(80));
    }

    // Test 62: every transport error has its code, and the retryable ones are the
    // failures to connect.
    #[test]
    fn handshake_errors_are_sorted() {
        let t = target("ci.example.org:8443");
        let io_kind = |k: io::ErrorKind| classify_handshake(&io::Error::from(k), &t, false);
        for k in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::TimedOut,
        ] {
            let e = io_kind(k);
            assert!(
                e.retryable,
                "a connection cut during the handshake is retried"
            );
            assert!(e.failure.code == exit::UNAVAILABLE);
        }
        let e = io_kind(io::ErrorKind::InvalidData);
        assert!(!e.retryable && e.failure.code == exit::ERROR);

        let tls = |e: rustls::Error| classify_handshake(&io::Error::other(e), &t, false);
        let cases = [
            (
                CertificateError::UnknownIssuer,
                1,
                "is not signed by a CA in /c/ca.pem",
            ),
            (CertificateError::BadSignature, 1, "is not signed by a CA"),
            (
                CertificateError::NotValidForName,
                1,
                "is not valid for `ci.example.org`",
            ),
            (CertificateError::Expired, 1, "expired or not yet valid"),
            (CertificateError::NotValidYet, 1, "expired or not yet valid"),
        ];
        for (cause, code, text) in cases {
            let e = tls(rustls::Error::InvalidCertificate(cause));
            assert!(!e.retryable, "a certificate problem is not retried");
            assert!(e.failure.code == code);
            assert!(e.failure.message.contains(text));
        }
        let e = tls(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForNameContext {
                expected: name("ci.example.org"),
                presented: vec![
                    "DnsName(\"a.example.org\")".into(),
                    "IpAddress(V4(10.0.0.1))".into(),
                ],
            },
        ));
        assert!(
            e.failure
                .message
                .contains("it lists a.example.org, 10.0.0.1")
        );

        // Alerts about this machine's certificate exit 3; other alerts exit 1.
        for alert in [
            AlertDescription::BadCertificate,
            AlertDescription::CertificateExpired,
            AlertDescription::UnknownCA,
            AlertDescription::CertificateRevoked,
            AlertDescription::AccessDenied,
            AlertDescription::CertificateRequired,
        ] {
            let e = tls(rustls::Error::AlertReceived(alert));
            assert!(e.failure.code == exit::DENIED && !e.retryable);
            assert!(
                e.failure
                    .message
                    .contains("refused this machine's certificate")
            );
        }
        let e = tls(rustls::Error::AlertReceived(
            AlertDescription::HandshakeFailure,
        ));
        assert!(e.failure.code == exit::ERROR && !e.failure.message.contains("refused this"));
    }

    #[test]
    fn tcp_errors_are_sorted() {
        let cfg = Path::new("/c/client.toml");
        let e = classify_tcp(
            &io::Error::from(io::ErrorKind::ConnectionRefused),
            "h:1",
            cfg,
        );
        assert!(e.retryable && e.failure.code == exit::UNAVAILABLE);
        assert!(e.failure.message.contains("connection refused"));
        let e = classify_tcp(&io::Error::from(io::ErrorKind::TimedOut), "h:1", cfg);
        assert!(e.retryable && e.failure.message.starts_with("no answer from h:1 within"));
        let e = classify_tcp(&io::Error::from(io::ErrorKind::HostUnreachable), "h:1", cfg);
        assert!(e.retryable && e.failure.code == exit::UNAVAILABLE);
    }

    #[test]
    fn a_name_that_does_not_resolve_is_c9() {
        // `.invalid` never resolves (RFC 6761).
        let t = target("nowhere.invalid:8443");
        let (result, made) = rt().block_on(retry(&quick(), || tcp_connect_for_test(&t)));
        let e = result.unwrap_err();
        assert!(made == 3);
        assert!(e.failure.code == exit::UNAVAILABLE);
        assert!(
            e.failure
                .message
                .starts_with("cannot resolve nowhere.invalid")
        );
    }

    async fn tcp_connect_for_test(t: &Target) -> Result<(), ClientError> {
        tcp_connect(t, None).await.map(|_| ())
    }

    #[test]
    fn a_refused_port_is_c8_and_is_tried_three_times() {
        // Bind, note the port, close: nothing listens there any more.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let t = target(&format!("127.0.0.1:{port}"));
        let (result, made) = rt().block_on(retry(&quick(), || tcp_connect_for_test(&t)));
        let e = result.unwrap_err();
        assert!(made == 3);
        assert!(e.failure.code == exit::UNAVAILABLE);
        assert!(e.failure.message.contains("connection refused"));
        assert!(e.failure.message.contains("serafd status"));
    }

    #[test]
    fn statuses_from_the_connection_are_told_apart() {
        let alert = Status::from_error(Box::new(io::Error::other(rustls::Error::AlertReceived(
            AlertDescription::UnknownCA,
        ))));
        let f = transport_failure(&alert, "h:1", &CallInfo::default()).unwrap();
        assert!(f.code == exit::DENIED && f.message.contains("UnknownCA"));

        let broken = Status::from_error(Box::new(io::Error::from(io::ErrorKind::BrokenPipe)));
        let f = transport_failure(&broken, "h:1", &CallInfo::default()).unwrap();
        assert!(f.code == exit::UNAVAILABLE && f.message.contains("connection to h:1 was lost"));

        let late = Status::deadline_exceeded("took too long");
        let f = transport_failure(&late, "h:1", &CallInfo::default()).unwrap();
        assert!(f.code == exit::UNAVAILABLE && f.message.contains("within 30 s"));

        // A plain answer from the server is not a transport problem.
        assert!(transport_failure(&Status::not_found("x"), "h:1", &CallInfo::default()).is_none());
        assert!(
            transport_failure(&Status::unavailable("sealed"), "h:1", &CallInfo::default())
                .is_none()
        );
    }

    #[test]
    fn an_old_server_is_refused() {
        let mut meta = MetadataMap::new();
        assert!(check_server_revision(&meta).is_ok());
        meta.insert(HEADER_API_REVISION, MetadataValue::from_static("1"));
        assert!(check_server_revision(&meta).is_ok());
        meta.insert(HEADER_API_REVISION, MetadataValue::from_static("0"));
        let f = check_server_revision(&meta).unwrap_err();
        assert!(f.code == exit::INCOMPATIBLE);
        assert!(f.message.contains("API revision 0"));
        meta.insert(HEADER_API_REVISION, MetadataValue::from_static("junk"));
        assert!(check_server_revision(&meta).is_ok());
    }

    #[test]
    fn the_interceptor_adds_both_headers() {
        let request = Headers::default().call(Request::new(())).unwrap();
        assert!(request.metadata().get(HEADER_API_REVISION).unwrap() == "1");
        assert!(
            request.metadata().get(HEADER_CLIENT_VERSION).unwrap() == env!("CARGO_PKG_VERSION")
        );
    }

    /// A verified server that sends session tickets without end: always ready, never any
    /// application data. (rustls itself ends a flood of empty records or of alerts, but not
    /// one of tickets.) It closes after `until`, so that a wait that ignores its time limit
    /// ends too, with another result.
    struct Tickets {
        sealer: Mutex<(Box<dyn MessageEncrypter>, u64)>,
        until: Instant,
    }

    /// `NewSessionTicket` (RFC 8446, 4.6.1): its type and length, a lifetime of an hour, the
    /// age offset 0, no nonce, a ticket of one byte, no extensions.
    const TICKET: [u8; 18] = [
        4, 0, 0, 14, 0, 0, 0x0e, 0x10, 0, 0, 0, 0, 0, 0, 1, 0xaa, 0, 0,
    ];

    impl Source for Tickets {
        fn ready(&self) -> impl Future<Output = io::Result<()>> {
            std::future::ready(Ok(()))
        }

        fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
            if Instant::now() >= self.until {
                return Ok(0);
            }
            let mut state = self.sealer.lock().unwrap();
            let (sealer, sequence) = &mut *state;
            let ticket = OutboundPlainMessage {
                typ: ContentType::Handshake,
                version: ProtocolVersion::TLSv1_3,
                payload: OutboundChunks::Single(&TICKET),
            };
            let record = sealer.encrypt(ticket, *sequence).unwrap().encode();
            *sequence += 1;
            buf[..record.len()].copy_from_slice(&record);
            Ok(record.len())
        }
    }

    /// A finished handshake in memory: the client's side, and the keys of the server's side.
    fn handshake() -> (ClientConnection, Box<dyn MessageEncrypter>, u64) {
        let ca = crate::testing::mock_serafd::new_ca();
        let host = name("127.0.0.1");
        let creds = ca
            .issue_server(
                seraf_pki::ServerRole::Grpc,
                std::slice::from_ref(&host),
                rustls_pki_types::UnixTime::now(),
            )
            .unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(creds.chain.clone(), creds.private_key())
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.enable_secret_extraction = true;
        // The sealer counts records from the first one, so none may be sent before.
        config.send_tls13_tickets = 0;
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let (config, _) = tls::job_config(Trust::Pin(ca.certificate().pin())).unwrap();
        let mut client = ClientConnection::new(config, host).unwrap();
        while client.is_handshaking() || client.wants_write() || server.wants_write() {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            let mut unread = wire.as_slice();
            while !unread.is_empty() {
                server.read_tls(&mut unread).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            let mut unread = wire.as_slice();
            while !unread.is_empty() {
                client.read_tls(&mut unread).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        let suite = server.negotiated_cipher_suite().unwrap().tls13().unwrap();
        let (sequence, secrets) = server.dangerous_extract_secrets().unwrap().tx;
        let (ConnectionTrafficSecrets::Aes128Gcm { key, iv }
        | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
        | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }) = secrets
        else {
            panic!("a cipher suite this test does not know");
        };
        (client, suite.aead_alg.encrypter(key, iv), sequence)
    }

    #[test]
    fn a_server_that_never_stops_sending_tickets_does_not_outlast_the_time_limit() {
        let (mut client, sealer, sequence) = handshake();
        rt().block_on(async {
            let start = Instant::now();
            let source = Tickets {
                sealer: Mutex::new((sealer, sequence)),
                until: start + Duration::from_secs(5),
            };
            let limit = Duration::from_millis(100);
            let result = timeout(limit, server_speaks(&source, &mut client)).await;
            let took = start.elapsed();
            let read = source.sealer.lock().unwrap().1 - sequence;
            assert!(
                result.is_err(),
                "ended by itself: {result:?} after {took:?}"
            );
            assert!(
                took >= limit && took < Duration::from_secs(4),
                "took {took:?}"
            );
            assert!(read > 100, "only {read} tickets were read");
        });
    }

    #[test]
    fn the_pause_after_issuer_unavailable_is_between_one_and_a_half_and_two_and_a_half_seconds() {
        let timings = IssuerRetry::default();
        assert!(timings.limit == REQUEST_TIMEOUT);
        assert!(timings.pause(None) == Duration::from_secs(2));
        assert!(timings.pause(Some(0)) == Duration::from_millis(1500));
        assert!(timings.pause(Some(1000)) == Duration::from_millis(2500));
        assert!(timings.pause(Some(1001)) == Duration::from_millis(1500));
        proptest::proptest!(|(random: u32)| {
            let pause = timings.pause(Some(random));
            proptest::prop_assert!(pause >= Duration::from_millis(1500));
            proptest::prop_assert!(pause <= Duration::from_millis(2500));
        });
        // The random number comes from the TLS provider.
        assert!(random_u32().is_some());
    }

    #[test]
    fn only_the_reason_issuer_unavailable_counts() {
        let with = |reason: &str| {
            let mut status = Status::unavailable("x");
            status
                .metadata_mut()
                .insert(seraf_proto::HEADER_REASON, reason.parse().unwrap());
            status
        };
        assert!(is_issuer_unavailable(&with("issuer-unavailable")));
        assert!(!is_issuer_unavailable(&with("sealed")));
        assert!(!is_issuer_unavailable(&with("Issuer-Unavailable")));
        assert!(!is_issuer_unavailable(&Status::unavailable(
            "issuer-unavailable"
        )));
    }
}
