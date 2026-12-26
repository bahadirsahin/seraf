//! A mock `serafd` for the tests of `seraf`: the gRPC services of the runner API behind
//! rustls, in this process, with a certificate from a test CA.
//!
//! It answers as scripted ([`Answer`]) and records what it was sent ([`Seen`]): the headers
//! (the job token among them), whether the client showed a certificate, and the context. A
//! connection whose TLS handshake fails is counted and never gets as far as a request, so a
//! test can show that nothing was sent to a server that was refused.
//!
//! The file uses only public items of the crate's dependencies, so that
//! `tests/job_token.rs` includes it with `#[path]` for the tests that start the real binary.
//! No network beyond loopback, and no real secret: tokens in tests are made up.

#![allow(
    dead_code,
    clippy::field_reassign_with_default,
    clippy::assigning_clones,
    clippy::single_match_else,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::too_many_lines
)]

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::RootCertStore;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::server::WebPkiClientVerifier;
use rustls::version::TLS13;
use rustls_pki_types::{ServerName, UnixTime};
use seraf_core::{IdentityId, IdentityKind, IdentityName};
use seraf_pki::{
    Ca, CaPin, ClientCertRequest, ClientKey, ServerRole, VerifiedCsr, certificates_to_pem,
};
use seraf_proto::v1::identity_service_server::{IdentityService, IdentityServiceServer};
use seraf_proto::v1::variable_service_server::{VariableService, VariableServiceServer};
use seraf_proto::v1::{
    Context as WireContext, GetStatusRequest, GetStatusResponse, GetVariableRequest,
    GetVariableResponse, Identity, IdentityKind as WireKind, JobTokenStatus,
    ListVariableNamesRequest, ListVariableNamesResponse, ListVariablesRequest,
    ListVariablesResponse, RenewRequest, RenewResponse, UnenrollRequest, UnenrollResponse,
    Variable, VariableInfo,
};
use seraf_proto::{
    HEADER_API_REVISION, HEADER_ID_TOKEN, HEADER_IDENTITY, HEADER_REASON, HEADER_RETRY_AFTER,
    HEADER_SERVER_VERSION, Reason,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tonic::{Code, Request, Response, Status};

/// The address the mock listens on.
pub const HOST: &str = "127.0.0.1";

/// What the mock does with a request.
#[derive(Clone, Debug)]
pub enum Answer {
    /// Success: the variables below, and for `GetStatus` the status below.
    Ok,
    /// An error, as the real server sends it.
    Fail(Fail),
}

/// What the mock does with a connection after the handshake, before it sends anything of its
/// own (rustls has sent its session tickets by then, as in `serafd`).
#[derive(Clone, Copy, Debug)]
pub enum Place {
    /// Waits this long, as for a free place, then serves the connection.
    After(Duration),
    /// Waits this long, then closes the connection.
    Never(Duration),
}

/// An error answer.
#[derive(Clone, Debug)]
pub struct Fail {
    /// The gRPC code.
    pub code: Code,
    /// The `seraf-reason` trailer, if any.
    pub reason: Option<String>,
    /// The message.
    pub message: String,
    /// The `seraf-identity` trailer, if any.
    pub identity: Option<String>,
    /// The `seraf-retry-after` trailer, if any.
    pub retry_after: Option<String>,
}

impl Fail {
    /// The usual code for `reason`, with its reason trailer and a message.
    pub fn reason(reason: Reason) -> Self {
        let code = match reason {
            Reason::BadToken | Reason::TokenExpired | Reason::NoCertificate => {
                Code::Unauthenticated
            }
            Reason::NoTrust | Reason::ContextMismatch | Reason::ContextDenied => {
                Code::PermissionDenied
            }
            Reason::IssuerUnavailable | Reason::Sealed => Code::Unavailable,
            Reason::TwoCredentials | Reason::BadRequest => Code::InvalidArgument,
            Reason::TooManyRequests => Code::ResourceExhausted,
            Reason::NotFound => Code::NotFound,
            _ => Code::Internal,
        };
        Self {
            code,
            reason: Some(reason.as_str().to_owned()),
            message: format!("fixture message for {}", reason.as_str()),
            identity: None,
            retry_after: None,
        }
    }

    /// With a `seraf-identity` trailer.
    pub fn with_identity(mut self, name: &str) -> Self {
        self.identity = Some(name.to_owned());
        self
    }
}

/// One request as the mock saw it.
#[derive(Clone, Debug)]
pub struct Seen {
    /// The method, e.g. `ListVariables`.
    pub method: &'static str,
    /// The value of the `seraf-id-token` header, if there was one.
    pub token: Option<String>,
    /// Whether the client showed a certificate in the TLS handshake.
    pub client_cert: bool,
    /// The context of the request, if the method has one.
    pub context: Option<WireContext>,
    /// The names of all headers, lower case, sorted.
    pub header_names: Vec<String>,
    /// The version header `seraf` sent.
    pub client_version: Option<String>,
}

#[derive(Default)]
struct State {
    seen: Mutex<Vec<Seen>>,
    answer: Mutex<Option<Answer>>,
    /// Answers for the next requests, one each, before `answer` applies again.
    next: Mutex<VecDeque<Answer>>,
    /// How long each request waits before it is answered.
    delay: Mutex<Duration>,
    status: Mutex<Option<GetStatusResponse>>,
    variables: Mutex<Vec<(String, String)>>,
    /// File variables: the name and the stored base64 text.
    files: Mutex<Vec<(String, String)>>,
    /// What happens to the next connections, one each; then they are served at once.
    places: Mutex<VecDeque<Place>>,
    /// Another certificate for the connections from now on.
    config: Mutex<Option<Arc<ServerConfig>>>,
    /// Connections on which the client sent something before the mock did.
    early: AtomicUsize,
    /// Connections that are open now.
    open: AtomicUsize,
    /// For each connection, in order: how many others were open when its handshake ended.
    open_before: Mutex<Vec<usize>>,
    /// TCP connections, also those whose handshake failed.
    connections: AtomicUsize,
    /// Handshakes that succeeded.
    handshakes: AtomicUsize,
}

/// The mock server.
pub struct Mock {
    /// Where it listens.
    pub addr: SocketAddr,
    /// The CA of the server's certificate (and of the client certificates it accepts).
    pub ca: Arc<Ca>,
    /// What the server shows: the certificate, then the CA.
    pub chain: Vec<rustls_pki_types::CertificateDer<'static>>,
    state: Arc<State>,
    stop: Option<oneshot::Sender<()>>,
}

impl Mock {
    /// A server with a fresh CA, certified for `127.0.0.1`.
    pub fn start() -> Self {
        Self::start_with(Arc::new(new_ca()), &[HOST])
    }

    /// A server whose certificate comes from `ca` and names `names`.
    pub fn start_with(ca: Arc<Ca>, names: &[&str]) -> Self {
        let (config, chain) = server_config(&ca, names);
        let listener = std::net::TcpListener::bind((HOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(State {
            variables: Mutex::new(vec![
                ("DB_PASSWORD".to_owned(), "fixture-db-value".to_owned()),
                ("API_URL".to_owned(), "https://api.example.org".to_owned()),
            ]),
            ..State::default()
        });
        let (stop, stopped) = oneshot::channel();
        let serve_state = Arc::clone(&state);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(listener).unwrap();
                let (tx, rx) = mpsc::channel::<io::Result<Conn>>(16);

                let accept_state = Arc::clone(&serve_state);
                tokio::spawn(async move {
                    while let Ok((tcp, _)) = listener.accept().await {
                        accept_state.connections.fetch_add(1, Ordering::SeqCst);
                        let now = accept_state
                            .config
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone();
                        let acceptor =
                            TlsAcceptor::from(now.unwrap_or_else(|| Arc::clone(&config)));
                        let (tx, st) = (tx.clone(), Arc::clone(&accept_state));
                        tokio::spawn(async move {
                            // A refused handshake ends here: no request can follow.
                            let Ok(mut tls) = acceptor.accept(tcp).await else {
                                return;
                            };
                            st.handshakes.fetch_add(1, Ordering::SeqCst);
                            let open = Open::new(&st);
                            let place = st
                                .places
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .pop_front();
                            if let Some(Place::After(wait) | Place::Never(wait)) = place {
                                let byte = timeout(wait, tls.read_u8()).await;
                                if matches!(byte, Ok(Ok(_))) {
                                    st.early.fetch_add(1, Ordering::SeqCst);
                                }
                                if byte.is_ok() || matches!(place, Some(Place::Never(_))) {
                                    return;
                                }
                            }
                            let client_cert = tls.get_ref().1.peer_certificates().is_some();
                            let _ = tx
                                .send(Ok(Conn {
                                    io: tls,
                                    info: PeerInfo { client_cert },
                                    _open: open,
                                }))
                                .await;
                        });
                    }
                });
                let serve = Server::builder()
                    .add_service(VariableServiceServer::new(Variables(Arc::clone(
                        &serve_state,
                    ))))
                    .add_service(IdentityServiceServer::new(Identities(Arc::clone(
                        &serve_state,
                    ))))
                    .serve_with_incoming(Incoming(rx));
                tokio::select! {
                    _ = serve => {}
                    _ = stopped => {}
                }
            });
        });
        Self {
            addr,
            ca,
            chain,
            state,
            stop: Some(stop),
        }
    }

    /// `HOST:port`, as `SERAF_SERVER` is written.
    pub fn server(&self) -> String {
        format!("{HOST}:{}", self.addr.port())
    }

    /// The pin of the server's CA, as `SERAF_CA_PIN` is written.
    pub fn pin(&self) -> String {
        self.ca.certificate().pin().to_string()
    }

    /// The pin as a value.
    pub fn ca_pin(&self) -> CaPin {
        self.ca.certificate().pin()
    }

    /// The CA certificate as PEM, for `ca.pem`.
    pub fn ca_pem(&self) -> String {
        certificates_to_pem(&[self.ca.certificate().der().clone()])
    }

    /// What every request gets from now on.
    pub fn answer(&self, answer: Answer) {
        *self
            .state
            .answer
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(answer);
    }

    /// The next requests get these answers, one each, in this order; then `answer` again.
    pub fn answer_next(&self, answers: &[Answer]) {
        self.state
            .next
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(answers.iter().cloned());
    }

    /// Every request waits this long before it is answered.
    pub fn delay(&self, delay: Duration) {
        *self
            .state
            .delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = delay;
    }

    /// What happens to the next connections after the handshake, one each, in this order.
    pub fn next_places(&self, places: &[Place]) {
        self.state
            .places
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(places);
    }

    /// Shows a certificate from `ca` for `names` on every connection from now on.
    pub fn present(&self, ca: &Ca, names: &[&str]) {
        *self
            .state
            .config
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(server_config(ca, names).0);
    }

    /// Connections on which the client sent something while it had no place.
    pub fn early(&self) -> usize {
        self.state.early.load(Ordering::SeqCst)
    }

    /// For each finished handshake, in order: how many other connections were open.
    pub fn open_before(&self) -> Vec<usize> {
        self.state
            .open_before
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every request fails with `fail`.
    pub fn fail(&self, fail: Fail) {
        self.answer(Answer::Fail(fail));
    }

    /// The variables that `GetVariable` and `ListVariables` give.
    pub fn set_variables(&self, variables: &[(&str, &str)]) {
        *self
            .state
            .variables
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = variables
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
    }

    /// A File variable: `base64` is its stored text. `seraf run` then keeps a parent process.
    pub fn set_file_variable(&self, name: &str, base64: &str) {
        self.state
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((name.to_owned(), base64.to_owned()));
    }

    /// What `GetStatus` gives, for a caller with a job token.
    pub fn set_job_status(&self, repository: &str, environment: &str, valid_until: i64) {
        *self
            .state
            .status
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(GetStatusResponse {
            identity: Some(Identity {
                id: "3f2a0b9e-5c6a-4d8e-9a51-7a3c2f1e4b6d".to_owned(),
                kind: WireKind::Job as i32,
                name: "web-deploy".to_owned(),
                enrolled_at: 0,
                expires_at: None,
            }),
            rules: vec!["repository web-app".to_owned()],
            server_version: "0.6.0".to_owned(),
            api_revision: 1,
            job_token: Some(JobTokenStatus {
                issuer: "github".to_owned(),
                valid_until,
                repository: repository.to_owned(),
                environment: environment.to_owned(),
            }),
            ..GetStatusResponse::default()
        });
    }

    /// Every request seen so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.state
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The number of requests seen.
    pub fn requests(&self) -> usize {
        self.seen().len()
    }

    /// TCP connections made, also those whose handshake failed.
    pub fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    /// TLS handshakes that succeeded.
    pub fn handshakes(&self) -> usize {
        self.state.handshakes.load(Ordering::SeqCst)
    }

    /// Writes `client.toml`, `ca.pem` and `credentials.pem` (0600) of an enrolled machine
    /// into `dir`, the certificate issued at `issued_at` (Unix seconds).
    pub fn write_machine_dir(&self, dir: &std::path::Path, issued_at: u64) {
        use std::os::unix::fs::PermissionsExt as _;
        let key = ClientKey::generate().unwrap();
        let csr = VerifiedCsr::from_der(&key.csr_der().unwrap()).unwrap();
        let name = IdentityName::new("runner-1").unwrap();
        let issued = self
            .ca
            .issue_client(
                &ClientCertRequest {
                    csr: &csr,
                    identity: IdentityId::generate().unwrap(),
                    kind: IdentityKind::Runner,
                    name: &name,
                    not_after_cap: None,
                },
                UnixTime::since_unix_epoch(Duration::from_secs(issued_at)),
            )
            .unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(
            dir.join("client.toml"),
            format!("server = \"{}\"\n", self.server()),
        )
        .unwrap();
        std::fs::write(dir.join("ca.pem"), self.ca_pem()).unwrap();
        // Set, not left to the umask: another test in this process may have changed it.
        for name in ["client.toml", "ca.pem"] {
            let mode = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(dir.join(name), mode).unwrap();
        }
        let creds = dir.join("credentials.pem");
        std::fs::write(
            &creds,
            format!(
                "{}{}",
                key.to_pkcs8_pem().as_str(),
                certificates_to_pem(&[issued.der])
            ),
        )
        .unwrap();
        std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// A fresh CA, valid now.
pub fn new_ca() -> Ca {
    Ca::generate(UnixTime::now()).unwrap()
}

/// The time now, Unix seconds.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---- the connection ----

#[derive(Clone)]
struct PeerInfo {
    client_cert: bool,
}

struct Conn {
    io: tokio_rustls::server::TlsStream<TcpStream>,
    info: PeerInfo,
    _open: Open,
}

/// Counts a connection as open for as long as it lives.
struct Open(Arc<State>);

impl Open {
    fn new(state: &Arc<State>) -> Self {
        let before = state.open.fetch_add(1, Ordering::SeqCst);
        state
            .open_before
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(before);
        Self(Arc::clone(state))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The TLS setup with a certificate from `ca` for `names`, and the chain it shows.
fn server_config(
    ca: &Ca,
    names: &[&str],
) -> (
    Arc<ServerConfig>,
    Vec<rustls_pki_types::CertificateDer<'static>>,
) {
    let names: Vec<ServerName<'static>> = names
        .iter()
        .map(|n| ServerName::try_from((*n).to_owned()).unwrap())
        .collect();
    let creds = ca
        .issue_server(ServerRole::Grpc, &names, UnixTime::now())
        .unwrap();
    let chain = creds.chain.clone();
    let mut roots = RootCertStore::empty();
    roots.add(ca.certificate().der().clone()).unwrap();
    let provider = Arc::new(default_provider());
    // A client certificate is optional: jobs show none, machines show one.
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .allow_unauthenticated()
            .build()
            .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(creds.chain.clone(), creds.private_key())
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    (Arc::new(config), chain)
}

impl Connected for Conn {
    type ConnectInfo = PeerInfo;

    fn connect_info(&self) -> PeerInfo {
        self.info.clone()
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct Incoming(mpsc::Receiver<io::Result<Conn>>);

impl tonic::codegen::tokio_stream::Stream for Incoming {
    type Item = io::Result<Conn>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

// ---- the services ----

/// Records the request and decides: `Ok(())` to answer with success.
fn begin<T>(
    state: &State,
    method: &'static str,
    request: &Request<T>,
    context: Option<&WireContext>,
) -> Result<(), Status> {
    let meta = request.metadata();
    let mut header_names: Vec<String> = meta
        .keys()
        .map(|k| match k {
            tonic::metadata::KeyRef::Ascii(k) => k.as_str().to_owned(),
            tonic::metadata::KeyRef::Binary(k) => k.as_str().to_owned(),
        })
        .collect();
    header_names.sort();
    let client_cert = request
        .extensions()
        .get::<PeerInfo>()
        .is_some_and(|p| p.client_cert);
    state
        .seen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(Seen {
            method,
            token: meta
                .get(HEADER_ID_TOKEN)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            client_cert,
            context: context.cloned(),
            header_names,
            client_version: meta
                .get(seraf_proto::HEADER_CLIENT_VERSION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
        });
    let next = state
        .next
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop_front();
    let answer = next.or_else(|| {
        state
            .answer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    });
    match answer {
        Some(Answer::Fail(fail)) => {
            let mut status = Status::new(fail.code, fail.message);
            let meta = status.metadata_mut();
            if let Some(reason) = fail.reason {
                meta.insert(HEADER_REASON, reason.parse().unwrap());
            }
            if let Some(identity) = fail.identity {
                meta.insert(HEADER_IDENTITY, identity.parse().unwrap());
            }
            if let Some(wait) = fail.retry_after {
                meta.insert(HEADER_RETRY_AFTER, wait.parse().unwrap());
            }
            meta.insert(HEADER_API_REVISION, "1".parse().unwrap());
            Err(status)
        }
        _ => Ok(()),
    }
}

/// Waits as long as [`Mock::delay`] says.
async fn stall(state: &State) {
    let delay = *state.delay.lock().unwrap_or_else(PoisonError::into_inner);
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

/// A success response with the headers the real server adds.
fn respond<T>(message: T) -> Response<T> {
    let mut response = Response::new(message);
    response
        .metadata_mut()
        .insert(HEADER_API_REVISION, "1".parse().unwrap());
    response
        .metadata_mut()
        .insert(HEADER_SERVER_VERSION, "0.6.0".parse().unwrap());
    response
}

fn variable(name: &str, value: &str) -> Variable {
    // `Variable` wipes its value when dropped, so it cannot be built with `..Default`.
    let mut variable = Variable::default();
    variable.name = name.to_owned();
    variable.value = value.to_owned();
    variable.secured = true;
    variable.scope = seraf_proto::v1::Scope::Global as i32;
    variable.version = 1;
    variable.format = seraf_proto::v1::ValueFormat::Text as i32;
    variable
}

struct Variables(Arc<State>);

#[tonic::async_trait]
impl VariableService for Variables {
    async fn get_variable(
        &self,
        request: Request<GetVariableRequest>,
    ) -> Result<Response<GetVariableResponse>, Status> {
        let context = request.get_ref().context.clone();
        let decided = begin(&self.0, "GetVariable", &request, context.as_ref());
        stall(&self.0).await;
        decided?;
        let name = request.into_inner().name;
        let found = self
            .0
            .variables
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(n, v)| variable(n, v));
        match found {
            Some(v) => Ok(respond(GetVariableResponse { variable: Some(v) })),
            None => {
                let mut status = Status::not_found("no such variable");
                status
                    .metadata_mut()
                    .insert(HEADER_REASON, "not-found".parse().unwrap());
                Err(status)
            }
        }
    }

    async fn list_variables(
        &self,
        request: Request<ListVariablesRequest>,
    ) -> Result<Response<ListVariablesResponse>, Status> {
        let context = request.get_ref().context.clone();
        let decided = begin(&self.0, "ListVariables", &request, context.as_ref());
        stall(&self.0).await;
        decided?;
        let wanted = request.into_inner().names;
        let mut variables: Vec<Variable> = self
            .0
            .variables
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(n, _)| wanted.is_empty() || wanted.contains(n))
            .map(|(n, v)| variable(n, v))
            .collect();
        for (name, base64) in self
            .0
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            if wanted.is_empty() || wanted.contains(name) {
                let mut file = variable(name, base64);
                file.format = seraf_proto::v1::ValueFormat::File as i32;
                file.file_name = Some("fixture.bin".to_owned());
                variables.push(file);
            }
        }
        Ok(respond(ListVariablesResponse { variables }))
    }

    async fn list_variable_names(
        &self,
        request: Request<ListVariableNamesRequest>,
    ) -> Result<Response<ListVariableNamesResponse>, Status> {
        let context = request.get_ref().context.clone();
        let decided = begin(&self.0, "ListVariableNames", &request, context.as_ref());
        stall(&self.0).await;
        decided?;
        let variables = self
            .0
            .variables
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(n, _)| VariableInfo {
                name: n.clone(),
                secured: true,
                scope: seraf_proto::v1::Scope::Global as i32,
                version: 1,
                format: seraf_proto::v1::ValueFormat::Text as i32,
                ..VariableInfo::default()
            })
            .collect();
        Ok(respond(ListVariableNamesResponse {
            variables,
            reports_expiry: true,
        }))
    }
}

struct Identities(Arc<State>);

#[tonic::async_trait]
impl IdentityService for Identities {
    async fn renew(
        &self,
        request: Request<RenewRequest>,
    ) -> Result<Response<RenewResponse>, Status> {
        let decided = begin(&self.0, "Renew", &request, None);
        stall(&self.0).await;
        decided?;
        Err(Status::unimplemented("the mock does not renew"))
    }

    async fn get_status(
        &self,
        request: Request<GetStatusRequest>,
    ) -> Result<Response<GetStatusResponse>, Status> {
        let decided = begin(&self.0, "GetStatus", &request, None);
        stall(&self.0).await;
        decided?;
        let status = self
            .0
            .status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| GetStatusResponse {
                identity: Some(Identity {
                    id: "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d".to_owned(),
                    kind: WireKind::Runner as i32,
                    name: "runner-1".to_owned(),
                    enrolled_at: 0,
                    expires_at: None,
                }),
                rules: vec!["global".to_owned()],
                server_version: "0.6.0".to_owned(),
                api_revision: 1,
                ..GetStatusResponse::default()
            });
        Ok(respond(status))
    }

    async fn unenroll(
        &self,
        request: Request<UnenrollRequest>,
    ) -> Result<Response<UnenrollResponse>, Status> {
        let decided = begin(&self.0, "Unenroll", &request, None);
        stall(&self.0).await;
        decided?;
        Ok(respond(UnenrollResponse {}))
    }
}
