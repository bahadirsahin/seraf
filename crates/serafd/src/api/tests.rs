//! Tests 41 to 53 of the runner API: real TLS clients (rustls with keys and certificates
//! from `seraf-pki`) against the real listener, over loopback.
//!
//! Assertions never print a value, a token or a response: they compare with `==` and
//! use fixed messages.

// `assert_eq!` would print both sides on failure, and these tests deal with values and
// messages: they compare with `assert!(a == b)` and fixed texts.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::manual_assert_eq,
    clippy::many_single_char_names,
    clippy::unused_self,
    clippy::unnecessary_wraps
)]

use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P521_SHA512_ASN1_SIGNING,
    EcdsaKeyPair, EcdsaSigningAlgorithm,
};
use hyper_util::rt::TokioIo;
use rcgen::{
    CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ECDSA_P521_SHA512,
    PKCS_ED25519, PKCS_RSA_SHA256, SanType,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, NamedGroup, RootCertStore, SignatureAlgorithm,
    SignatureScheme,
    version::{TLS12, TLS13},
};
use rustls_pki_types::{ServerName, UnixTime};
use seraf_core::{
    Context, EnvironmentName, IdentityId, IdentityKind, IdentityName, RepositorySlug, SecretValue,
    VariableName,
};
use seraf_pki::{Ca, CaCertificate, ClientCertRequest, EnrollmentToken, TokenMacKey, VerifiedCsr};
use seraf_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use seraf_proto::v1::identity_service_client::IdentityServiceClient;
use seraf_proto::v1::variable_service_client::VariableServiceClient;
use seraf_proto::v1::{
    CertificateState, Context as WireContext, EnrollRequest, GetStatusRequest, GetVariableRequest,
    ListVariableNamesRequest, ListVariablesRequest, RenewRequest, UnenrollRequest,
};
use seraf_proto::{
    API_REVISION, ENROLL_PATH, HEADER_API_REVISION, HEADER_REASON, HEADER_SERVER_VERSION, Reason,
};
use seraf_store::{
    AccessStatus, KdfParams, NewCertificate, Passphrase, Pattern, RecoveryKey, Rule, SealState,
    Store, Target,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::codegen::http::Uri;
use tonic::service::Interceptor;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status};
use tower::service_fn;
use tracing_subscriber::fmt::MakeWriter;

use super::errors::ApiError;
use super::pki;
use super::{ApiConfig, ApiControl, RunnerApi, start};
use crate::ca;
use crate::control::records::{Listener, ListenerReason};

const PW: &[u8] = b"a long enough test passphrase";
const DAY: u64 = 86_400;

// ---------------------------------------------------------------------------
// Captured log
// ---------------------------------------------------------------------------

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static LOG_ONCE: Once = Once::new();

struct LogWriter;

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogWriter {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> LogWriter {
        LogWriter
    }
}

/// Every thread logs into one buffer, so the API's threads are captured too.
fn capture_logs() {
    LOG_ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(LogWriter)
                .finish(),
        );
    });
}

fn log_text() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned()
}

// ---------------------------------------------------------------------------
// The server under test
// ---------------------------------------------------------------------------

struct Fixture {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    /// Dropped last: it stops the API's thread.
    _api: RunnerApi,
    control: ApiControl,
    /// Seconds the injected clock runs ahead of the real one.
    skew: Arc<AtomicU64>,
    ca_der: Vec<u8>,
    tokens: AtomicUsize,
}

fn pass() -> Passphrase {
    Passphrase::from_bytes(PW).unwrap()
}

fn kdf() -> KdfParams {
    KdfParams::insecure_for_tests()
}

fn fixture() -> Fixture {
    fixture_with(|_| {})
}

/// A file store with a CA, unsealed. Returns the CA certificate too.
fn new_store(dir: &Path) -> (Store, Vec<u8>) {
    let store = Store::open(&dir.join("seraf.db")).unwrap();
    let (record, key, _) = ca::generate(ca::FIRST_CA_ID, ca::now()).unwrap();
    store
        .initialize_with_ca(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            kdf(),
            Some((&record, &key)),
        )
        .unwrap();
    (store, record.cert_der)
}

fn fixture_with(tweak: impl FnOnce(&mut ApiConfig)) -> Fixture {
    capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let (store, ca_der) = new_store(dir.path());
    launch(dir, Arc::new(store), ca_der, tweak)
}

/// Starts the runner API on `store` and waits until it listens (if the store lets it).
fn launch(
    dir: tempfile::TempDir,
    store: Arc<Store>,
    ca_der: Vec<u8>,
    tweak: impl FnOnce(&mut ApiConfig),
) -> Fixture {
    let skew = Arc::new(AtomicU64::new(0));
    let mut config = ApiConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![
            ServerName::try_from("ci.example.org").unwrap(),
            ServerName::try_from("10.1.2.3").unwrap(),
        ],
    );
    config.refresh_interval = Duration::from_millis(50);
    config.shutdown_grace = Duration::from_millis(500);
    // Every test client comes from one address; the per-source limit has its own tests.
    config.enroll_per_source = 1000;
    let ahead = Arc::clone(&skew);
    config.clock = Arc::new(move || {
        UnixTime::since_unix_epoch(Duration::from_secs(
            ca::now().as_secs() + ahead.load(Ordering::SeqCst),
        ))
    });
    tweak(&mut config);
    let api = start(Arc::clone(&store), config).unwrap();
    let control = api.control();
    // No signal here: `start` opens the port by itself. A signal that comes after that would end
    // the cycle, and port 0 would give the next one another port.
    Fixture {
        dir,
        store,
        _api: api,
        control,
        skew,
        ca_der,
        tokens: AtomicUsize::new(1),
    }
    .ready()
}

impl Fixture {
    /// Waits for the port, unless the store keeps it closed.
    fn ready(self) -> Self {
        if self.store.state() == SealState::Unsealed
            && !matches!(self.store.access_status(), AccessStatus::Failed(_))
        {
            self.wait_for(Listener::Listening);
        }
        self
    }

    fn wait_for(&self, want: Listener) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.control.status.get() != want {
            assert!(Instant::now() < end, "the listener did not reach its state");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn addr(&self) -> SocketAddr {
        self.control.status.local_addr().unwrap()
    }

    /// What the control server does after a request.
    fn poke(&self, key_changed: bool) {
        self.control.notifier.poke(key_changed);
    }

    fn seal(&self) {
        self.store.seal();
        self.poke(true);
    }

    fn unseal(&self) {
        self.store.unseal(&pass()).unwrap();
        self.poke(true);
    }

    fn active_ca(&self) -> Ca {
        ca::load_active(&self.store).unwrap().unwrap().ca
    }

    /// Creates an identity with `rules` and a certificate for a fresh key.
    fn enroll(&self, who: &str, kind: IdentityKind, rules: &[Rule], key: &KeyPair) -> Client {
        let name = IdentityName::new(who).unwrap();
        let info = self.store.create_identity(&name, kind).unwrap();
        for rule in rules {
            self.store.add_rule(&name, rule).unwrap();
        }
        let now = ca::now_secs();
        let token = u8::try_from(self.tokens.fetch_add(1, Ordering::SeqCst)).unwrap();
        self.store
            .put_enrollment_token(&name, [token; 10], &[9; 32], kind, now, now + 900)
            .unwrap();
        let csr = CertificateParams::default().serialize_request(key).unwrap();
        let csr = VerifiedCsr::from_der(csr.der().as_ref()).unwrap();
        let issued = self
            .active_ca()
            .issue_client(
                &ClientCertRequest {
                    csr: &csr,
                    identity: info.id,
                    kind,
                    name: &name,
                    not_after_cap: None,
                },
                ca::now(),
            )
            .unwrap();
        let serial = *issued.serial.as_bytes();
        let not_after = i64::try_from(issued.validity.not_after.as_secs()).unwrap();
        self.store
            .complete_enrollment(
                [token; 10],
                &NewCertificate {
                    serial,
                    ca_id: ca::load_active(&self.store).unwrap().unwrap().ca_id,
                    issued_at: now,
                    not_after,
                },
                now,
                "127.0.0.1:1".parse().unwrap(),
            )
            .unwrap();
        Client {
            name,
            id: info.id,
            serial,
            not_after,
            chain: vec![issued.der.clone()],
            key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        }
    }

    fn runner(&self, who: &str, rules: &[Rule]) -> Client {
        self.enroll(who, IdentityKind::Runner, rules, &keypair_p384())
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca_der.clone()))
            .unwrap();
        roots
    }

    /// A client configuration that trusts the CA, with `client` as its identity if given.
    fn tls(&self, client: Option<&Client>) -> ClientConfig {
        let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(self.roots());
        let mut config = match client {
            Some(c) => builder
                .with_client_auth_cert(c.chain.clone(), c.key.clone_key())
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"h2".to_vec()];
        config
    }

    async fn channel_with(&self, config: ClientConfig) -> Result<Channel, tonic::transport::Error> {
        connect(self.addr(), config).await
    }

    async fn channel(&self, client: Option<&Client>) -> Channel {
        self.channel_with(self.tls(client)).await.unwrap()
    }

    fn variables(&self, channel: Channel) -> Variables {
        VariableServiceClient::with_interceptor(channel, Revision::current())
    }

    fn identities(&self, channel: Channel) -> Identities {
        IdentityServiceClient::with_interceptor(channel, Revision::current())
    }

    /// The data directory holds the database and nothing else.
    fn data_files(&self) -> Vec<String> {
        fn walk(dir: &Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    walk(&entry.path(), out);
                } else {
                    out.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        let mut out = Vec::new();
        walk(self.dir.path(), &mut out);
        out
    }

    fn put(&self, target: &Target, name: &str, value: &str, secured: bool) {
        self.store
            .set_variable(
                target,
                &VariableName::new(name).unwrap(),
                &SecretValue::new(value.to_owned()).unwrap(),
                secured,
            )
            .unwrap();
    }
}

type Variables =
    VariableServiceClient<tonic::service::interceptor::InterceptedService<Channel, Revision>>;
type Identities =
    IdentityServiceClient<tonic::service::interceptor::InterceptedService<Channel, Revision>>;

/// Sets the `seraf-api-revision` header, or leaves it out.
#[derive(Clone)]
struct Revision(Option<&'static str>);

impl Revision {
    fn current() -> Self {
        Self(Some("1"))
    }
}

impl Interceptor for Revision {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        if let Some(value) = self.0 {
            request
                .metadata_mut()
                .insert(HEADER_API_REVISION, value.parse().unwrap());
        }
        Ok(request)
    }
}

struct Client {
    name: IdentityName,
    id: IdentityId,
    serial: [u8; 16],
    not_after: i64,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

fn keypair_p384() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap()
}

fn keypair_p256() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

async fn connect(
    addr: SocketAddr,
    config: ClientConfig,
) -> Result<Channel, tonic::transport::Error> {
    let connector = TlsConnector::from(Arc::new(config));
    Endpoint::from_static("http://localhost:8443")
        .connect_with_connector(service_fn(move |_: Uri| {
            let connector = connector.clone();
            async move {
                let tcp = TcpStream::connect(addr).await?;
                let tls = connector
                    .connect(ServerName::try_from("localhost").unwrap(), tcp)
                    .await?;
                Ok::<_, io::Error>(TokioIo::new(tls))
            }
        }))
        .await
}

/// What a call came to.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Ok,
    /// An answer of the server's catalogue.
    Refused(Reason),
    /// A gRPC error that is not from the catalogue.
    Other(Code),
    /// The connection itself failed (refused handshake, closed port).
    Transport,
}

fn reason_of(status: &Status) -> Option<Reason> {
    status
        .metadata()
        .get(HEADER_REASON)
        .and_then(|v| v.to_str().ok())
        .and_then(Reason::parse)
}

fn answer<T>(result: Result<T, Status>) -> Answer {
    match result {
        Ok(_) => Answer::Ok,
        Err(status) => match reason_of(&status) {
            Some(reason) => Answer::Refused(reason),
            None if status.code() == Code::Unavailable || status.code() == Code::Unknown => {
                Answer::Transport
            }
            None => Answer::Other(status.code()),
        },
    }
}

fn web_context() -> Option<WireContext> {
    Some(WireContext {
        repository: "web".into(),
        environment: String::new(),
        environment_from_token: false,
    })
}

fn get_request(name: &str) -> GetVariableRequest {
    GetVariableRequest {
        context: web_context(),
        name: name.into(),
        version: None,
    }
}

/// `GetStatus` as a probe of whether a client is let in.
async fn probe(fx: &Fixture, config: ClientConfig) -> Answer {
    let Ok(channel) = fx.channel_with(config).await else {
        return Answer::Transport;
    };
    answer(fx.identities(channel).get_status(GetStatusRequest {}).await)
}

/// The server refused the client's certificate during the handshake. In TLS 1.3 the
/// client finishes its side first and learns of the refusal from an alert, so it sees
/// either a failed connection or a gRPC error that is not from the catalogue, depending
/// on timing. Either way nothing was served.
fn refused_by_tls(answer: &Answer) -> bool {
    matches!(answer, Answer::Transport | Answer::Other(_))
}

fn global_rule() -> Rule {
    Rule::Global
}

fn web_rules() -> Vec<Rule> {
    vec![
        Rule::Environment {
            repository: Pattern::Exact(RepositorySlug::new("web").unwrap()),
            environment: Pattern::Any,
            allow_protected: false,
        },
        global_rule(),
    ]
}

// ---------------------------------------------------------------------------
// Test signers and verifiers
// ---------------------------------------------------------------------------

/// Accepts any server certificate and keeps it, to look at it afterwards.
#[derive(Debug)]
struct Capture;

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A TLS configuration that trusts anything the server shows.
fn capture_config() -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Capture))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

/// The server certificate that a handshake shows (its chain's first certificate).
async fn server_certificate(addr: SocketAddr) -> CertificateDer<'static> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = TlsConnector::from(Arc::new(capture_config()))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.get_ref().1.peer_certificates().unwrap()[0]
        .clone()
        .into_owned()
}

/// A key that signs correctly but says it used another scheme: P-384 saying
/// `ecdsa_secp256r1_sha256` and the reverse.
#[derive(Debug)]
struct MislabelledKey {
    pair: Arc<EcdsaKeyPair>,
    claim: SignatureScheme,
}

impl MislabelledKey {
    fn new(pkcs8: &[u8], real: &'static EcdsaSigningAlgorithm, claim: SignatureScheme) -> Self {
        Self {
            pair: Arc::new(EcdsaKeyPair::from_pkcs8(real, pkcs8).unwrap()),
            claim,
        }
    }
}

struct MislabelledSigner(Arc<EcdsaKeyPair>, SignatureScheme);

impl fmt::Debug for MislabelledSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MislabelledSigner")
    }
}

impl SigningKey for MislabelledKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.claim).then(|| {
            Box::new(MislabelledSigner(Arc::clone(&self.pair), self.claim)) as Box<dyn Signer>
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for MislabelledSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.0
            .sign(&SystemRandom::new(), message)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| rustls::Error::General("signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.1
    }
}

/// A client configuration whose key claims `claim` while really being `real`.
fn mislabelled_config(
    fx: &Fixture,
    chain: Vec<CertificateDer<'static>>,
    pkcs8: &[u8],
    real: &'static EcdsaSigningAlgorithm,
    claim: SignatureScheme,
) -> ClientConfig {
    let key = MislabelledKey::new(pkcs8, real, claim);
    let certified = CertifiedKey::new(chain, Arc::new(key));
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(fx.roots())
        .with_client_cert_resolver(Arc::new(StaticClientCert(Arc::new(certified))));
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

fn pkcs8_of(client: &Client) -> Vec<u8> {
    let PrivateKeyDer::Pkcs8(pkcs8) = &client.key else {
        panic!("a test key is PKCS#8");
    };
    pkcs8.secret_pkcs8_der().to_vec()
}

#[derive(Debug)]
struct StaticClientCert(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for StaticClientCert {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A client certificate for `subject`, signed by `issuer`'s key as the Seraf CA would:
/// `clientAuth`, a URI identity, signed with SHA-384. Used for key types the real
/// issuing code refuses.
fn forged_certificate(
    issuer_der: &[u8],
    issuer_key: &KeyPair,
    subject: &KeyPair,
) -> CertificateDer<'static> {
    let id = IdentityId::generate().unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.subject_alt_names = vec![SanType::URI(
        format!("seraf://identity/runner/{id}").try_into().unwrap(),
    )];
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let issuer =
        Issuer::from_ca_cert_der(&CertificateDer::from(issuer_der.to_vec()), issuer_key).unwrap();
    params.signed_by(subject, &issuer).unwrap().der().clone()
}

fn ca_signing_key(fx: &Fixture) -> KeyPair {
    let material = fx.active_ca().export_key();
    KeyPair::try_from(material.as_pkcs8_der()).unwrap()
}

fn client_with(
    fx: &Fixture,
    subject: &KeyPair,
    chain: Vec<CertificateDer<'static>>,
) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(fx.roots())
        .with_client_auth_cert(
            chain,
            PrivatePkcs8KeyDer::from(subject.serialize_der()).into(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

// ---------------------------------------------------------------------------
// Test 41: refused clients
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_tls_12_only_client_is_refused() {
    let fx = fixture();
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS12])
        .unwrap()
        .with_root_certificates(fx.roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(fx.addr()).await.unwrap();
    let outcome = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(outcome.is_err(), "a TLS 1.2 handshake was accepted");
}

#[tokio::test]
async fn a_certificate_from_another_ca_is_refused() {
    let fx = fixture();
    let other = Ca::generate(ca::now()).unwrap();
    let key = keypair_p384();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap();
    let csr = VerifiedCsr::from_der(csr.der().as_ref()).unwrap();
    let name = IdentityName::new("stranger").unwrap();
    let issued = other
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: IdentityId::generate().unwrap(),
                kind: IdentityKind::Runner,
                name: &name,
                not_after_cap: None,
            },
            ca::now(),
        )
        .unwrap();
    let config = client_with(&fx, &key, vec![issued.der]);
    assert!(
        refused_by_tls(&probe(&fx, config).await),
        "a refused client certificate was served"
    );
}

#[tokio::test]
async fn a_chain_signed_by_a_p256_ca_is_refused() {
    let fx = fixture();
    // A self-signed P-256 CA and a client certificate it signed.
    let ca_key = keypair_p256();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let subject = keypair_p384();
    let cert = forged_certificate(ca_cert.der().as_ref(), &ca_key, &subject);
    let config = client_with(&fx, &subject, vec![cert.clone()]);
    assert!(
        refused_by_tls(&probe(&fx, config).await),
        "a refused client certificate was served"
    );

    // Even if the server trusted that CA, its chains are verified with P-384/SHA-384
    // only: the verifier of the TLS configuration refuses it.
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let provider = Arc::new(super::tls::provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .allow_unauthenticated()
    .build()
    .unwrap();
    let verdict = verifier.verify_client_cert(&cert, &[], ca::now());
    assert!(verdict.is_err(), "a P-256 chain was verified");
}

#[tokio::test]
async fn p521_rsa_and_ed25519_client_keys_are_refused() {
    let fx = fixture();
    let issuer = ca_signing_key(&fx);
    for algorithm in [&PKCS_ECDSA_P521_SHA512, &PKCS_RSA_SHA256, &PKCS_ED25519] {
        let subject = KeyPair::generate_for(algorithm).unwrap();
        let cert = forged_certificate(&fx.ca_der, &issuer, &subject);
        // The server offers only P-384 and P-256 signature schemes, so an honest client
        // has none to sign with: it sends no certificate, and a method that needs one says
        // so. It never gets in.
        let config = client_with(&fx, &subject, vec![cert]);
        let outcome = probe(&fx, config).await;
        assert!(
            matches!(
                outcome,
                Answer::Transport | Answer::Refused(Reason::NoCertificate)
            ),
            "a client key of a refused type got in: {outcome:?}"
        );
    }
    // A client that sends the certificate anyway, with a P-521 key claiming a scheme the
    // server accepts, fails the proof of possession.
    let subject = KeyPair::generate_for(&PKCS_ECDSA_P521_SHA512).unwrap();
    let cert = forged_certificate(&fx.ca_der, &issuer, &subject);
    let config = mislabelled_config(
        &fx,
        vec![cert],
        &subject.serialize_der(),
        &ECDSA_P521_SHA512_ASN1_SIGNING,
        SignatureScheme::ECDSA_NISTP384_SHA384,
    );
    assert!(
        refused_by_tls(&probe(&fx, config).await),
        "a refused client certificate was served"
    );
}

// ---------------------------------------------------------------------------
// Test 42: P-384 and P-256 client keys
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p384_and_p256_client_keys_are_accepted() {
    let fx = fixture();
    let p384 = fx.enroll(
        "ci-384",
        IdentityKind::Runner,
        &web_rules(),
        &keypair_p384(),
    );
    let p256 = fx.enroll(
        "ci-256",
        IdentityKind::Runner,
        &web_rules(),
        &keypair_p256(),
    );
    for client in [&p384, &p256] {
        let channel = fx.channel(Some(client)).await;
        let status = fx
            .identities(channel)
            .get_status(GetStatusRequest {})
            .await
            .unwrap()
            .into_inner();
        assert!(status.identity.unwrap().name == client.name.as_str());
    }
}

#[tokio::test]
async fn a_key_signing_for_the_other_curve_is_refused() {
    let fx = fixture();
    let p384_key = keypair_p384();
    let p384 = fx.enroll("ci-384", IdentityKind::Runner, &web_rules(), &p384_key);
    let p256_key = keypair_p256();
    let p256 = fx.enroll("ci-256", IdentityKind::Runner, &web_rules(), &p256_key);
    // A P-384 key that answers with `ecdsa_secp256r1_sha256`, and a P-256 key that
    // answers with `ecdsa_secp384r1_sha384`: each scheme is checked against its own curve.
    // A P-384 key cannot be made to sign with SHA-256 or a P-256 key with SHA-384 through
    // aws-lc-rs, so the hash half of "each only with its own pair" cannot be built here.
    let config = mislabelled_config(
        &fx,
        p384.chain.clone(),
        &pkcs8_of(&p384),
        &ECDSA_P384_SHA384_ASN1_SIGNING,
        SignatureScheme::ECDSA_NISTP256_SHA256,
    );
    assert!(
        refused_by_tls(&probe(&fx, config).await),
        "a refused client certificate was served"
    );
    let config = mislabelled_config(
        &fx,
        p256.chain.clone(),
        &pkcs8_of(&p256),
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        SignatureScheme::ECDSA_NISTP384_SHA384,
    );
    assert!(
        refused_by_tls(&probe(&fx, config).await),
        "a refused client certificate was served"
    );
    // The honest versions of the same two keys are fine.
    let honest = mislabelled_config(
        &fx,
        p384.chain.clone(),
        &pkcs8_of(&p384),
        &ECDSA_P384_SHA384_ASN1_SIGNING,
        SignatureScheme::ECDSA_NISTP384_SHA384,
    );
    assert!(probe(&fx, honest).await == Answer::Ok);
    let honest = mislabelled_config(
        &fx,
        p256.chain.clone(),
        &pkcs8_of(&p256),
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        SignatureScheme::ECDSA_NISTP256_SHA256,
    );
    assert!(probe(&fx, honest).await == Answer::Ok);
}

// ---------------------------------------------------------------------------
// Test 43: key exchange
// ---------------------------------------------------------------------------

async fn negotiated_group(
    fx: &Fixture,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> NamedGroup {
    let mut provider = default_provider();
    provider.kx_groups = groups;
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(fx.roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(fx.addr()).await.unwrap();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.get_ref()
        .1
        .negotiated_key_exchange_group()
        .unwrap()
        .name()
}

#[tokio::test]
async fn the_hybrid_group_is_negotiated_and_x25519_still_works() {
    let fx = fixture();
    // The default group list of the provider puts the hybrid first.
    let hybrid = negotiated_group(&fx, vec![kx_group::X25519MLKEM768, kx_group::X25519]).await;
    assert!(hybrid == NamedGroup::X25519MLKEM768);
    let plain = negotiated_group(&fx, vec![kx_group::X25519]).await;
    assert!(plain == NamedGroup::X25519);
    // A client with only a group the server does not offer cannot connect.
    let tcp = TcpStream::connect(fx.addr()).await.unwrap();
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::SECP256R1];
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(fx.roots())
        .with_no_client_auth();
    let outcome = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(outcome.is_err(), "a group outside the list was accepted");
}

#[test]
fn the_server_provider_offers_the_hybrid_first_and_x25519() {
    // The provider's default list needs no extra crate feature for this: the group is
    // part of aws-lc-rs, and the server names its list itself.
    let provider = super::tls::provider();
    let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    assert!(names == [NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
    assert!(provider.signature_verification_algorithms.all.len() == 1);
}

// ---------------------------------------------------------------------------
// Test 44: no certificate
// ---------------------------------------------------------------------------

/// Every `rpc` of the proto files, as a gRPC path.
fn all_method_paths() -> Vec<String> {
    let mut paths = Vec::new();
    for text in [
        include_str!("../../../../proto/seraf/v1/variables.proto"),
        include_str!("../../../../proto/seraf/v1/identity.proto"),
    ] {
        let mut service = None;
        for line in text.lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix("service ") {
                service = rest.split_whitespace().next().map(str::to_owned);
            }
            for part in line.split("rpc ").skip(1) {
                let method = part.split('(').next().unwrap().trim();
                paths.push(format!(
                    "/seraf.v1.{}/{method}",
                    service.as_deref().unwrap()
                ));
            }
        }
    }
    paths
}

async fn raw_call(channel: Channel, path: &str) -> Result<(), Status> {
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|e| Status::unknown(e.to_string()))?;
    let mut request = Request::new(GetStatusRequest {});
    request
        .metadata_mut()
        .insert(HEADER_API_REVISION, "1".parse().unwrap());
    grpc.unary::<_, GetStatusRequest, _>(
        request,
        path.parse().unwrap(),
        tonic_prost::ProstCodec::<GetStatusRequest, GetStatusRequest>::default(),
    )
    .await
    .map(|_| ())
}

#[tokio::test]
async fn without_a_certificate_every_method_but_enroll_says_no_certificate() {
    let fx = fixture();
    let paths = all_method_paths();
    assert!(
        paths.len() >= 7,
        "the proto files list fewer methods than expected"
    );
    assert!(paths.iter().any(|p| p == ENROLL_PATH));
    let channel = fx.channel(None).await;
    for path in &paths {
        let result = raw_call(channel.clone(), path).await;
        if path == ENROLL_PATH {
            // Enroll is not behind the certificate check.
            assert!(
                answer(result) != Answer::Refused(Reason::NoCertificate),
                "Enroll asked for a certificate"
            );
        } else {
            assert!(
                answer(result) == Answer::Refused(Reason::NoCertificate),
                "a method answered without a certificate"
            );
        }
    }
    // A path the server does not have gets the same answer, so nothing is learned.
    let result = raw_call(channel, "/seraf.v1.NoSuchService/NoSuchMethod").await;
    assert!(answer(result) == Answer::Refused(Reason::NoCertificate));
}

// ---------------------------------------------------------------------------
// Test 45: the server certificate
// ---------------------------------------------------------------------------

fn spki(cert: &CertificateDer<'_>) -> Vec<u8> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    X509Certificate::from_der(cert.as_ref())
        .unwrap()
        .1
        .public_key()
        .raw
        .to_vec()
}

fn serial_of(cert: &CertificateDer<'_>) -> Vec<u8> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    X509Certificate::from_der(cert.as_ref())
        .unwrap()
        .1
        .tbs_certificate
        .raw_serial()
        .to_vec()
}

#[tokio::test]
async fn the_server_certificate_names_the_given_names_and_localhost() {
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::{FromDer, X509Certificate};
    let fx = fixture();
    let cert = server_certificate(fx.addr()).await;
    let (_, x) = X509Certificate::from_der(cert.as_ref()).unwrap();
    let san = x.subject_alternative_name().unwrap().unwrap();
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    for name in &san.value.general_names {
        match name {
            GeneralName::DNSName(d) => dns.push((*d).to_owned()),
            GeneralName::IPAddress(ip) => ips.push(ip.to_vec()),
            _ => {}
        }
    }
    assert!(dns.contains(&"ci.example.org".to_owned()));
    assert!(dns.contains(&"localhost".to_owned()));
    assert!(ips.contains(&vec![10, 1, 2, 3]));
    assert!(ips.contains(&vec![127, 0, 0, 1]));
    assert!(ips.contains(&vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
}

#[tokio::test]
async fn every_unseal_gets_a_new_key_and_no_key_file_exists() {
    let fx = fixture();
    let first = server_certificate(fx.addr()).await;
    // Nothing but the database is on the volume while the key is in use.
    let files = fx.data_files();
    assert!(
        files.iter().all(|f| f.starts_with("seraf.db")),
        "an unexpected file is in the data directory"
    );
    fx.seal();
    fx.wait_for(Listener::Closed(ListenerReason::Sealed));
    fx.unseal();
    fx.wait_for(Listener::Listening);
    let second = server_certificate(fx.addr()).await;
    assert!(spki(&first) != spki(&second));
    assert!(serial_of(&first) != serial_of(&second));
    let files = fx.data_files();
    assert!(files.iter().all(|f| f.starts_with("seraf.db")));
}

#[tokio::test]
async fn the_certificate_is_replaced_when_renewal_is_due() {
    let fx = fixture();
    let first = server_certificate(fx.addr()).await;
    // Fifteen days into a 30-day certificate: not due yet, nothing changes.
    fx.skew.store(15 * DAY, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let same = server_certificate(fx.addr()).await;
    assert!(serial_of(&first) == serial_of(&same));
    // Twenty-one days in, less than a third is left: the refresh task replaces it.
    fx.skew.store(21 * DAY, Ordering::SeqCst);
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let now = server_certificate(fx.addr()).await;
        if serial_of(&now) != serial_of(&first) {
            // The key is new as well.
            assert!(spki(&now) != spki(&first));
            break;
        }
        assert!(Instant::now() < end, "the certificate was not replaced");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ---------------------------------------------------------------------------
// Test 46: sealed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sealed_closes_the_port_and_a_request_in_flight_gets_sealed() {
    let fx = fixture();
    let client = fx.runner("ci-1", &web_rules());
    let channel = fx.channel(Some(&client)).await;
    let mut identities = fx.identities(channel.clone());
    assert!(answer(identities.get_status(GetStatusRequest {}).await) == Answer::Ok);

    // The store seals while a connection is open: the next request on it says so.
    fx.store.seal();
    assert!(
        answer(identities.get_status(GetStatusRequest {}).await) == Answer::Refused(Reason::Sealed)
    );
    let mut variables = fx.variables(channel);
    let result = variables.get_variable(get_request("A")).await;
    assert!(answer(result) == Answer::Refused(Reason::Sealed));

    // Once the supervisor knows, the port is closed.
    let addr = fx.addr();
    fx.poke(true);
    fx.wait_for(Listener::Closed(ListenerReason::Sealed));
    let end = Instant::now() + Duration::from_secs(10);
    while StdTcpStream::connect(addr).is_ok() {
        assert!(Instant::now() < end, "the port stayed open while sealed");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(fx.control.status.local_addr().is_none());

    // After unseal it listens again, and the same client certificate works.
    fx.unseal();
    fx.wait_for(Listener::Listening);
    let channel = fx.channel(Some(&client)).await;
    assert!(answer(fx.identities(channel).get_status(GetStatusRequest {}).await) == Answer::Ok);
}

// ---------------------------------------------------------------------------
// Test 47: version checks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_api_revision_is_checked_and_the_headers_are_sent() {
    let fx = fixture();
    let client = fx.runner("ci-1", &web_rules());
    let channel = fx.channel(Some(&client)).await;
    for sent in [None, Some("0"), Some("abc"), Some("-1"), Some("")] {
        let mut identities =
            IdentityServiceClient::with_interceptor(channel.clone(), Revision(sent));
        let result = identities.get_status(GetStatusRequest {}).await;
        let status = result.unwrap_err();
        assert!(reason_of(&status) == Some(Reason::ClientTooOld));
        assert!(status.code() == Code::FailedPrecondition);
        // The refusal carries the headers too, and says what to do.
        let version = status.metadata().get(HEADER_SERVER_VERSION).unwrap();
        assert!(version.to_str().unwrap() == env!("CARGO_PKG_VERSION"));
        assert!(status.message().contains("upgrade seraf"));
    }
    // A newer client is let in.
    let mut newer = IdentityServiceClient::with_interceptor(channel.clone(), Revision(Some("7")));
    let response = newer.get_status(GetStatusRequest {}).await.unwrap();
    let headers = response.metadata();
    assert!(
        headers
            .get(HEADER_SERVER_VERSION)
            .unwrap()
            .to_str()
            .unwrap()
            == env!("CARGO_PKG_VERSION")
    );
    assert!(
        headers.get(HEADER_API_REVISION).unwrap().to_str().unwrap() == API_REVISION.to_string()
    );
    // The check comes first: even a path without a certificate gets `client-too-old`.
    let unauthenticated = fx.channel(None).await;
    let mut anonymous = IdentityServiceClient::with_interceptor(unauthenticated, Revision(None));
    let status = anonymous.get_status(GetStatusRequest {}).await.unwrap_err();
    assert!(reason_of(&status) == Some(Reason::ClientTooOld));
}

// ---------------------------------------------------------------------------
// Test 48: revocation on an open connection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_revocation_takes_effect_on_an_open_connection() {
    let fx = fixture();
    let client = fx.runner("ci-1", &web_rules());
    let channel = fx.channel(Some(&client)).await;
    let mut identities = fx.identities(channel);
    assert!(answer(identities.get_status(GetStatusRequest {}).await) == Answer::Ok);
    fx.store.revoke_identity(&client.name).unwrap();
    let status = identities
        .get_status(GetStatusRequest {})
        .await
        .unwrap_err();
    assert!(reason_of(&status) == Some(Reason::Revoked));
    assert!(status.code() == Code::Unauthenticated);
    assert!(status.message().contains(&client.id.to_string()));
}

// ---------------------------------------------------------------------------
// Test 49: the variable methods
// ---------------------------------------------------------------------------

struct Data {
    repo: seraf_store::RepositoryId,
}

fn seed(fx: &Fixture) -> Data {
    let repo = fx
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let env = fx
        .store
        .ensure_environment(&repo, &EnvironmentName::new("prod").unwrap())
        .unwrap();
    // A repository the identity has no rule for, and one that does not exist at all.
    let hidden = fx
        .store
        .ensure_repository(&RepositorySlug::new("hidden").unwrap())
        .unwrap();
    fx.store
        .ensure_environment(&hidden, &EnvironmentName::new("prod").unwrap())
        .unwrap();
    fx.put(&Target::Global, "GLOBAL_VAR", "g-value", false);
    fx.put(
        &Target::Repository(repo.clone()),
        "PLAIN_VAR",
        "p-value",
        false,
    );
    fx.put(
        &Target::Repository(repo.clone()),
        "SECRET_VAR",
        "s-value",
        true,
    );
    fx.put(&Target::Environment(env), "PLAIN_VAR", "env-value", false);
    fx.put(&Target::Repository(hidden), "HIDDEN_VAR", "h-value", false);
    Data { repo }
}

fn wire_context(repo: &str, env: &str) -> Option<WireContext> {
    Some(WireContext {
        repository: repo.into(),
        environment: env.into(),
        environment_from_token: false,
    })
}

#[tokio::test]
async fn the_three_variable_methods_work() {
    let fx = fixture();
    let data = seed(&fx);
    let client = fx.runner("ci-1", &web_rules());
    let mut variables = fx.variables(fx.channel(Some(&client)).await);

    // GetVariable: the most specific definition wins; versions are addressable.
    let got = variables
        .get_variable(GetVariableRequest {
            context: wire_context("web", "prod"),
            name: "PLAIN_VAR".into(),
            version: None,
        })
        .await
        .unwrap()
        .into_inner()
        .variable
        .unwrap();
    assert!(got.value == "env-value");
    assert!(got.name == "PLAIN_VAR");
    assert!(!got.secured);
    assert!(got.scope == seraf_proto::v1::Scope::Environment as i32);
    assert!(got.version == 1);
    let global = variables
        .get_variable(get_request("GLOBAL_VAR"))
        .await
        .unwrap()
        .into_inner()
        .variable
        .unwrap();
    assert!(global.value == "g-value");
    assert!(global.scope == seraf_proto::v1::Scope::Global as i32);
    let secured = variables
        .get_variable(get_request("SECRET_VAR"))
        .await
        .unwrap()
        .into_inner()
        .variable
        .unwrap();
    assert!(secured.value == "s-value" && secured.secured);
    // A second version.
    fx.put(
        &Target::Repository(data.repo.clone()),
        "PLAIN_VAR",
        "p-value-2",
        false,
    );
    let old = variables
        .get_variable(GetVariableRequest {
            context: web_context(),
            name: "PLAIN_VAR".into(),
            version: Some(1),
        })
        .await
        .unwrap()
        .into_inner()
        .variable
        .unwrap();
    assert!(old.value == "p-value" && old.version == 1);

    // ListVariables: plain only unless asked, sorted by name.
    let plain = variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: false,
            names: vec![],
        })
        .await
        .unwrap()
        .into_inner()
        .variables;
    let names: Vec<&str> = plain.iter().map(|v| v.name.as_str()).collect();
    assert!(names == ["GLOBAL_VAR", "PLAIN_VAR"]);
    let all = variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: true,
            names: vec![],
        })
        .await
        .unwrap()
        .into_inner()
        .variables;
    let names: Vec<&str> = all.iter().map(|v| v.name.as_str()).collect();
    assert!(names == ["GLOBAL_VAR", "PLAIN_VAR", "SECRET_VAR"]);
    let only = variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: true,
            names: vec!["SECRET_VAR".into()],
        })
        .await
        .unwrap()
        .into_inner()
        .variables;
    assert!(only.len() == 1 && only[0].name == "SECRET_VAR");

    // ListVariableNames: no values, secured included.
    let infos = variables
        .list_variable_names(ListVariableNamesRequest {
            context: wire_context("web", "prod"),
        })
        .await
        .unwrap()
        .into_inner()
        .variables;
    let names: Vec<&str> = infos.iter().map(|v| v.name.as_str()).collect();
    assert!(names == ["GLOBAL_VAR", "PLAIN_VAR", "SECRET_VAR"]);
    assert!(infos.iter().any(|v| v.secured && v.name == "SECRET_VAR"));
    assert!(infos.iter().all(|v| v.updated_at > 0 && v.version >= 1));
    // The environment definition is the one named.
    let plain_info = infos.iter().find(|v| v.name == "PLAIN_VAR").unwrap();
    assert!(plain_info.scope == seraf_proto::v1::Scope::Environment as i32);
}

#[tokio::test]
async fn missing_names_are_not_found_inside_an_allowed_context() {
    let fx = fixture();
    seed(&fx);
    let client = fx.runner("ci-1", &web_rules());
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let status = variables
        .get_variable(get_request("NO_SUCH_VAR"))
        .await
        .unwrap_err();
    assert!(status.code() == Code::NotFound);
    assert!(reason_of(&status) == Some(Reason::NotFound));
    let expected = ApiError::VariableNotFound {
        name: "NO_SUCH_VAR".into(),
        context: Context {
            repository: RepositorySlug::new("web").unwrap(),
            environment: None,
        }
        .to_string(),
    };
    assert!(status.message() == expected.message());

    let status = variables
        .get_variable(GetVariableRequest {
            context: web_context(),
            name: "PLAIN_VAR".into(),
            version: Some(99),
        })
        .await
        .unwrap_err();
    assert!(status.code() == Code::NotFound);
    assert!(status.message().contains("has no version 99"));
}

#[tokio::test]
async fn a_denied_context_answers_the_same_whatever_exists() {
    let fx = fixture();
    seed(&fx);
    // This identity may read repository `web` only, and no globals.
    let rules = [Rule::Repository(Pattern::Exact(
        RepositorySlug::new("web").unwrap(),
    ))];
    let client = fx.runner("ci-1", &rules);
    let mut variables = fx.variables(fx.channel(Some(&client)).await);

    let ask = |repo: &str, env: &str, name: &str| GetVariableRequest {
        context: wire_context(repo, env),
        name: name.into(),
        version: None,
    };
    // Same denied context, a variable that exists and one that does not: the answers are
    // byte-identical.
    let existing = variables
        .get_variable(ask("hidden", "", "HIDDEN_VAR"))
        .await
        .unwrap_err();
    let missing = variables
        .get_variable(ask("hidden", "", "NO_SUCH_VAR"))
        .await
        .unwrap_err();
    assert!(existing.code() == Code::PermissionDenied);
    assert!(reason_of(&existing) == Some(Reason::ContextDenied));
    assert!(existing.message() == missing.message());
    assert!(existing.code() == missing.code());

    // A repository that exists and one that does not, and an environment that exists and
    // one that does not: the same answer with only the asked-for context substituted.
    let template = |status: &Status, context: &str| {
        assert!(status.code() == Code::PermissionDenied);
        assert!(reason_of(status) == Some(Reason::ContextDenied));
        status.message().replace(context, "<context>")
    };
    let a = variables
        .get_variable(ask("hidden", "", "HIDDEN_VAR"))
        .await
        .unwrap_err();
    let b = variables
        .get_variable(ask("ghost", "", "HIDDEN_VAR"))
        .await
        .unwrap_err();
    assert!(
        template(&a, "repository `hidden` (no environment)")
            == template(&b, "repository `ghost` (no environment)")
    );
    let c = variables
        .get_variable(ask("hidden", "prod", "X"))
        .await
        .unwrap_err();
    let d = variables
        .get_variable(ask("ghost", "nowhere", "X"))
        .await
        .unwrap_err();
    assert!(
        template(&c, "repository `hidden`, environment `prod`")
            == template(&d, "repository `ghost`, environment `nowhere`")
    );
    // An unreadable global name is not distinguishable from a missing one either.
    let g = variables
        .get_variable(ask("web", "", "GLOBAL_VAR"))
        .await
        .unwrap_err();
    assert!(g.code() == Code::NotFound);
    assert!(reason_of(&g) == Some(Reason::NotFound));
    let m = variables
        .get_variable(ask("web", "", "NO_SUCH_VAR"))
        .await
        .unwrap_err();
    assert!(g.code() == m.code());
    assert!(g.message().replace("GLOBAL_VAR", "N") == m.message().replace("NO_SUCH_VAR", "N"));
    // The list and name calls are refused the same way.
    let listed = variables
        .list_variables(ListVariablesRequest {
            context: wire_context("hidden", ""),
            include_secured: true,
            names: vec![],
        })
        .await
        .unwrap_err();
    assert!(listed.message() == existing.message());
    let named = variables
        .list_variable_names(ListVariableNamesRequest {
            context: wire_context("hidden", ""),
        })
        .await
        .unwrap_err();
    assert!(named.message() == existing.message());
}

#[tokio::test]
async fn malformed_requests_are_bad_requests_with_the_rule() {
    let fx = fixture();
    seed(&fx);
    let client = fx.runner("ci-1", &web_rules());
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let cases = [
        GetVariableRequest {
            context: wire_context("bad name", ""),
            name: "A".into(),
            version: None,
        },
        GetVariableRequest {
            context: wire_context("", ""),
            name: "A".into(),
            version: None,
        },
        GetVariableRequest {
            context: None,
            name: "A".into(),
            version: None,
        },
        GetVariableRequest {
            context: wire_context("web", "bad env"),
            name: "A".into(),
            version: None,
        },
        GetVariableRequest {
            context: wire_context("web", ""),
            name: "1BAD".into(),
            version: None,
        },
        GetVariableRequest {
            context: wire_context("web", ""),
            name: "A".into(),
            version: Some(0),
        },
    ];
    for case in cases {
        let status = variables.get_variable(case).await.unwrap_err();
        assert!(status.code() == Code::InvalidArgument);
        assert!(reason_of(&status) == Some(Reason::BadRequest));
        assert!(status.message().contains("is not valid: "));
    }
    // What was sent is repeated escaped and cut to 64 characters.
    let long = format!("a\nb{}", "z".repeat(300));
    let status = variables
        .get_variable(GetVariableRequest {
            context: wire_context(&long, ""),
            name: "A".into(),
            version: None,
        })
        .await
        .unwrap_err();
    assert!(!status.message().contains(&"z".repeat(100)));
    assert!(status.message().contains("a\\nb"));
}

// ---------------------------------------------------------------------------
// Test 50: limits
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_oversized_request_and_too_many_names_are_refused() {
    let fx = fixture();
    seed(&fx);
    let client = fx.runner("ci-1", &web_rules());
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    // 70 KiB in one request: over the 64 KiB limit.
    let status = variables
        .get_variable(GetVariableRequest {
            context: web_context(),
            name: "N".repeat(70 * 1024),
            version: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        status.code(),
        Code::ResourceExhausted | Code::OutOfRange | Code::InvalidArgument
    ));
    // 256 names are fine, 257 are not.
    let names = |n: usize| (0..n).map(|i| format!("NAME_{i}")).collect::<Vec<_>>();
    let ok = variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: false,
            names: names(256),
        })
        .await;
    assert!(ok.is_ok());
    let status = variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: false,
            names: names(257),
        })
        .await
        .unwrap_err();
    assert!(reason_of(&status) == Some(Reason::BadRequest));
    assert!(status.message() == ApiError::TooManyNames.message());
}

#[tokio::test]
async fn an_answer_over_four_mib_is_too_large() {
    let fx = fixture();
    let repo = fx
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let value = "x".repeat(60_000);
    // 72 values of 60 000 bytes: 4.3 million bytes, over 4 MiB.
    for i in 0..72 {
        fx.put(
            &Target::Repository(repo.clone()),
            &format!("BIG_{i:02}"),
            &value,
            false,
        );
    }
    let client = fx.runner("ci-1", &web_rules());
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let status = variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: false,
            names: vec![],
        })
        .await
        .unwrap_err();
    assert!(status.code() == Code::ResourceExhausted);
    assert!(reason_of(&status) == Some(Reason::TooLarge));
    // A narrower request is answered.
    let some = variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: false,
            names: (0..10).map(|i| format!("BIG_{i:02}")).collect(),
        })
        .await
        .unwrap();
    assert!(some.into_inner().variables.len() == 10);
}

#[tokio::test]
async fn the_connection_cap_holds_and_frees() {
    let fx = fixture_with(|c| c.max_connections = 2);
    let client = fx.runner("ci-1", &web_rules());
    let first = fx.channel(Some(&client)).await;
    let second = fx.channel(Some(&client)).await;
    assert!(
        answer(
            fx.identities(first.clone())
                .get_status(GetStatusRequest {})
                .await
        ) == Answer::Ok
    );
    // A third client finishes the handshake, but is not served while two connections
    // with a certificate are open.
    let third = fx.channel(Some(&client)).await;
    let mut waiting = fx.identities(third);
    let blocked = tokio::time::timeout(
        Duration::from_millis(700),
        waiting.get_status(GetStatusRequest {}),
    )
    .await;
    assert!(blocked.is_err(), "a connection beyond the cap was served");
    // Closing one frees its slot, and the waiting connection is served.
    drop(first);
    let served = tokio::time::timeout(
        Duration::from_secs(10),
        waiting.get_status(GetStatusRequest {}),
    )
    .await;
    assert!(served.is_ok(), "the slot was not freed");
    drop(second);
}

#[tokio::test]
async fn a_slow_handshake_is_cut_off() {
    use tokio::io::AsyncReadExt;
    let fx = fixture_with(|c| c.handshake_timeout = Duration::from_millis(300));
    let mut idle = TcpStream::connect(fx.addr()).await.unwrap();
    let mut buf = [0_u8; 16];
    // The client says nothing; the server closes the connection after the timeout.
    let read = tokio::time::timeout(Duration::from_secs(5), idle.read(&mut buf))
        .await
        .expect("the server kept a silent connection");
    assert!(matches!(read, Ok(0) | Err(_)));
    // And the port still serves a client that is quick.
    let client = fx.runner("ci-1", &web_rules());
    let channel = fx.channel(Some(&client)).await;
    assert!(answer(fx.identities(channel).get_status(GetStatusRequest {}).await) == Answer::Ok);
}

// ---------------------------------------------------------------------------
// Budgets: clients without a certificate cannot starve runners
// ---------------------------------------------------------------------------

/// A TLS connection with nothing sent on it yet.
async fn raw_tls(
    fx: &Fixture,
    client: Option<&Client>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = TcpStream::connect(fx.addr()).await.unwrap();
    TlsConnector::from(Arc::new(fx.tls(client)))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

/// Waits until the server closes `stream`; returns how long it took.
async fn closed_within(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    limit: Duration,
) -> Option<Duration> {
    use tokio::io::AsyncReadExt;
    let start = Instant::now();
    let mut buf = [0_u8; 64];
    loop {
        match tokio::time::timeout(limit, stream.read(&mut buf)).await {
            Err(_) => return None,
            Ok(Ok(0) | Err(_)) => return Some(start.elapsed()),
            // The server's own frames before it closes.
            Ok(Ok(_)) => {}
        }
    }
}

#[tokio::test]
async fn connections_without_a_certificate_do_not_use_the_slots_runners_need() {
    let fx = fixture_with(|c| {
        c.max_connections = 2;
        c.max_unverified = 4;
        c.max_unverified_per_source = 4;
    });
    // Three connections without a certificate, all established and answered.
    let mut anonymous = Vec::new();
    for _ in 0..3 {
        let channel = fx.channel(None).await;
        let path = "/seraf.v1.VariableService/GetVariable";
        let result = raw_call(channel.clone(), path).await;
        assert!(answer(result) == Answer::Refused(Reason::NoCertificate));
        anonymous.push(channel);
    }
    // Both runners fit in the main cap of 2 and are served.
    let client = fx.runner("ci-1", &web_rules());
    let first = fx.channel(Some(&client)).await;
    let second = fx.channel(Some(&client)).await;
    for channel in [first.clone(), second.clone()] {
        let served = tokio::time::timeout(
            Duration::from_secs(10),
            fx.identities(channel).get_status(GetStatusRequest {}),
        )
        .await
        .expect("a runner was kept waiting by connections without a certificate");
        assert!(answer(served) == Answer::Ok);
    }
    // The connections without a certificate still work, and did not take the runners' slots.
    for channel in &anonymous {
        let result = raw_call(channel.clone(), "/seraf.v1.IdentityService/GetStatus").await;
        assert!(answer(result) == Answer::Refused(Reason::NoCertificate));
    }
}

#[tokio::test]
async fn idle_connections_without_a_certificate_do_not_stop_a_runner_from_connecting() {
    let fx = fixture_with(|c| {
        c.max_unverified = 3;
        c.max_unverified_per_source = 2;
    });
    // Two connections without a certificate fill this source's share of the pool.
    let held = [fx.channel(None).await, fx.channel(None).await];
    for channel in &held {
        let result = raw_call(channel.clone(), "/seraf.v1.IdentityService/GetStatus").await;
        assert!(answer(result) == Answer::Refused(Reason::NoCertificate));
    }
    // A third from the same source is dropped once its handshake is over.
    let third = fx.channel(None).await;
    let result = raw_call(third, "/seraf.v1.IdentityService/GetStatus").await;
    assert!(answer(result) != Answer::Refused(Reason::NoCertificate));
    // Handshakes have their own pool, so a runner still connects and is served.
    let client = fx.runner("ci-1", &web_rules());
    let channel = fx.channel(Some(&client)).await;
    let served = fx.identities(channel).get_status(GetStatusRequest {}).await;
    assert!(answer(served) == Answer::Ok);
    // Closing one gives its slot back.
    let [first, second] = held;
    drop(first);
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let channel = fx.channel(None).await;
        let result = raw_call(channel, "/seraf.v1.IdentityService/GetStatus").await;
        if answer(result) == Answer::Refused(Reason::NoCertificate) {
            break;
        }
        assert!(Instant::now() < end, "the slot was not given back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(second);
}

#[tokio::test]
async fn many_runners_behind_one_address_can_handshake_at_once() {
    let fx = fixture();
    let client = fx.runner("ci-1", &web_rules());
    let mut tasks = tokio::task::JoinSet::new();
    // Far more than the 4 or 8 a per-address cap would allow, all from 127.0.0.1.
    for _ in 0..24 {
        let (addr, config) = (fx.addr(), fx.tls(Some(&client)));
        tasks.spawn(async move {
            let channel = connect(addr, config).await.unwrap();
            let mut identities =
                IdentityServiceClient::with_interceptor(channel, Revision::current());
            answer(identities.get_status(GetStatusRequest {}).await)
        });
    }
    while let Some(done) = tasks.join_next().await {
        assert!(done.unwrap() == Answer::Ok, "a runner was refused");
    }
}

#[test]
fn the_unverified_budget_counts_sources_and_gives_slots_back() {
    use super::listener::{Budget, PoolSize};
    use std::net::IpAddr;
    let size = |total, per_source| PoolSize { total, per_source };
    let budget = Budget::new(size(5, 2), size(5, 2));
    let a: IpAddr = "192.0.2.1".parse().unwrap();
    let b: IpAddr = "192.0.2.2".parse().unwrap();
    let held = [budget.take(a, false), budget.take(a, false)];
    assert!(held.iter().all(Option::is_some));
    assert!(
        budget.take(a, false).is_none(),
        "a third slot for one source"
    );
    // Another source is not affected by the first one.
    let other = [budget.take(b, false), budget.take(b, false)];
    assert!(other.iter().all(Option::is_some));
    assert!(budget.in_use() == 4);
    // The total holds as well.
    let last = budget.take("192.0.2.3".parse().unwrap(), false);
    assert!(last.is_some());
    assert!(budget.take("192.0.2.4".parse().unwrap(), false).is_none());
    drop(held);
    assert!(budget.take(a, false).is_some());
    drop(other);
    drop(last);
    // IPv4-mapped IPv6 counts as the IPv4 address, and an IPv6 source as its /56.
    let budget = Budget::new(size(10, 1), size(10, 1));
    let v4 = budget.take(a, false);
    assert!(v4.is_some());
    assert!(
        budget
            .take("::ffff:192.0.2.1".parse().unwrap(), false)
            .is_none()
    );
    let v6 = budget.take("2001:db8::1".parse().unwrap(), false);
    assert!(v6.is_some());
    // Same /56 (the fourth group is 0 to 255 in its first byte) counts as one source.
    assert!(
        budget
            .take("2001:db8:0:ff::2".parse().unwrap(), false)
            .is_none()
    );
    assert!(
        budget
            .take("2001:db8:0:1::1".parse().unwrap(), false)
            .is_none()
    );
    // The next /56 is another source.
    assert!(
        budget
            .take("2001:db8:0:100::1".parse().unwrap(), false)
            .is_some()
    );
}

#[tokio::test]
async fn a_connection_without_a_certificate_is_closed_after_its_lifetime() {
    let fx = fixture_with(|c| c.unverified_lifetime = Duration::from_millis(400));
    let client = fx.runner("ci-1", &web_rules());
    let verified = fx.channel(Some(&client)).await;
    let mut anonymous = raw_tls(&fx, None).await;
    let took = closed_within(&mut anonymous, Duration::from_secs(10))
        .await
        .expect("a connection without a certificate was kept open");
    assert!(
        took >= Duration::from_millis(250),
        "it was closed before its lifetime"
    );
    // A connection with a certificate is not limited that way.
    let served = fx
        .identities(verified)
        .get_status(GetStatusRequest {})
        .await;
    assert!(answer(served) == Answer::Ok);
}

#[tokio::test]
async fn a_connection_open_at_seal_is_cut_after_the_grace_period() {
    use tokio::io::AsyncWriteExt;
    let fx = fixture_with(|c| c.shutdown_grace = Duration::from_millis(400));
    let client = fx.runner("ci-1", &web_rules());
    let mut stream = raw_tls(&fx, Some(&client)).await;
    // The client starts HTTP/2 and never finishes, so the server has nothing to wind up.
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    fx.seal();
    fx.wait_for(Listener::Closed(ListenerReason::Sealed));
    let took = closed_within(&mut stream, Duration::from_secs(10)).await;
    assert!(
        took.is_some(),
        "a connection from before the seal outlived the grace period"
    );
}

#[tokio::test]
async fn enroll_has_its_own_permits_and_callers_without_a_certificate_use_none_of_the_others() {
    use std::convert::Infallible;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;
    use tonic::codegen::http;
    use tower::{Layer, Service, ServiceExt};

    capture_logs();
    let fx = fixture();
    let client = fx.runner("ci-1", &web_rules());
    let shared = Arc::new(super::Shared::new(Arc::clone(&fx.store), None));
    let gate = Arc::new(Notify::new());
    let inside = Arc::new(AtomicUsize::new(0));
    let inner = {
        let (gate, inside) = (Arc::clone(&gate), Arc::clone(&inside));
        service_fn(move |request: http::Request<tonic::body::Body>| {
            let (gate, inside) = (Arc::clone(&gate), Arc::clone(&inside));
            async move {
                if request.uri().path() == ENROLL_PATH {
                    inside.fetch_add(1, Ordering::SeqCst);
                    gate.notified().await;
                }
                Ok::<_, Infallible>(http::Response::new(tonic::body::Body::empty()))
            }
        })
    };
    let service = super::layer::AuthLayer::new(Arc::clone(&shared)).layer(inner);
    let request = |path: &str| {
        let mut request = http::Request::builder()
            .uri(path)
            .header(HEADER_API_REVISION, "1")
            .body(tonic::body::Body::empty())
            .unwrap();
        request.extensions_mut().insert(super::listener::PeerInfo {
            addr: "127.0.0.1:1".parse().unwrap(),
            client_cert: None,
            seat: None,
        });
        request
    };
    // Ten Enroll calls: four get in, the others wait for a permit.
    let mut enrolls = Vec::new();
    for _ in 0..10 {
        let mut service = service.clone();
        let call = request(ENROLL_PATH);
        enrolls.push(tokio::spawn(async move {
            service.ready().await.unwrap().call(call).await.unwrap()
        }));
    }
    let end = Instant::now() + Duration::from_secs(10);
    while inside.load(Ordering::SeqCst) < super::MAX_ENROLLS_IN_FLIGHT {
        assert!(Instant::now() < end, "Enroll calls did not get in");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(inside.load(Ordering::SeqCst) == super::MAX_ENROLLS_IN_FLIGHT);
    assert!(shared.enrolls.available_permits() == 0);

    // Hundreds of calls without a certificate are refused at once and take no permit.
    for _ in 0..200 {
        let mut service = service.clone();
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            service
                .ready()
                .await
                .unwrap()
                .call(request("/seraf.v1.VariableService/ListVariables")),
        )
        .await
        .expect("a call without a certificate waited behind Enroll")
        .unwrap();
        let reason = response
            .headers()
            .get(HEADER_REASON)
            .map(|v| v.to_str().unwrap().to_owned());
        assert!(reason.as_deref() == Some(Reason::NoCertificate.as_str()));
    }
    assert!(shared.calls.available_permits() == super::MAX_IN_FLIGHT);

    // A runner is served while Enroll is saturated.
    let mut authenticated = request("/seraf.v1.IdentityService/GetStatus");
    authenticated
        .extensions_mut()
        .insert(super::listener::PeerInfo {
            addr: "127.0.0.1:1".parse().unwrap(),
            client_cert: Some(client.chain[0].clone()),
            seat: None,
        });
    let mut runner_service = service.clone();
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        runner_service.ready().await.unwrap().call(authenticated),
    )
    .await
    .expect("an authenticated call waited behind Enroll")
    .unwrap();
    assert!(response.headers().get("grpc-status").is_none());
    assert!(shared.calls.available_permits() == super::MAX_IN_FLIGHT);

    // Everything drains once the gate opens.
    for _ in 0..10 {
        gate.notify_waiters();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for call in enrolls {
        tokio::time::timeout(Duration::from_secs(10), call)
            .await
            .expect("an Enroll call never finished")
            .unwrap();
    }
    assert!(shared.enrolls.available_permits() == super::MAX_ENROLLS_IN_FLIGHT);
}

#[tokio::test]
async fn a_failed_access_check_during_a_request_wakes_the_supervisor() {
    use std::sync::Arc as A;
    capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = tampered_store(dir.path());
    let (tx, mut rx) = tokio::sync::watch::channel(super::Signal::default());
    let shared = A::new(super::Shared::new(
        Arc::clone(&store),
        Some(super::Notifier {
            signal: A::new(tx),
            issuers: None,
        }),
    ));
    rx.borrow_and_update();
    let _ = through_shared(&shared, "/seraf.v1.IdentityService/GetStatus", None).await;
    assert!(rx.has_changed().unwrap(), "the supervisor was not woken");

    // A healthy store does not wake it.
    let dir = tempfile::tempdir().unwrap();
    let (healthy, _) = new_store(dir.path());
    let (tx, mut rx) = tokio::sync::watch::channel(super::Signal::default());
    let shared = A::new(super::Shared::new(
        Arc::new(healthy),
        Some(super::Notifier {
            signal: A::new(tx),
            issuers: None,
        }),
    ));
    rx.borrow_and_update();
    let _ = through_shared(&shared, "/seraf.v1.IdentityService/GetStatus", None).await;
    assert!(!rx.has_changed().unwrap());
}

#[tokio::test]
async fn failed_handshakes_do_not_flood_the_log() {
    let fx = fixture();
    let before = log_text().matches("TLS handshake from").count();
    // Sixty clients that speak TLS 1.2 only: each handshake fails.
    for _ in 0..60 {
        let tcp = TcpStream::connect(fx.addr()).await.unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(fx.roots())
            .with_no_client_auth();
        let result = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await;
        assert!(result.is_err());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let lines = log_text().matches("TLS handshake from").count() - before;
    assert!(lines >= 1, "a failed handshake left no line");
    assert!(lines <= 30, "the log was flooded by failed handshakes");
}

// ---------------------------------------------------------------------------
// Test 51: an integrity failure
// ---------------------------------------------------------------------------

/// A store whose access data fails its check: a row was changed while it was closed.
fn tampered_store(dir: &Path) -> (Arc<Store>, Vec<u8>) {
    let ca_der = {
        let (store, ca_der) = new_store(dir);
        store
            .create_identity(&IdentityName::new("ci-1").unwrap(), IdentityKind::Runner)
            .unwrap();
        ca_der
    };
    {
        let conn = rusqlite::Connection::open(dir.join("seraf.db")).unwrap();
        conn.execute("UPDATE identities SET kind = 3 - kind", [])
            .unwrap();
    }
    let store = Store::open(&dir.join("seraf.db")).unwrap();
    store.unseal(&pass()).unwrap();
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    (Arc::new(store), ca_der)
}

/// Runs a request through the layer alone, over a service that answers 200.
async fn through_layer(
    store: &Arc<Store>,
    path: &str,
    cert: Option<CertificateDer<'static>>,
) -> (String, String) {
    let shared = Arc::new(super::Shared::new(Arc::clone(store), None));
    through_shared(&shared, path, cert).await
}

/// The same over a `Shared` the caller made.
async fn through_shared(
    shared: &Arc<super::Shared>,
    path: &str,
    cert: Option<CertificateDer<'static>>,
) -> (String, String) {
    use tonic::codegen::http;
    use tower::{Layer, Service, ServiceExt};
    let ok = service_fn(|_: http::Request<tonic::body::Body>| async {
        Ok::<_, std::convert::Infallible>(http::Response::new(tonic::body::Body::empty()))
    });
    let mut service = super::layer::AuthLayer::new(Arc::clone(shared)).layer(ok);
    let mut request = http::Request::builder()
        .uri(path)
        .header(HEADER_API_REVISION, "1")
        .body(tonic::body::Body::empty())
        .unwrap();
    request.extensions_mut().insert(super::listener::PeerInfo {
        addr: "127.0.0.1:1".parse().unwrap(),
        client_cert: cert,
        seat: None,
    });
    let response = service.ready().await.unwrap().call(request).await.unwrap();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default()
    };
    (header("grpc-status"), header(HEADER_REASON))
}

#[tokio::test]
async fn an_integrity_failure_refuses_every_method_enroll_included() {
    capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let (store, ca_der) = tampered_store(dir.path());
    let internal = i32::from(Code::Internal).to_string();
    for path in all_method_paths() {
        // With no certificate, and with one: the check comes before both.
        for cert in [None, Some(CertificateDer::from(ca_der.clone()))] {
            let (code, reason) = through_layer(&store, &path, cert).await;
            assert!(code == internal, "a method did not answer internal");
            assert!(
                reason == Reason::AccessIntegrity.as_str(),
                "a method did not say access-integrity"
            );
        }
    }
    // The port is not opened for such a store.
    let fx = launch(dir, store, ca_der, |_| {});
    fx.wait_for(Listener::Closed(ListenerReason::AccessFailed));
    assert!(fx.control.status.local_addr().is_none());
}

#[tokio::test]
async fn sealed_comes_before_every_other_check() {
    capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = new_store(dir.path());
    store.seal();
    let store = Arc::new(store);
    for path in all_method_paths() {
        let (code, reason) = through_layer(&store, &path, None).await;
        assert!(code == i32::from(Code::Unavailable).to_string());
        assert!(reason == Reason::Sealed.as_str());
    }
}

#[tokio::test]
async fn the_port_stays_closed_without_a_ca() {
    capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&dir.path().join("seraf.db")).unwrap());
    // A store from before M2: no CA.
    store
        .initialize(&pass(), &RecoveryKey::generate().unwrap(), kdf())
        .unwrap();
    let mut config = ApiConfig::new("127.0.0.1:0".parse().unwrap(), vec![]);
    config.refresh_interval = Duration::from_millis(50);
    let api = start(Arc::clone(&store), config).unwrap();
    let control = api.control();
    control.notifier.poke(true);
    let end = Instant::now() + Duration::from_secs(10);
    while control.status.get() != Listener::Closed(ListenerReason::NoCa) {
        assert!(
            Instant::now() < end,
            "the listener did not report the missing CA"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(control.status.local_addr().is_none());
    assert!(
        log_text()
            .contains("no CA in the store: the runner API stays closed; run `serafd ca init`")
    );
    // `ca init` opens it.
    let (record, key, _) = ca::generate(ca::FIRST_CA_ID, ca::now()).unwrap();
    store.put_ca(&record, &key).unwrap();
    control.notifier.poke(false);
    let end = Instant::now() + Duration::from_secs(10);
    while control.status.get() != Listener::Listening {
        assert!(
            Instant::now() < end,
            "the listener did not open after the CA was made"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[tokio::test]
async fn the_port_stays_closed_when_the_bind_fails() {
    capture_logs();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(&dir.path().join("seraf.db")).unwrap());
    let (record, key, _) = ca::generate(ca::FIRST_CA_ID, ca::now()).unwrap();
    store
        .initialize_with_ca(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            kdf(),
            Some((&record, &key)),
        )
        .unwrap();
    // The address is in use by a listening socket, which SO_REUSEADDR does not override.
    let api = start(Arc::clone(&store), ApiConfig::new(addr, vec![])).unwrap();
    let control = api.control();
    control.notifier.poke(true);
    let end = Instant::now() + Duration::from_secs(10);
    while control.status.get() != Listener::Closed(ListenerReason::BindFailed) {
        assert!(Instant::now() < end, "the bind failure was not reported");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(log_text().contains("cannot listen on"));
    drop(taken);
}

// ---------------------------------------------------------------------------
// Test 52: logs hold no value and no token
// ---------------------------------------------------------------------------

#[tokio::test]
async fn logs_and_messages_never_hold_a_value_or_a_token() {
    let fx = fixture();
    let data = seed(&fx);
    fx.put(
        &Target::Repository(data.repo.clone()),
        "TOKEN_LIKE",
        "value-that-must-not-be-logged-7f3a",
        true,
    );
    let client = fx.runner("ci-1", &web_rules());
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let mut messages = Vec::new();
    let ok = variables
        .get_variable(get_request("TOKEN_LIKE"))
        .await
        .unwrap();
    assert!(ok.into_inner().variable.unwrap().value == "value-that-must-not-be-logged-7f3a");
    for name in ["NO_SUCH", "1BAD"] {
        messages.push(
            variables
                .get_variable(get_request(name))
                .await
                .unwrap_err()
                .message()
                .to_owned(),
        );
    }
    messages.push(
        variables
            .get_variable(GetVariableRequest {
                context: wire_context("hidden", ""),
                name: "HIDDEN_VAR".into(),
                version: None,
            })
            .await
            .unwrap_err()
            .message()
            .to_owned(),
    );
    // An enrollment token goes to Enroll; it must not come back or be logged.
    let key = fx.store.enrollment_token_key().unwrap();
    let mac = TokenMacKey::from_bytes(key.as_bytes());
    let token = EnrollmentToken::generate(
        &mac,
        IdentityId::generate().unwrap(),
        IdentityKind::Runner,
        ca::now(),
        Duration::from_secs(600),
    )
    .unwrap();
    let text = token.token.to_text().expose_secret().to_owned();
    let anonymous = fx.channel(None).await;
    let mut enrollment = EnrollmentServiceClient::with_interceptor(anonymous, Revision::current());
    let status = enrollment
        .enroll(EnrollRequest {
            token: text.clone(),
            csr: vec![1, 2, 3],
        })
        .await
        .unwrap_err();
    messages.push(status.message().to_owned());
    // Renew, for its message (Unenroll succeeds, so it has no message).
    let mut identities = fx.identities(fx.channel(Some(&client)).await);
    messages.push(
        identities
            .renew(RenewRequest { csr: vec![] })
            .await
            .unwrap_err()
            .message()
            .to_owned(),
    );

    let log = log_text();
    for secret in [
        "value-that-must-not-be-logged-7f3a",
        "g-value",
        "s-value",
        "h-value",
        text.as_str(),
    ] {
        assert!(!log.contains(secret), "a secret reached the log");
        assert!(
            messages.iter().all(|m| !m.contains(secret)),
            "a secret reached a message"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 53: GetStatus
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_status_reports_rules_and_the_certificate() {
    let fx = fixture();
    let rules = [
        Rule::Environment {
            repository: Pattern::Any,
            environment: Pattern::Exact(EnvironmentName::new("staging").unwrap()),
            allow_protected: true,
        },
        Rule::Repository(Pattern::Exact(RepositorySlug::new("myapp").unwrap())),
        Rule::Global,
    ];
    let client = fx.runner("ci-1", &rules);
    let mut identities = fx.identities(fx.channel(Some(&client)).await);
    let status = identities
        .get_status(GetStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    let identity = status.identity.unwrap();
    assert!(identity.id == client.id.to_string());
    assert!(identity.name == "ci-1");
    assert!(identity.kind == seraf_proto::v1::IdentityKind::Runner as i32);
    assert!(identity.enrolled_at > 0);
    assert!(identity.expires_at.is_none());
    assert!(
        status.rules
            == [
                "global",
                "repository myapp",
                "environment */staging (protected allowed)"
            ]
    );
    assert!(status.certificate_serial == client.serial.to_vec());
    assert!(status.certificate_state == CertificateState::Current as i32);
    assert!(status.certificate_not_after == client.not_after);
    assert!(status.server_version == env!("CARGO_PKG_VERSION"));
    assert!(status.api_revision == API_REVISION);
}

// ---------------------------------------------------------------------------
// The TLS configuration itself
// ---------------------------------------------------------------------------

#[test]
fn the_logging_verifier_wraps_the_real_one_and_accepts_no_certificate() {
    use rustls::server::danger::ClientCertVerifier;
    let ca = Ca::generate(ca::now()).unwrap();
    let key = {
        let credentials = ca
            .issue_server(seraf_pki::ServerRole::Grpc, &[], ca::now())
            .unwrap();
        super::tls::certified_key(&credentials).unwrap()
    };
    let trust: Vec<CaCertificate> = vec![ca.certificate().clone()];
    let resolver = Arc::new(super::tls::CertResolver::new(key));
    let log = Arc::new(super::ratelimit::LogLimiter::per_minute());
    let config = super::tls::server_config(&trust, resolver, Arc::clone(&log)).unwrap();
    assert!(config.alpn_protocols == [b"h2".to_vec()]);
    assert!(config.max_early_data_size == 0);
    assert!(config.send_tls13_tickets == 0);
    let verifier =
        super::verifier::LoggingClientVerifier::new(Arc::new(rustls::server::NoClientAuth), log);
    assert!(!verifier.offer_client_auth());
}

// Tests 54 to 59: enrollment, renewal and unenrolling.
mod enroll;

// ADR 0023, section 1: the CA set and the cycle in each phase of a planned rollover.
mod rollover;

// ---------------------------------------------------------------------------
// ADR 0023: the CA set, and the cycle after a CA change
// ---------------------------------------------------------------------------

/// A client configuration that trusts exactly `ca_der`, with `client` as its identity.
fn tls_trusting(ca_der: &[u8], client: Option<&Client>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match client {
        Some(c) => builder
            .with_client_auth_cert(c.chain.clone(), c.key.clone_key())
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

/// What `ca replace` does to the store, as the control server does it.
fn replace_all_cas(fx: &Fixture) -> Vec<u8> {
    let plan = fx.store.ca_replace_plan().unwrap();
    let (record, key, summary) = ca::generate(plan.next_ca_id, ca::now()).unwrap();
    let old = plan
        .cas
        .iter()
        .map(|c| (c.ca_id, "sha256:old".to_owned()))
        .collect();
    let ids: Vec<u32> = plan.cas.iter().map(|c| c.ca_id).collect();
    fx.store
        .ca_replace(
            &record,
            &key,
            &ids,
            &seraf_store::CaReplacePins {
                old,
                new: summary.pin.to_string(),
            },
        )
        .unwrap();
    ca::refresh(&fx.store);
    record.cert_der
}

/// The server certificate, if the port answers a handshake right now.
async fn try_server_certificate(addr: SocketAddr) -> Option<CertificateDer<'static>> {
    let tcp = TcpStream::connect(addr).await.ok()?;
    let tls = TlsConnector::from(Arc::new(capture_config()))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .ok()?;
    Some(
        tls.get_ref()
            .1
            .peer_certificates()?
            .first()?
            .clone()
            .into_owned(),
    )
}

/// Waits until the listener serves a server certificate other than `before`: every cycle
/// makes a new server key, so that is a new cycle.
async fn wait_for_a_new_cycle(
    fx: &Fixture,
    before: &CertificateDer<'_>,
) -> CertificateDer<'static> {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        // The address alone says whether the port is open. Asking for the state first and the
        // address after it would fail when the old cycle closes the port in between.
        if let Some(addr) = fx.control.status.local_addr()
            && let Some(now) = try_server_certificate(addr).await
            && spki(&now) != spki(before)
        {
            return now;
        }
        assert!(Instant::now() < end, "the listener did not restart");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[test]
fn the_ca_set_has_roots_for_client_certificates_and_a_bundle_for_runners() {
    let fx = fixture();
    let active = pki::load(&fx.store, ca::now_secs()).unwrap();
    assert!(active.issuer_id == ca::FIRST_CA_ID);
    assert!(active.roots.len() == 1 && active.bundle.len() == 1);
    assert!(active.epoch == vec![(1, seraf_store::CaState::Active, true)]);

    // A CA that is prepared signs nothing yet: runners are told to trust it, and the
    // handshake does not.
    let (mut record, key, _) = ca::generate(2, ca::now()).unwrap();
    record.state = seraf_store::CaState::Next;
    fx.store
        .ca_rotate(
            &record,
            &key,
            &[1],
            &seraf_store::CaReplacePins {
                old: vec![(1, "sha256:test1".to_owned())],
                new: "sha256:test2".to_owned(),
            },
        )
        .unwrap();
    let set = pki::load(&fx.store, ca::now_secs()).unwrap();
    assert!(set.issuer_id == 1, "only the active CA signs");
    assert!(set.roots.len() == 1, "next is not a root");
    assert!(set.bundle.len() == 2, "the bundle is active + next");
    assert!(set.roots[0].der() == active.roots[0].der());
    assert!(set.bundle[1].der().as_ref() == record.cert_der.as_slice());
    assert!(set.epoch.len() == 2);
}

#[tokio::test]
async fn a_certificate_from_the_next_ca_is_refused_by_the_handshake() {
    let fx = fixture();
    let before = server_certificate(fx.addr()).await;
    let (mut record, key, _) = ca::generate(2, ca::now()).unwrap();
    record.state = seraf_store::CaState::Next;
    fx.store
        .ca_rotate(
            &record,
            &key,
            &[1],
            &seraf_store::CaReplacePins {
                old: vec![(1, "sha256:test1".to_owned())],
                new: "sha256:test2".to_owned(),
            },
        )
        .unwrap();
    // Any control request pokes the supervisor; the new CA ends the cycle.
    fx.poke(false);
    wait_for_a_new_cycle(&fx, &before).await;

    let next = ca::rebuild(&record, &key).unwrap();
    let subject = keypair_p384();
    let csr = CertificateParams::default()
        .serialize_request(&subject)
        .unwrap();
    let csr = VerifiedCsr::from_der(csr.der().as_ref()).unwrap();
    let issued = next
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: IdentityId::generate().unwrap(),
                kind: IdentityKind::Runner,
                name: &IdentityName::new("early").unwrap(),
                not_after_cap: None,
            },
            ca::now(),
        )
        .unwrap();
    let config = client_with(&fx, &subject, vec![issued.der]);
    assert!(
        refused_by_tls(&probe(&fx, config).await),
        "a certificate of the next CA was served"
    );
    // The active CA's runners are still served.
    let runner = fx.runner("ci-1", &web_rules());
    let channel = fx.channel(Some(&runner)).await;
    assert!(answer(fx.identities(channel).get_status(GetStatusRequest {}).await) == Answer::Ok);
}

#[tokio::test]
async fn a_ca_replace_restarts_the_cycle_and_old_runner_certificates_are_refused() {
    let fx = fixture();
    let old_runner = fx.runner("ci-1", &web_rules());
    let channel = fx.channel(Some(&old_runner)).await;
    let mut identities = fx.identities(channel);
    assert!(answer(identities.get_status(GetStatusRequest {}).await) == Answer::Ok);
    let before = server_certificate(fx.addr()).await;

    // Nothing but the replace changes: the cycle sees the new CA set by itself, even
    // without a key-changing request.
    let new_der = replace_all_cas(&fx);
    fx.poke(false);
    // The server certificate comes from the new CA only.
    let after = wait_for_a_new_cycle(&fx, &before).await;
    let new_ca = CaCertificate::from_der(&new_der).unwrap();
    let old_ca = CaCertificate::from_der(&fx.ca_der).unwrap();
    assert!(new_ca.issued(&after) && !old_ca.issued(&after));
    assert!(new_ca.issued(&after) && spki(&before) != spki(&after));

    // The connection of the old cycle ends after the grace period.
    let end = Instant::now() + Duration::from_secs(20);
    while answer(identities.get_status(GetStatusRequest {}).await) == Answer::Ok {
        assert!(
            Instant::now() < end,
            "a connection of the old cycle stayed open"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A client that trusts the new CA and shows the old certificate is refused in the
    // handshake, and a client that still trusts the old CA does not trust the server.
    let config = tls_trusting(&new_der, Some(&old_runner));
    assert!(
        refused_by_tls(&probe(&fx, config).await),
        "an old runner certificate was served after the replace"
    );
    let config = tls_trusting(&fx.ca_der, Some(&old_runner));
    assert!(
        refused_by_tls(&probe(&fx, config).await),
        "a client that trusts the old CA connected"
    );

    // A runner that enrolls again under the new CA is served.
    let new_runner = fx.runner("ci-2", &web_rules());
    let config = tls_trusting(&new_der, Some(&new_runner));
    let channel = fx.channel_with(config).await.unwrap();
    assert!(answer(fx.identities(channel).get_status(GetStatusRequest {}).await) == Answer::Ok);
}

// Variable lifecycle: a withheld variable is answered as a missing one (ADR 0024).
mod lifecycle;

// Long lists: built one entry at a time and sent from the encoded bytes.
mod lists;

// Value formats on the runner API (ADR 0026).
mod formats;

// v0.5.0: the limit on requests in progress per identity, and the retry hint.
mod limits;

// No new connections while keys are derived, and the limit per connection.
mod door;

// The note of a variable never reaches a runner (ADR 0028).
mod notes;

// ADR 0027: the runner API accepts job tokens.
mod job_token;
