//! A mock OIDC issuer for tests, in the test process: discovery and key documents over TLS with
//! a test root, keys that tests replace, faults that tests switch on, a request counter, and a
//! function that signs a token from given claims.
//!
//! It exists in test builds only. Nothing is read from or written to a file: the TLS
//! certificates and the signing keys are generated when a test starts, so no key and no token
//! is recorded anywhere. Names resolve to the loopback address through [`FixedResolver`], so no
//! test touches a name server or the network.
//!
//! # Routes
//!
//! Any path that ends in `/.well-known/openid-configuration` is a discovery document; the part
//! before that is the tenant's base path (`/org` for an issuer `https://issuer.test:PORT/org`).
//! Any path whose last segment is `keys` is the key set. Everything else is a 404. One server
//! therefore serves any number of issuers, which differ only by their base path.
//!
//! The discovery document says `issuer` is the origin plus the base path, and `jwks_uri` is that
//! plus `/keys`, unless a test sets either of them.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RsaKeyPair,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair as CertKey, KeyUsagePurpose,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::version::{TLS12, TLS13};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use seraf_oidc::Algorithm;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::outbound::address::Resolver;
use crate::outbound::client::{Client, Limits};

/// The names the mock's certificate is valid for.
pub(crate) const NAMES: [&str; 4] = ["issuer.test", "keys.test", "evil.test", "other.test"];

/// A resolver that gives the loopback address for every name.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FixedResolver;

impl Resolver for FixedResolver {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }
}

/// A signing key of the mock issuer.
pub(crate) struct MockKey {
    /// The key id, as in the token header and the key set.
    pub(crate) kid: String,
    inner: Inner,
}

enum Inner {
    Rsa(RsaKeyPair),
    Ec { pair: EcdsaKeyPair },
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

impl MockKey {
    /// A new RSA key of 2048 bits, for RS256 and PS256.
    pub(crate) fn rsa(kid: &str) -> Arc<Self> {
        Arc::new(Self {
            kid: kid.to_owned(),
            inner: Inner::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).expect("RSA key")),
        })
    }

    /// A new P-256 key, for ES256.
    pub(crate) fn ec(kid: &str) -> Arc<Self> {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("EC key");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("EC key");
        Arc::new(Self {
            kid: kid.to_owned(),
            inner: Inner::Ec { pair },
        })
    }

    /// The public key as an entry of a key set.
    pub(crate) fn jwk(&self) -> String {
        match &self.inner {
            Inner::Rsa(pair) => {
                let public = pair.public_key();
                format!(
                    r#"{{"kty":"RSA","kid":"{}","use":"sig","n":"{}","e":"{}"}}"#,
                    self.kid,
                    b64(public.modulus().big_endian_without_leading_zero()),
                    b64(public.exponent().big_endian_without_leading_zero()),
                )
            }
            Inner::Ec { pair } => {
                let point = pair.public_key().as_ref().to_vec();
                format!(
                    r#"{{"kty":"EC","crv":"P-256","kid":"{}","use":"sig","x":"{}","y":"{}"}}"#,
                    self.kid,
                    b64(&point[1..33]),
                    b64(&point[33..]),
                )
            }
        }
    }

    /// A compact token with the given header algorithm and claims (raw JSON text), signed
    /// with this key. The algorithm must suit the key; it is not checked, so that a test can
    /// build a token that does not.
    pub(crate) fn sign(&self, alg: Algorithm, claims_json: &str) -> String {
        let header = format!(
            r#"{{"alg":"{}","kid":"{}","typ":"JWT"}}"#,
            alg.name(),
            self.kid
        );
        let input = format!("{}.{}", b64(header.as_bytes()), b64(claims_json.as_bytes()));
        let rng = SystemRandom::new();
        let signature = match (&self.inner, alg) {
            (Inner::Rsa(pair), Algorithm::Rs256 | Algorithm::Ps256) => {
                let scheme: &'static dyn signature::RsaEncoding = if alg == Algorithm::Rs256 {
                    &signature::RSA_PKCS1_SHA256
                } else {
                    &signature::RSA_PSS_SHA256
                };
                let mut out = vec![0_u8; pair.public_modulus_len()];
                pair.sign(scheme, &rng, input.as_bytes(), &mut out)
                    .expect("RSA signature");
                out
            }
            (Inner::Ec { pair }, _) => pair
                .sign(&rng, input.as_bytes())
                .expect("EC signature")
                .as_ref()
                .to_vec(),
            // An RSA key asked for ES256: a garbage signature, which no key accepts.
            (Inner::Rsa(_), Algorithm::Es256) => vec![0_u8; 64],
        };
        format!("{input}.{}", b64(&signature))
    }
}

/// The claims of a plain job token, as JSON text: `iss`, `aud`, `iat` (now), `exp` (ten minutes
/// on), and the claims the tests' claim map needs.
pub(crate) fn claims(issuer: &str, audience: &str, now: u64) -> String {
    format!(
        r#"{{"iss":"{issuer}","aud":"{audience}","sub":"job","iat":{now},"exp":{},"repository_id":"repo-1","ref":"refs/heads/main"}}"#,
        now + 600
    )
}

/// What goes wrong with an answer. Set per endpoint.
#[derive(Clone, Debug)]
pub(crate) enum Fault {
    /// Answers with this status and a small body.
    Status(u16),
    /// A `302` to another path of the same server. A client that followed it would succeed.
    Redirect,
    /// Waits this long, then answers as usual.
    Delay(Duration),
    /// Never answers until [`MockIssuer::release`], then answers as usual.
    Hang,
    /// A valid document padded with spaces to exactly this many bytes.
    Padded(usize),
    /// Status 200 with a body that is not JSON.
    Garbage,
    /// The head promises more body than comes, then the connection ends.
    Truncated,
}

#[derive(Default)]
struct Config {
    keys: Vec<Arc<MockKey>>,
    issuer: Option<String>,
    jwks_uri: Option<String>,
    discovery_fault: Option<Fault>,
    keys_fault: Option<Fault>,
    discovery_body: Option<Vec<u8>>,
    keys_body: Option<Vec<u8>>,
}

struct Shared {
    config: Mutex<Config>,
    origin: String,
    discovery_requests: AtomicUsize,
    key_requests: AtomicUsize,
    active: AtomicUsize,
    max_active: AtomicUsize,
    hung: AtomicUsize,
    release: watch::Sender<bool>,
}

/// The mock issuer. Dropping it stops the server.
pub(crate) struct MockIssuer {
    shared: Arc<Shared>,
    root: CertificateDer<'static>,
    runtime: Option<tokio::runtime::Runtime>,
}

const DISCOVERY_SUFFIX: &str = "/.well-known/openid-configuration";

impl MockIssuer {
    /// Starts a server with one RSA key (`kid` "key-1") and no faults.
    pub(crate) fn start() -> Self {
        Self::start_with(vec![MockKey::rsa("key-1")])
    }

    /// Starts a server that serves the given keys.
    pub(crate) fn start_with(keys: Vec<Arc<MockKey>>) -> Self {
        let ca_key = CertKey::generate().expect("CA key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = ca_params.self_signed(&ca_key).expect("CA");
        let issuer = Issuer::new(ca_params, &ca_key);
        let leaf_key = CertKey::generate().expect("leaf key");
        let leaf = CertificateParams::new(
            NAMES
                .iter()
                .map(|n| (*n).to_owned())
                .collect::<Vec<String>>(),
        )
        .expect("leaf params")
        .signed_by(&leaf_key, &issuer)
        .expect("leaf");
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13, &TLS12])
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        // Bound here, outside any runtime, so that a test may start the mock from async code.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        listener
            .set_nonblocking(true)
            .expect("non-blocking listener");
        let port = listener.local_addr().expect("address").port();
        let shared = Arc::new(Shared {
            config: Mutex::new(Config {
                keys,
                ..Config::default()
            }),
            origin: format!("https://issuer.test:{port}"),
            discovery_requests: AtomicUsize::new(0),
            key_requests: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            hung: AtomicUsize::new(0),
            release: watch::channel(false).0,
        });
        let state = Arc::clone(&shared);
        runtime.spawn(async move {
            let Ok(listener) = TcpListener::from_std(listener) else {
                return;
            };
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, state) = (acceptor.clone(), Arc::clone(&state));
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    serve(tls, &state).await;
                });
            }
        });
        Self {
            shared,
            root: ca.der().clone(),
            runtime: Some(runtime),
        }
    }

    /// `https://issuer.test:PORT`, without a path.
    pub(crate) fn origin(&self) -> &str {
        &self.shared.origin
    }

    /// The origin plus `path` (which starts with `/`, or is empty): an issuer URL.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.shared.origin)
    }

    /// The test root that the client must trust.
    pub(crate) fn root(&self) -> CertificateDer<'static> {
        self.root.clone()
    }

    /// A client for tests that trusts this server and resolves every name to it. The default
    /// timeouts apply.
    pub(crate) fn client(&self) -> Client {
        Client::for_tests(Arc::new(FixedResolver), Limits::DEFAULT, Some(self.root()))
            .expect("client")
    }

    /// A client for tests with a resolver of the test's choice.
    pub(crate) fn client_with(&self, resolver: Arc<dyn Resolver>) -> Client {
        Client::for_tests(resolver, Limits::DEFAULT, Some(self.root())).expect("client")
    }

    fn config(&self) -> std::sync::MutexGuard<'_, Config> {
        self.shared
            .config
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the keys the key set holds.
    pub(crate) fn set_keys(&self, keys: Vec<Arc<MockKey>>) {
        self.config().keys = keys;
    }

    /// Sets what the discovery document says `issuer` is. `None`: the origin plus base path.
    pub(crate) fn set_issuer(&self, issuer: Option<&str>) {
        self.config().issuer = issuer.map(str::to_owned);
    }

    /// Sets what the discovery document says `jwks_uri` is. `None`: the usual one.
    pub(crate) fn set_jwks_uri(&self, uri: Option<&str>) {
        self.config().jwks_uri = uri.map(str::to_owned);
    }

    /// Switches a fault of the discovery endpoint on or off.
    pub(crate) fn set_discovery_fault(&self, fault: Option<Fault>) {
        self.config().discovery_fault = fault;
    }

    /// Switches a fault of the key endpoint on or off.
    pub(crate) fn set_keys_fault(&self, fault: Option<Fault>) {
        self.config().keys_fault = fault;
    }

    /// Switches the same fault on or off for both endpoints.
    pub(crate) fn set_fault(&self, fault: Option<Fault>) {
        let mut config = self.config();
        config.discovery_fault.clone_from(&fault);
        config.keys_fault = fault;
    }

    /// Serves these exact bytes instead of the discovery document. `None`: the usual one.
    pub(crate) fn set_discovery_body(&self, body: Option<&[u8]>) {
        self.config().discovery_body = body.map(<[u8]>::to_vec);
    }

    /// Serves these exact bytes instead of the key set. `None`: the usual one.
    pub(crate) fn set_keys_body(&self, body: Option<&[u8]>) {
        self.config().keys_body = body.map(<[u8]>::to_vec);
    }

    /// The key with this id, if the key set holds it.
    pub(crate) fn key(&self, kid: &str) -> Option<Arc<MockKey>> {
        self.config().keys.iter().find(|k| k.kid == kid).cloned()
    }

    /// Signs a token with the key `kid` (which must be in the key set).
    pub(crate) fn sign(&self, kid: &str, alg: Algorithm, claims_json: &str) -> String {
        self.key(kid)
            .expect("a key of the mock")
            .sign(alg, claims_json)
    }

    /// How many discovery documents were asked for (answered or not).
    pub(crate) fn discovery_requests(&self) -> usize {
        self.shared.discovery_requests.load(Ordering::SeqCst)
    }

    /// How many key sets were asked for.
    pub(crate) fn key_requests(&self) -> usize {
        self.shared.key_requests.load(Ordering::SeqCst)
    }

    /// How many requests of either kind arrived.
    pub(crate) fn requests(&self) -> usize {
        self.discovery_requests() + self.key_requests()
    }

    /// The most requests that were being served at the same time.
    pub(crate) fn max_active(&self) -> usize {
        self.shared.max_active.load(Ordering::SeqCst)
    }

    /// How many requests are held right now by [`Fault::Hang`].
    pub(crate) fn hung(&self) -> usize {
        self.shared.hung.load(Ordering::SeqCst)
    }

    /// Lets the requests held by [`Fault::Hang`] go on, and those that come later.
    pub(crate) fn release(&self) {
        self.shared.release.send_replace(true);
    }
}

impl Drop for MockIssuer {
    fn drop(&mut self) {
        // Held requests end with the runtime; nothing waits for them.
        self.shared.release.send_replace(true);
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

enum Kind {
    Discovery { base: String },
    Keys,
    Other,
}

fn route(path: &str) -> Kind {
    let path = path.split('?').next().unwrap_or(path);
    if let Some(base) = path.strip_suffix(DISCOVERY_SUFFIX) {
        Kind::Discovery {
            base: base.to_owned(),
        }
    } else if path.rsplit('/').next() == Some("keys") {
        Kind::Keys
    } else {
        Kind::Other
    }
}

struct ActiveGuard<'a>(&'a Shared);

impl<'a> ActiveGuard<'a> {
    fn enter(shared: &'a Shared) -> Self {
        let now = shared.active.fetch_add(1, Ordering::SeqCst) + 1;
        shared.max_active.fetch_max(now, Ordering::SeqCst);
        Self(shared)
    }
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What to write back.
struct Reply {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
    /// The `Content-Length` to promise, if it is not the body's.
    promise: Option<usize>,
    /// Close below TLS, without `close_notify`.
    cut: bool,
}

impl Reply {
    fn ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            location: None,
            body,
            promise: None,
            cut: false,
        }
    }
}

async fn serve(mut tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>, shared: &Shared) {
    let mut head = Vec::new();
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut chunk = [0_u8; 1024];
        match tls.read(&mut chunk).await {
            Ok(n) if n > 0 => head.extend_from_slice(&chunk[..n]),
            _ => return,
        }
        if head.len() > 16 * 1024 {
            return;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let path = text
        .lines()
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .unwrap_or("/")
        .to_owned();
    let _active = ActiveGuard::enter(shared);
    let reply = answer(shared, &path).await;
    let mut out = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", reply.status).into_bytes();
    if let Some(location) = &reply.location {
        out.extend_from_slice(format!("Location: {location}\r\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            reply.promise.unwrap_or(reply.body.len())
        )
        .as_bytes(),
    );
    out.extend_from_slice(&reply.body);
    if tls.write_all(&out).await.is_err() || tls.flush().await.is_err() {
        return;
    }
    if reply.cut {
        let _ = tls.get_mut().0.shutdown().await;
    } else {
        let _ = tls.shutdown().await;
    }
}

async fn answer(shared: &Shared, path: &str) -> Reply {
    let kind = route(path);
    let fault = {
        let config = shared.config.lock().unwrap_or_else(PoisonError::into_inner);
        match kind {
            Kind::Discovery { .. } => {
                shared.discovery_requests.fetch_add(1, Ordering::SeqCst);
                config.discovery_fault.clone()
            }
            Kind::Keys => {
                shared.key_requests.fetch_add(1, Ordering::SeqCst);
                config.keys_fault.clone()
            }
            Kind::Other => return not_found(),
        }
    };
    match fault {
        None => {}
        Some(Fault::Status(status)) => {
            return Reply {
                status,
                ..Reply::ok(b"{}".to_vec())
            };
        }
        Some(Fault::Redirect) => {
            return Reply {
                status: 302,
                location: Some(format!("{}/redirected/keys", shared.origin)),
                ..Reply::ok(Vec::new())
            };
        }
        Some(Fault::Delay(delay)) => tokio::time::sleep(delay).await,
        Some(Fault::Hang) => {
            shared.hung.fetch_add(1, Ordering::SeqCst);
            let mut released = shared.release.subscribe();
            let _ = released.wait_for(|done| *done).await;
            shared.hung.fetch_sub(1, Ordering::SeqCst);
        }
        Some(Fault::Padded(len)) => {
            let mut body = document(shared, &kind);
            body.resize(len.max(body.len()), b' ');
            return Reply::ok(body);
        }
        Some(Fault::Garbage) => return Reply::ok(b"this is not json".to_vec()),
        Some(Fault::Truncated) => {
            return Reply {
                promise: Some(4096),
                cut: true,
                ..Reply::ok(b"{\"keys\":[".to_vec())
            };
        }
    }
    Reply::ok(document(shared, &kind))
}

fn not_found() -> Reply {
    Reply {
        status: 404,
        ..Reply::ok(b"{}".to_vec())
    }
}

/// The usual body of an endpoint, or the bytes a test set in its place.
fn document(shared: &Shared, kind: &Kind) -> Vec<u8> {
    let config = shared.config.lock().unwrap_or_else(PoisonError::into_inner);
    match kind {
        Kind::Discovery { base } => config.discovery_body.clone().unwrap_or_else(|| {
            let issuer = config
                .issuer
                .clone()
                .unwrap_or_else(|| format!("{}{base}", shared.origin));
            let jwks_uri = config
                .jwks_uri
                .clone()
                .unwrap_or_else(|| format!("{}{base}/keys", shared.origin));
            format!(
                r#"{{"issuer":"{issuer}","jwks_uri":"{jwks_uri}","scopes_supported":["openid"]}}"#
            )
            .into_bytes()
        }),
        Kind::Keys => config.keys_body.clone().unwrap_or_else(|| {
            let keys: Vec<String> = config.keys.iter().map(|k| k.jwk()).collect();
            format!(r#"{{"keys":[{}]}}"#, keys.join(",")).into_bytes()
        }),
        Kind::Other => Vec::new(),
    }
}
