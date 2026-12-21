//! The webhook against local receivers: a signed message over TLS with a test CA, the
//! address checks, rebinding, redirects, slow and oversized answers, retries and the secret
//! staying out of logs and audit.
//!
//! The receivers listen on loopback, which the address checks never allow, and trust a test
//! CA: both only through [`Client::for_tests`], which exists in test builds only.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::version::{TLS12, TLS13};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use seraf_auth::audit::Actor;
use seraf_core::{SecretValue, VariableName};
use seraf_store::{
    AttemptOutcome, Delivery, ExpirySpec, KdfParams, LifecycleChange, NewSecret, Passphrase,
    RecoveryKey, Reminders, SecuredChoice, Store, Target, TargetName,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::address::Resolver;
use super::client::{Limits, Reason};
use super::{Service, TestOutcome, WebhookSink, payload, sign};
use crate::notify::{Clock, Notifier, Schedule, Stop};

const DAY: i64 = 86_400;
const PASS: &[u8] = b"a long enough test passphrase";
/// A token in the URL's path and query, which must never be logged or audited.
const PATH_TOKEN: &str = "sekret-path-token-77";

// ---- the receiver ----

#[derive(Clone)]
enum Behavior {
    Status(u16),
    Redirect(u16, String),
    RetryAfter(u16, String),
    Hang,
    HugeHeaders,
    HugeBody,
    Garbage,
    /// Answers 200 after this long.
    Slow(Duration),
    /// Answers 200 once the flag is set.
    Gate(Arc<AtomicBool>),
    /// Calls this for each request, then answers 200.
    OnRequest(Arc<dyn Fn() + Send + Sync>),
}

#[derive(Clone, Debug)]
struct Seen {
    request_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct Receiver {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    _runtime: tokio::runtime::Runtime,
}

impl Receiver {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn spawn_receiver(behavior: Behavior, tls: Option<Arc<ServerConfig>>) -> Receiver {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let acceptor = tls.map(TlsAcceptor::from);
    let log = Arc::clone(&seen);
    runtime.spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (log, behavior, acceptor) = (Arc::clone(&log), behavior.clone(), acceptor.clone());
            tokio::spawn(async move {
                match acceptor {
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(tcp).await {
                            serve(stream, behavior, log).await;
                        }
                    }
                    None => serve(tcp, behavior, log).await,
                }
            });
        }
    });
    Receiver {
        addr,
        seen,
        _runtime: runtime,
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    behavior: Behavior,
    log: Arc<Mutex<Vec<Seen>>>,
) {
    let mut buf = Vec::new();
    let head_end = loop {
        let mut chunk = [0_u8; 1024];
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < length {
        let mut chunk = [0_u8; 1024];
        let Ok(n) = stream.read(&mut chunk).await else {
            break;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    log.lock().unwrap().push(Seen {
        request_line,
        headers,
        body,
    });
    let simple = |code: u16, extra: &str| {
        format!("HTTP/1.1 {code} X\r\n{extra}Content-Length: 2\r\nConnection: close\r\n\r\nok")
    };
    match behavior {
        Behavior::Status(code) => {
            let _ = stream.write_all(simple(code, "").as_bytes()).await;
        }
        Behavior::Redirect(code, to) => {
            let _ = stream
                .write_all(simple(code, &format!("Location: {to}\r\n")).as_bytes())
                .await;
        }
        Behavior::RetryAfter(code, value) => {
            let _ = stream
                .write_all(simple(code, &format!("Retry-After: {value}\r\n")).as_bytes())
                .await;
        }
        Behavior::Hang => tokio::time::sleep(Duration::from_secs(30)).await,
        Behavior::HugeHeaders => {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nX-Pad: ").await;
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..160 {
                if stream.write_all(&chunk).await.is_err() {
                    return;
                }
            }
            let _ = stream.write_all(b"\r\n\r\n").await;
        }
        Behavior::HugeBody => {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10485760\r\n\r\n")
                .await;
            let chunk = vec![b'b'; 64 * 1024];
            for _ in 0..160 {
                if stream.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        }
        Behavior::Garbage => {
            let _ = stream.write_all(b"this is not http\r\n\r\n").await;
        }
        Behavior::Slow(wait) => {
            tokio::time::sleep(wait).await;
            let _ = stream.write_all(simple(200, "").as_bytes()).await;
        }
        Behavior::Gate(open) => {
            while !open.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = stream.write_all(simple(200, "").as_bytes()).await;
        }
        Behavior::OnRequest(call) => {
            call();
            let _ = stream.write_all(simple(200, "").as_bytes()).await;
        }
    }
    let _ = stream.shutdown().await;
}

// ---- the test CA ----

struct Pki {
    ca: CertificateDer<'static>,
    server: Arc<ServerConfig>,
}

/// A CA and a server certificate for `name`, signed by it.
fn pki(name: &str) -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, &ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let server = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13, &TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key)
        .unwrap();
    Pki {
        ca: ca.der().clone(),
        server: Arc::new(server),
    }
}

// ---- the resolver ----

/// Resolves like `getaddrinfo`: on a blocking thread that cannot be cancelled, for as long
/// as it takes (here 8 seconds), whatever timeout the caller applies.
struct StuckResolver;

impl Resolver for StuckResolver {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async {
            tokio::task::spawn_blocking(|| {
                std::thread::sleep(Duration::from_secs(8));
                Vec::new()
            })
            .await
            .map_err(io::Error::other)
        })
    }
}

/// Answers each call with the next list; the last one repeats.
struct FakeResolver {
    answers: Vec<Vec<IpAddr>>,
    calls: AtomicUsize,
}

impl FakeResolver {
    fn new(answers: &[&[&str]]) -> Arc<Self> {
        Arc::new(Self {
            answers: answers
                .iter()
                .map(|a| a.iter().map(|ip| ip.parse().unwrap()).collect())
                .collect(),
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Resolver for FakeResolver {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .answers
                .get(n)
                .or(self.answers.last())
                .cloned()
                .unwrap_or_default())
        })
    }
}

// ---- the world ----

const LOOPBACK: &[&str] = &["127.0.0.1"];

/// A clock the test moves.
#[derive(Clone, Default)]
struct ManualClock {
    wall: Arc<AtomicI64>,
    mono_secs: Arc<AtomicI64>,
}

impl ManualClock {
    fn set(&self, wall: i64) {
        // Every move is a long way on the monotonic clock too, so the scheduler's tick is due.
        self.wall.store(wall, Ordering::SeqCst);
        self.mono_secs.fetch_add(3_600, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn wall(&self) -> i64 {
        self.wall.load(Ordering::SeqCst)
    }

    fn mono(&self) -> Duration {
        Duration::from_secs(u64::try_from(self.mono_secs.load(Ordering::SeqCst)).unwrap())
    }
}

fn limits() -> Limits {
    Limits {
        resolve: Duration::from_secs(2),
        connect_each: Duration::from_secs(2),
        connect_total: Duration::from_secs(4),
        exchange: Duration::from_secs(5),
    }
}

fn store() -> Store {
    let store = Store::open_in_memory().unwrap();
    store
        .initialize(
            &Passphrase::from_bytes(PASS).unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store
}

struct World {
    store: Arc<Store>,
    service: Arc<Service>,
    clock: ManualClock,
    resolver: Arc<FakeResolver>,
    receiver: Receiver,
    secret: NewSecret,
    port: u16,
}

impl World {
    /// A store with a webhook set to the receiver over TLS (`https://hooks.test:PORT/...`).
    fn tls(behavior: Behavior, limits: Limits) -> Self {
        Self::tls_on(Arc::new(store()), behavior, limits)
    }

    /// As [`World::tls`], on a store the test made.
    fn tls_on(store: Arc<Store>, behavior: Behavior, limits: Limits) -> Self {
        let pki = pki("hooks.test");
        let receiver = spawn_receiver(behavior, Some(Arc::clone(&pki.server)));
        Self::build_on(
            store,
            receiver,
            Some(pki.ca),
            limits,
            FakeResolver::new(&[LOOPBACK]),
            |port| {
                (
                    format!("https://hooks.test:{port}/hook/{PATH_TOKEN}?token={PATH_TOKEN}"),
                    false,
                )
            },
        )
    }

    fn build(
        receiver: Receiver,
        root: Option<CertificateDer<'static>>,
        limits: Limits,
        resolver: Arc<FakeResolver>,
        url: impl FnOnce(u16) -> (String, bool),
    ) -> Self {
        Self::build_on(Arc::new(store()), receiver, root, limits, resolver, url)
    }

    fn build_on(
        store: Arc<Store>,
        receiver: Receiver,
        root: Option<CertificateDer<'static>>,
        limits: Limits,
        resolver: Arc<FakeResolver>,
        url: impl FnOnce(u16) -> (String, bool),
    ) -> Self {
        let clock = ManualClock::default();
        clock.wall.store(1_900_000_000, Ordering::SeqCst);
        let service_clock = Arc::clone(&clock.wall);
        let service = Arc::new(
            Service::for_tests(
                Arc::clone(&resolver) as Arc<dyn Resolver>,
                limits,
                root,
                move || service_clock.load(Ordering::SeqCst),
            )
            .unwrap(),
        );
        let port = receiver.addr.port();
        let (url, internal) = url(port);
        let secret = store
            .webhook_set_as(&Actor::Container, &url, internal)
            .unwrap()
            .secret
            .unwrap();
        Self {
            store,
            service,
            clock,
            resolver,
            receiver,
            secret,
            port,
        }
    }

    fn key(&self) -> Vec<u8> {
        Base64::decode_vec(&self.secret.expose()["whsec_".len()..]).unwrap()
    }

    /// A global variable that expires `days` from the clock, with the 7-day reminder.
    fn variable(&self, name: &str, days: i64) -> i64 {
        let n = VariableName::new(name).unwrap();
        self.store
            .put_variable(
                &Target::Global,
                &n,
                &SecretValue::new("a-secret-value".to_owned()).unwrap(),
                SecuredChoice::Keep,
            )
            .unwrap();
        // The lifecycle is written with the real clock: the expiry must be in its future.
        let real = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let expires_at = real + days * DAY;
        self.store
            .set_variable_lifecycle_as(
                &Actor::Container,
                &TargetName::Global,
                &n,
                &LifecycleChange {
                    expiry: ExpirySpec::At(expires_at),
                    reminders: Some(Reminders::from_days(&[7]).unwrap()),
                    ..LifecycleChange::default()
                },
            )
            .unwrap();
        expires_at
    }

    fn notifier(&self) -> Notifier<ManualClock, WebhookSink> {
        Notifier::new(
            self.clock.clone(),
            WebhookSink::new(Arc::clone(&self.service)),
            Schedule::default(),
        )
    }
}

fn history(store: &Store) -> Vec<seraf_store::DeliveryRecord> {
    store.deliveries(100).unwrap()
}

fn audit_text(store: &Store) -> String {
    store
        .audit_events(2000)
        .unwrap()
        .iter()
        .map(|e| format!("{} {} {} {:?}", e.actor, e.action, e.detail, e.subject))
        .collect::<Vec<_>>()
        .join("\n")
}

// ---- a message over TLS ----

#[test]
fn a_test_outcome_carries_the_structured_reason_and_status() {
    // Delivered.
    let w = World::tls(Behavior::Status(200), limits());
    let TestOutcome::Done {
        delivered,
        reason,
        http,
        ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert_eq!((delivered, reason, http), (true, None, Some(200)));
    // A refused address: no status.
    let receiver = spawn_receiver(Behavior::Status(200), None);
    let w = World::build(
        receiver,
        None,
        limits(),
        FakeResolver::new(&[&["10.0.4.7"]]),
        |port| (format!("https://hooks.test:{port}/x"), false),
    );
    let TestOutcome::Done {
        delivered,
        reason,
        http,
        ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert_eq!(
        (delivered, reason, http),
        (false, Some("blocked_address"), None)
    );
    // HTTP 500.
    let w = World::tls(Behavior::Status(500), limits());
    let TestOutcome::Done {
        delivered,
        reason,
        http,
        ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert_eq!(
        (delivered, reason, http),
        (false, Some("http_status"), Some(500))
    );
    // A second test at once is rate limited: its own variant, no network fields.
    assert!(matches!(
        w.service.test(&w.store, &Actor::Container),
        TestOutcome::TooSoon { wait_secs } if wait_secs > 0
    ));
}

#[test]
fn every_reason_code_is_written_with_underscores() {
    use super::client::Reason::*;
    for r in [
        Blocked,
        DnsFailed,
        ConnectFailed,
        Timeout,
        TlsFailed,
        BadResponse,
        HttpStatus,
        Redirect,
        UrlInvalid,
        Internal,
    ] {
        assert!(!r.code().contains('-'), "{}", r.code());
        assert!(
            r.code()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{}",
            r.code()
        );
    }
}

#[test]
fn a_test_from_the_ui_carries_the_uid_and_session_in_its_audit_row() {
    let w = World::tls(Behavior::Status(200), limits());
    let detail = seraf_store::AuditDetail::new([("uid", "1000"), ("session", "s1")]).unwrap();
    let acting = seraf_store::Acting::with_detail(&Actor::Container, detail);
    let outcome = w.service.test(&w.store, acting);
    assert!(
        matches!(
            outcome,
            TestOutcome::Done {
                delivered: true,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert!(
        audit_text(&w.store)
            .contains("container webhook.test delivered; http=200 uid=1000 session=s1"),
        "{}",
        audit_text(&w.store)
    );
}

#[test]
fn a_test_message_is_signed_and_arrives_over_tls_with_the_documented_headers() {
    let w = World::tls(Behavior::Status(200), limits());
    let outcome = w.service.test(&w.store, &Actor::Container);
    let TestOutcome::Done {
        delivered, message, ..
    } = outcome
    else {
        panic!("{outcome:?}");
    };
    assert!(delivered, "{message}");
    assert!(
        message.contains("delivered to https://hooks.test:"),
        "{message}"
    );
    assert!(!message.contains(PATH_TOKEN), "{message}");

    let seen = w.receiver.seen();
    assert_eq!(seen.len(), 1);
    let m = &seen[0];
    assert_eq!(
        m.request_line,
        format!("POST /hook/{PATH_TOKEN}?token={PATH_TOKEN} HTTP/1.1")
    );
    assert_eq!(
        m.header("host"),
        Some(format!("hooks.test:{}", w.port).as_str())
    );
    assert_eq!(m.header("content-type"), Some("application/json"));
    assert_eq!(
        m.header("user-agent"),
        Some(format!("seraf/{}", env!("CARGO_PKG_VERSION")).as_str())
    );
    assert_eq!(m.header("connection"), Some("close"));
    assert_eq!(m.header("seraf-key-id"), Some(w.secret.key_id()));
    // No cookies, no compression, nothing else that was not asked for.
    for name in [
        "cookie",
        "authorization",
        "accept-encoding",
        "proxy-authorization",
    ] {
        assert!(m.header(name).is_none(), "{name}");
    }
    let id = m.header("webhook-id").unwrap();
    assert!(id.starts_with("evt_") && id.len() == 30, "{id}");
    let timestamp: i64 = m.header("webhook-timestamp").unwrap().parse().unwrap();
    assert_eq!(timestamp, 1_900_000_000);
    // The body is exactly the documented one, and the signature verifies with the secret
    // as a receiver derives it from the `whsec_` text.
    assert_eq!(m.body, payload::body(payload::Event::Test, 1_900_000_000));
    assert_eq!(
        m.header("webhook-signature").unwrap(),
        sign::signature(&w.key(), id, timestamp, &m.body).unwrap()
    );
    // The history and the audit log have it, without the URL's path or the secret.
    let h = history(&w.store);
    assert_eq!(
        (h.len(), h[0].outcome, h[0].http_status),
        (1, AttemptOutcome::Delivered, Some(200))
    );
    assert_eq!(h[0].event, "webhook.test");
    assert!(audit_text(&w.store).contains("container webhook.test delivered; http=200"));
}

#[test]
fn a_message_over_plain_http_reaches_an_internal_target_only_with_the_flag() {
    let receiver = spawn_receiver(Behavior::Status(204), None);
    let w = World::build(
        receiver,
        None,
        limits(),
        FakeResolver::new(&[LOOPBACK]),
        |port| (format!("http://127.0.0.1:{port}/in"), true),
    );
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(delivered, "{message}");
    let m = &w.receiver.seen()[0];
    assert_eq!(m.request_line, "POST /in HTTP/1.1");
    assert_eq!(
        m.header("host"),
        Some(format!("127.0.0.1:{}", w.port).as_str())
    );
    // Without the flag the stored http URL is refused at the send, and nothing connects.
    w.store
        .webhook_set_as(
            &Actor::Container,
            &format!("http://127.0.0.1:{}/in", w.port),
            false,
        )
        .unwrap();
    // (The test limit of ten seconds does not apply to the failure above: nothing was sent.)
    let before = w.receiver.seen().len();
    let again = w.service.test(&w.store, &Actor::Container);
    assert!(matches!(again, TestOutcome::TooSoon { .. }), "{again:?}");
    assert_eq!(w.receiver.seen().len(), before);
}

#[test]
fn the_test_is_limited_to_once_every_ten_seconds_and_works_while_switched_off() {
    let w = World::tls(Behavior::Status(200), limits());
    w.store
        .webhook_set_enabled_as(&Actor::Container, false)
        .unwrap();
    assert!(matches!(
        w.service.test(&w.store, &Actor::Container),
        TestOutcome::Done {
            delivered: true,
            ..
        }
    ));
    let TestOutcome::TooSoon { wait_secs } = w.service.test(&w.store, &Actor::Container) else {
        panic!()
    };
    assert!((1..=10).contains(&wait_secs), "{wait_secs}");
    assert_eq!(w.receiver.seen().len(), 1);
}

#[test]
fn a_test_without_a_webhook_or_while_sealed_sends_nothing() {
    let w = World::tls(Behavior::Status(200), limits());
    w.store.webhook_clear_as(&Actor::Container).unwrap();
    assert!(matches!(
        w.service.test(&w.store, &Actor::Container),
        TestOutcome::Unavailable(super::Unavailable::NotConfigured)
    ));
    w.store.seal();
    assert!(matches!(
        w.service.test(&w.store, &Actor::Container),
        TestOutcome::Unavailable(super::Unavailable::Sealed)
    ));
    assert!(w.receiver.seen().is_empty());
}

// ---- the address checks at the send ----

#[test]
fn a_name_that_resolves_to_a_private_address_is_refused_before_any_connection() {
    let receiver = spawn_receiver(Behavior::Status(200), None);
    let w = World::build(
        receiver,
        None,
        limits(),
        FakeResolver::new(&[&["10.0.4.7"]]),
        |port| (format!("https://hooks.test:{port}/x"), false),
    );
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(!delivered);
    assert_eq!(
        message,
        "Webhook not sent: hooks.test resolves to 10.0.4.7, a private address. Use a public address, or allow internal targets in the container with `serafd webhook set --allow-internal` and type the URL."
    );
    assert!(w.receiver.seen().is_empty());
    let h = history(&w.store);
    assert_eq!(
        (h[0].outcome, h[0].error.as_deref(), h[0].http_status),
        (AttemptOutcome::Blocked, Some("blocked_address"), None)
    );
}

#[test]
fn one_blocked_address_among_good_ones_refuses_the_whole_answer() {
    for answer in [
        &["93.184.216.34", "10.0.4.7"][..],
        &["10.0.4.7", "93.184.216.34"][..],
        &["127.0.0.1", "169.254.169.254"][..],
        &["93.184.216.34", "::ffff:169.254.169.254"][..],
        &["93.184.216.34", "64:ff9b::a00:1"][..],
    ] {
        let receiver = spawn_receiver(Behavior::Status(200), None);
        let w = World::build(
            receiver,
            None,
            limits(),
            FakeResolver::new(&[answer]),
            |port| (format!("https://hooks.test:{port}/x"), false),
        );
        let TestOutcome::Done {
            delivered, message, ..
        } = w.service.test(&w.store, &Actor::Container)
        else {
            panic!()
        };
        assert!(
            !delivered && message.starts_with("Webhook not sent:"),
            "{answer:?}: {message}"
        );
        assert!(w.receiver.seen().is_empty(), "{answer:?}");
    }
}

#[test]
fn allow_internal_opens_private_ranges_but_never_link_local_or_loopback_in_production() {
    // Private is fine with the flag (and loopback only because this is a test build).
    let receiver = spawn_receiver(Behavior::Status(200), None);
    let w = World::build(
        receiver,
        None,
        limits(),
        FakeResolver::new(&[&["169.254.169.254"]]),
        |port| (format!("http://metadata.test:{port}/x"), true),
    );
    let TestOutcome::Done { message, .. } = w.service.test(&w.store, &Actor::Container) else {
        panic!()
    };
    assert_eq!(
        message,
        "Webhook not sent: metadata.test resolves to 169.254.169.254, a link-local address that is never allowed: set another receiver with `serafd webhook set` and type the URL."
    );
    assert!(w.receiver.seen().is_empty());
}

#[test]
fn a_name_that_changes_its_answer_after_the_check_cannot_redirect_the_connection() {
    // The first (and only) answer is the receiver on loopback; every later answer would be a
    // private address. One resolution means the second never happens.
    let receiver = spawn_receiver(Behavior::Status(200), None);
    let resolver = FakeResolver::new(&[LOOPBACK, &["10.0.4.7"], &["10.0.4.7"]]);
    let w = World::build(receiver, None, limits(), resolver, |port| {
        (format!("http://rebind.test:{port}/x"), true)
    });
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(delivered, "{message}");
    assert_eq!(
        w.resolver.calls(),
        1,
        "the name is resolved once per attempt"
    );
    assert_eq!(w.receiver.seen().len(), 1);
    // And an answer that is private at the check is refused, whatever it was before.
    let receiver2 = spawn_receiver(Behavior::Status(200), None);
    let resolver2 = FakeResolver::new(&[&["10.0.4.7"], LOOPBACK]);
    let w2 = World::build(receiver2, None, limits(), resolver2, |port| {
        (format!("https://rebind.test:{port}/x"), false)
    });
    let TestOutcome::Done { delivered, .. } = w2.service.test(&w2.store, &Actor::Container) else {
        panic!()
    };
    assert!(!delivered);
    assert_eq!(w2.resolver.calls(), 1);
    assert!(w2.receiver.seen().is_empty());
}

#[test]
fn plain_http_with_allow_internal_does_not_reach_a_public_address() {
    for answer in [&["93.184.216.34"][..], &["10.0.4.7", "93.184.216.34"][..]] {
        let receiver = spawn_receiver(Behavior::Status(200), None);
        let w = World::build(
            receiver,
            None,
            limits(),
            FakeResolver::new(&[answer]),
            |port| (format!("http://hooks.test:{port}/x"), true),
        );
        let TestOutcome::Done {
            delivered, message, ..
        } = w.service.test(&w.store, &Actor::Container)
        else {
            panic!()
        };
        assert!(!delivered);
        assert!(
            message.contains("use an https:// URL for a public receiver"),
            "{message}"
        );
        assert!(w.receiver.seen().is_empty());
    }
}

#[test]
fn an_address_literal_host_is_checked_without_any_resolution() {
    let receiver = spawn_receiver(Behavior::Status(200), None);
    let w = World::build(
        receiver,
        None,
        limits(),
        FakeResolver::new(&[LOOPBACK]),
        |_| ("https://[fd12::1]:8443/x".to_owned(), false),
    );
    let TestOutcome::Done { message, .. } = w.service.test(&w.store, &Actor::Container) else {
        panic!()
    };
    assert!(
        message.contains("fd12::1 is a unique local address"),
        "{message}"
    );
    assert_eq!(w.resolver.calls(), 0);
}

// ---- what the receiver does ----

#[test]
fn a_redirect_is_a_failure_and_is_never_followed_stored_or_logged() {
    let target = spawn_receiver(Behavior::Status(200), None);
    let location = format!("http://127.0.0.1:{}/elsewhere", target.addr.port());
    let w = World::tls(Behavior::Redirect(301, location.clone()), limits());
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(!delivered);
    assert_eq!(
        message,
        "Webhook not delivered: the receiver answered HTTP 301, and redirects are not followed. Set the final URL in Settings or with `serafd webhook set` and type the URL."
    );
    assert!(target.seen().is_empty(), "the Location was followed");
    assert_eq!(w.receiver.seen().len(), 1);
    let h = history(&w.store);
    assert_eq!(
        (h[0].http_status, h[0].error.as_deref()),
        (Some(301), Some("redirect"))
    );
    let everything = format!("{h:?}\n{}", audit_text(&w.store));
    assert!(!everything.contains("elsewhere") && !everything.contains(&location));
    // 307 and 308 too.
    for code in [302, 303, 307, 308] {
        let reply = super::client::Reply {
            status: code,
            retry_after: None,
        };
        assert_eq!(reply.result(), Err(Reason::Redirect));
    }
}

#[test]
fn only_2xx_is_delivered() {
    for (status, delivered) in [
        (200, true),
        (201, true),
        (204, true),
        (299, true),
        (400, false),
        (404, false),
        (410, false),
        (500, false),
        (503, false),
    ] {
        let w = World::tls(Behavior::Status(status), limits());
        let TestOutcome::Done {
            delivered: got,
            message,
            ..
        } = w.service.test(&w.store, &Actor::Container)
        else {
            panic!()
        };
        assert_eq!(got, delivered, "{status}: {message}");
        if !delivered {
            assert!(message.contains(&format!("HTTP {status}")), "{message}");
        }
    }
}

#[test]
fn a_receiver_that_never_answers_times_out() {
    let w = World::tls(
        Behavior::Hang,
        Limits {
            exchange: Duration::from_millis(500),
            ..limits()
        },
    );
    let started = std::time::Instant::now();
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(!delivered);
    assert!(message.contains("did not answer in time"), "{message}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(history(&w.store)[0].error.as_deref(), Some("timeout"));
}

#[test]
fn ten_mebibytes_of_headers_are_refused_and_a_ten_mebibyte_body_is_not_read() {
    let w = World::tls(Behavior::HugeHeaders, limits());
    let started = std::time::Instant::now();
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(!delivered, "{message}");
    assert_eq!(history(&w.store)[0].error.as_deref(), Some("bad_response"));
    assert!(started.elapsed() < Duration::from_secs(5));

    // A huge body after a good status: delivered, and only a little of it is read.
    let w = World::tls(Behavior::HugeBody, limits());
    let started = std::time::Instant::now();
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(delivered, "{message}");
    assert!(started.elapsed() < Duration::from_secs(5));
    // Not an HTTP server at all.
    let w = World::tls(Behavior::Garbage, limits());
    let TestOutcome::Done { delivered, .. } = w.service.test(&w.store, &Actor::Container) else {
        panic!()
    };
    assert!(!delivered);
    assert_eq!(history(&w.store)[0].error.as_deref(), Some("bad_response"));
}

#[test]
fn a_certificate_that_does_not_verify_is_a_tls_failure() {
    // The client does not trust the test CA.
    let pki_a = pki("hooks.test");
    let receiver_a = spawn_receiver(Behavior::Status(200), Some(Arc::clone(&pki_a.server)));
    let w = World::build(
        receiver_a,
        None,
        limits(),
        FakeResolver::new(&[LOOPBACK]),
        |port| (format!("https://hooks.test:{port}/x"), false),
    );
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(!delivered);
    assert!(
        message.contains("TLS handshake") && message.contains("public CA"),
        "{message}"
    );
    assert_eq!(history(&w.store)[0].error.as_deref(), Some("tls_failed"));
    // The client trusts the CA, but the certificate is for another name.
    let pki_b = pki("other.test");
    let receiver_b = spawn_receiver(Behavior::Status(200), Some(Arc::clone(&pki_b.server)));
    let w = World::build(
        receiver_b,
        Some(pki_b.ca),
        limits(),
        FakeResolver::new(&[LOOPBACK]),
        |port| (format!("https://hooks.test:{port}/x"), false),
    );
    let TestOutcome::Done { delivered, .. } = w.service.test(&w.store, &Actor::Container) else {
        panic!()
    };
    assert!(!delivered);
    assert_eq!(history(&w.store)[0].error.as_deref(), Some("tls_failed"));
    assert!(w.receiver.seen().is_empty());
}

#[test]
fn an_unreachable_port_is_a_connect_failure() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let receiver = spawn_receiver(Behavior::Status(200), None);
    let w = World::build(
        receiver,
        None,
        limits(),
        FakeResolver::new(&[LOOPBACK]),
        |_| (format!("http://127.0.0.1:{port}/x"), true),
    );
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(!delivered);
    assert!(
        message.contains("nothing accepted a connection"),
        "{message}"
    );
}

// ---- the scheduler, end to end ----

#[test]
fn the_scheduler_delivers_a_reminder_once_with_a_stable_id_and_audits_it() {
    let w = World::tls(Behavior::Status(200), limits());
    let expires_at = w.variable("DB_PASSWORD", 40);
    let mut notifier = w.notifier();
    // Before the reminder is due: nothing is planned or sent.
    w.clock.set(expires_at - 8 * DAY);
    notifier.step(&w.store);
    assert!(w.receiver.seen().is_empty());
    // At the second it is due.
    w.clock.set(expires_at - 7 * DAY);
    notifier.step(&w.store);
    let seen = w.receiver.seen();
    assert_eq!(seen.len(), 1);
    let m = &seen[0];
    let text = String::from_utf8(m.body.clone()).unwrap();
    assert!(
        text.starts_with("{\"type\":\"variable.expiring\""),
        "{text}"
    );
    assert!(text.contains("\"name\":\"DB_PASSWORD\"") && text.contains("\"days_before\":7"));
    assert!(!text.contains("a-secret-value"));
    assert_eq!(
        m.header("webhook-signature").unwrap(),
        sign::signature(
            &w.key(),
            m.header("webhook-id").unwrap(),
            expires_at - 7 * DAY,
            &m.body
        )
        .unwrap()
    );
    let n = &w
        .store
        .notices_for(
            &TargetName::Global,
            &VariableName::new("DB_PASSWORD").unwrap(),
        )
        .unwrap()[0];
    assert_eq!((n.delivery, n.attempts), (Delivery::Delivered, 1));
    // Later ticks send nothing more.
    w.clock.set(expires_at - 6 * DAY);
    notifier.step(&w.store);
    assert_eq!(w.receiver.seen().len(), 1);
    let audit = audit_text(&w.store);
    assert!(
        audit.contains("system webhook.delivery result=delivered attempts=1 http=200 reason=none")
    );
    assert!(audit.contains("webhook=pending"), "{audit}");
    let h = history(&w.store);
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].subject, "DB_PASSWORD, 7 days");
    // The expiry notice goes out too, as `variable.expired` without `days_before`.
    w.clock.set(expires_at);
    notifier.step(&w.store);
    let seen = w.receiver.seen();
    assert_eq!(seen.len(), 2);
    let text = String::from_utf8(seen[1].body.clone()).unwrap();
    assert!(text.starts_with("{\"type\":\"variable.expired\""), "{text}");
    assert!(!text.contains("days_before"));
}

#[test]
fn a_failing_receiver_gets_six_attempts_with_the_same_id_and_then_the_notice_is_given_up() {
    let w = World::tls(Behavior::Status(500), limits());
    let expires_at = w.variable("API_KEY", 40);
    let mut notifier = w.notifier();
    let mut at = expires_at - 7 * DAY;
    let backoff = [60_i64, 300, 1800, 7200, 21_600];
    for attempt in 1..=6_usize {
        w.clock.set(at);
        notifier.step(&w.store);
        assert_eq!(w.receiver.seen().len(), attempt, "attempt {attempt}");
        let status = w.store.webhook_status().unwrap();
        if attempt < 6 {
            let next = status.next_attempt_at.unwrap();
            let base = backoff[attempt - 1];
            let wait = next - at;
            // ±10 % around the schedule.
            assert!(
                (base * 9 / 10..=base * 11 / 10).contains(&wait),
                "attempt {attempt}: waited {wait} for {base}"
            );
            // Not offered a second before it is due.
            w.clock.set(next - 1);
            notifier.step(&w.store);
            assert_eq!(w.receiver.seen().len(), attempt);
            at = next;
        } else {
            assert_eq!(status.next_attempt_at, None);
            assert_eq!((status.pending, status.failed), (0, 1));
        }
    }
    // The same id every time; a new timestamp and so a new signature each time.
    let seen = w.receiver.seen();
    let ids: Vec<_> = seen
        .iter()
        .map(|m| m.header("webhook-id").unwrap())
        .collect();
    assert!(ids.iter().all(|i| *i == ids[0]));
    let signatures: std::collections::HashSet<_> = seen
        .iter()
        .map(|m| m.header("webhook-signature").unwrap())
        .collect();
    assert_eq!(signatures.len(), 6);
    let stamps: std::collections::HashSet<_> = seen
        .iter()
        .map(|m| m.header("webhook-timestamp").unwrap())
        .collect();
    assert_eq!(stamps.len(), 6);
    // Given up: no more attempts for this notice (the expiry itself is days away).
    w.clock.set(at + DAY);
    notifier.step(&w.store);
    assert_eq!(w.receiver.seen().len(), 6);
    let n = &w
        .store
        .notices_for(&TargetName::Global, &VariableName::new("API_KEY").unwrap())
        .unwrap()[0];
    assert_eq!((n.delivery, n.attempts), (Delivery::Failed, 6));
    let audit = audit_text(&w.store);
    assert_eq!(
        audit.matches("system webhook.delivery").count(),
        1,
        "{audit}"
    );
    assert!(audit.contains("result=failed attempts=6 http=500 reason=http_status"));
    let h = history(&w.store);
    assert_eq!(h.len(), 6);
    assert!(h.iter().all(|r| r.outcome == AttemptOutcome::Failed));
}

#[test]
fn retry_after_replaces_the_wait_within_one_minute_and_six_hours() {
    for (header, expected) in [("120", 120), ("5", 60), ("99999", 21_600), ("0", 60)] {
        let w = World::tls(Behavior::RetryAfter(429, header.to_owned()), limits());
        let expires_at = w.variable("API_KEY", 40);
        let mut notifier = w.notifier();
        let at = expires_at - 7 * DAY;
        w.clock.set(at);
        notifier.step(&w.store);
        let next = w.store.webhook_status().unwrap().next_attempt_at.unwrap();
        assert_eq!(next - at, expected, "Retry-After: {header}");
    }
    // A date is not a number of seconds: the schedule applies.
    let w = World::tls(
        Behavior::RetryAfter(503, "Wed, 21 Oct 2037 07:28:00 GMT".to_owned()),
        limits(),
    );
    let expires_at = w.variable("API_KEY", 40);
    let mut notifier = w.notifier();
    w.clock.set(expires_at - 7 * DAY);
    notifier.step(&w.store);
    let wait = w.store.webhook_status().unwrap().next_attempt_at.unwrap() - (expires_at - 7 * DAY);
    assert!((54..=66).contains(&wait), "{wait}");
}

#[test]
fn the_retry_schedule_is_a_pure_function_of_the_attempt() {
    use super::retry_at;
    let now = 1_000;
    for (n, base) in [(1, 60), (2, 300), (3, 1800), (4, 7200), (5, 21_600)] {
        assert_eq!(retry_at(n, None, 0.5, now), Some(now + base), "{n}");
        assert_eq!(
            retry_at(n, None, 0.0, now),
            Some(now + base * 9 / 10),
            "{n}"
        );
        // `jitter` just under 1.0 reaches the top of the band.
        let top = retry_at(n, None, 0.999_999, now).unwrap() - now;
        assert!(
            top <= base * 11 / 10 && top >= base * 109 / 100,
            "{n}: {top}"
        );
    }
    assert_eq!(retry_at(6, None, 0.5, now), None);
    assert_eq!(retry_at(7, None, 0.5, now), None);
    assert_eq!(retry_at(0, None, 0.5, now), None);
    // Retry-After is clamped and not jittered.
    assert_eq!(retry_at(1, Some(30), 0.0, now), Some(now + 60));
    assert_eq!(retry_at(1, Some(600), 0.99, now), Some(now + 600));
    assert_eq!(retry_at(2, Some(1_000_000), 0.0, now), Some(now + 21_600));
    // It does not extend the attempts.
    assert_eq!(retry_at(6, Some(600), 0.5, now), None);
}

#[test]
fn a_switched_off_webhook_queues_and_sends_nothing_until_it_is_switched_on() {
    let w = World::tls(Behavior::Status(200), limits());
    let expires_at = w.variable("DB_PASSWORD", 40);
    w.store
        .webhook_set_enabled_as(&Actor::Container, false)
        .unwrap();
    let mut notifier = w.notifier();
    w.clock.set(expires_at - 7 * DAY);
    notifier.step(&w.store);
    assert!(w.receiver.seen().is_empty());
    // The notice was recorded as not queued: `webhook=none`.
    assert!(audit_text(&w.store).contains("webhook=none"));
    let n = &w
        .store
        .notices_for(
            &TargetName::Global,
            &VariableName::new("DB_PASSWORD").unwrap(),
        )
        .unwrap()[0];
    assert_eq!(n.delivery, Delivery::None);
}

#[test]
fn a_rekey_keeps_the_webhook_working_with_the_same_secret() {
    let w = World::tls(Behavior::Status(200), limits());
    let expires_at = w.variable("DB_PASSWORD", 40);
    let new_pass = Passphrase::from_bytes(b"another long passphrase here").unwrap();
    w.store
        .rekey(
            &Passphrase::from_bytes(PASS).unwrap(),
            &new_pass,
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    let mut notifier = w.notifier();
    w.clock.set(expires_at - 7 * DAY);
    notifier.step(&w.store);
    let seen = w.receiver.seen();
    assert_eq!(seen.len(), 1);
    // Signed with the secret the receiver was given before the rekey.
    assert_eq!(
        seen[0].header("webhook-signature").unwrap(),
        sign::signature(
            &w.key(),
            seen[0].header("webhook-id").unwrap(),
            expires_at - 7 * DAY,
            &seen[0].body
        )
        .unwrap()
    );
    assert_eq!(seen[0].header("seraf-key-id"), Some(w.secret.key_id()));
}

#[test]
fn rotation_changes_the_signature_and_the_key_id_at_once() {
    let w = World::tls(Behavior::Status(200), limits());
    let old_key = w.key();
    let new = w.store.webhook_rotate_as(&Actor::Container).unwrap();
    assert!(matches!(
        w.service.test(&w.store, &Actor::Container),
        TestOutcome::Done {
            delivered: true,
            ..
        }
    ));
    let m = &w.receiver.seen()[0];
    assert_eq!(m.header("seraf-key-id"), Some(new.key_id()));
    let id = m.header("webhook-id").unwrap();
    let ts: i64 = m.header("webhook-timestamp").unwrap().parse().unwrap();
    let new_key = Base64::decode_vec(&new.expose()["whsec_".len()..]).unwrap();
    let got = m.header("webhook-signature").unwrap();
    assert_eq!(got, sign::signature(&new_key, id, ts, &m.body).unwrap());
    assert_ne!(got, sign::signature(&old_key, id, ts, &m.body).unwrap());
    // Only one signature is sent.
    assert!(!got.contains(' ') && got.matches("v1,").count() == 1);
}

// ---- nothing secret in logs, audit or history ----

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[test]
fn the_secret_the_path_and_the_values_are_in_no_log_line_audit_entry_or_history_row() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(capture.clone())
        .finish();
    let (everything, secret_b64) = tracing::subscriber::with_default(subscriber, || {
        // One that delivers, one that fails and is retried, one that is refused.
        let w = World::tls(Behavior::Status(500), limits());
        let expires_at = w.variable("DB_PASSWORD", 40);
        let mut notifier = w.notifier();
        w.clock.set(expires_at - 7 * DAY);
        notifier.step(&w.store);
        let _ = w.service.test(&w.store, &Actor::Container);
        w.store.webhook_rotate_as(&Actor::Container).unwrap();
        w.store
            .webhook_set_as(
                &Actor::Container,
                &format!("https://hooks.test:{}/other/{PATH_TOKEN}", w.port),
                false,
            )
            .unwrap();
        w.store
            .webhook_set_as(
                &Actor::Container,
                &format!("https://10.0.4.7/{PATH_TOKEN}"),
                false,
            )
            .unwrap();
        w.clock.set(expires_at - 7 * DAY + 400);
        notifier.step(&w.store);
        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let rest = format!(
            "{}\n{:?}\n{:?}",
            audit_text(&w.store),
            history(&w.store),
            w.store.webhook_view().unwrap()
        );
        (
            format!("{log}\n{rest}"),
            w.secret.expose()["whsec_".len()..].to_owned(),
        )
    });
    assert!(everything.contains("webhook"), "the capture saw nothing");
    for needle in [
        PATH_TOKEN,
        "whsec_",
        &secret_b64,
        "a-secret-value",
        "token=",
    ] {
        assert!(
            !everything.contains(needle),
            "{needle} leaked:\n{everything}"
        );
    }
    // The log does name the host and the reason.
    assert!(everything.contains("https://hooks.test"), "{everything}");
    assert!(everything.contains("http_status") || everything.contains("answered HTTP 500"));
}

// ---- no proxy, no redirect library ----

#[test]
fn nothing_in_the_webhook_reads_the_environment_or_a_proxy_setting() {
    // `std::env::set_var` is unsafe, which this workspace forbids, so a test cannot set
    // `HTTPS_PROXY` and watch it being ignored. This pins the cause instead: no production
    // file of the webhook touches the environment, and the client is built on hyper's
    // connection API, which reads no proxy variables and follows no redirects.
    for (file, text) in [
        ("address.rs", include_str!("address.rs")),
        ("client.rs", include_str!("client.rs")),
        ("mod.rs", include_str!("mod.rs")),
        ("payload.rs", include_str!("payload.rs")),
        ("sign.rs", include_str!("sign.rs")),
    ] {
        let production = text.split("\n#[cfg(test)]").next().unwrap();
        // Comments that explain the rule may name the variables; code does not use them.
        let code: String = production
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for needle in ["env::var", "env::vars", "var_os", "PROXY", "proxy", "Proxy"] {
            assert!(!code.contains(needle), "{file} mentions {needle}");
        }
    }
    let manifest = include_str!("../../Cargo.toml");
    for banned in [
        "reqwest",
        "ureq",
        "isahc",
        "hyper-proxy",
        "hyper-tls",
        "curl",
    ] {
        assert!(!manifest.contains(banned), "{banned}");
    }
}

#[test]
fn a_resolver_that_never_returns_cannot_hold_a_send_past_its_deadline() {
    let receiver = spawn_receiver(Behavior::Status(200), None);
    let mut w = World::build(
        receiver,
        None,
        limits(),
        FakeResolver::new(&[LOOPBACK]),
        |port| (format!("https://stuck.test:{port}/x"), false),
    );
    // The same world, with a resolver that blocks a thread for eight seconds.
    w.service = Arc::new(
        Service::for_tests(
            Arc::new(StuckResolver),
            Limits {
                resolve: Duration::from_millis(300),
                ..limits()
            },
            None,
            || 1_900_000_000,
        )
        .unwrap(),
    );
    let started = std::time::Instant::now();
    let TestOutcome::Done {
        delivered, message, ..
    } = w.service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(!delivered);
    assert!(message.contains("did not answer in time"), "{message}");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the send waited for the resolver: {:?}",
        started.elapsed()
    );
    // The scheduler's path too: a notice is tried, fails with a timeout, and the thread is free.
    let expires_at = w.variable("API_KEY", 40);
    let mut notifier = Notifier::new(
        w.clock.clone(),
        WebhookSink::new(Arc::clone(&w.service)),
        Schedule::default(),
    );
    w.clock.set(expires_at - 7 * DAY);
    let started = std::time::Instant::now();
    notifier.step(&w.store);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(w.store.deliveries(10).unwrap().len(), 2);
}

#[test]
fn the_test_answers_within_its_wait_even_if_the_worker_is_still_going() {
    let receiver = spawn_receiver(Behavior::Hang, None);
    let w = World::build(
        receiver,
        None,
        limits(),
        FakeResolver::new(&[LOOPBACK]),
        |port| (format!("http://127.0.0.1:{port}/x"), true),
    );
    let service = Arc::new(
        Service::for_tests(FakeResolver::new(&[LOOPBACK]), limits(), None, || {
            1_900_000_000
        })
        .unwrap()
        .with_test_wait(Duration::from_millis(300)),
    );
    let started = std::time::Instant::now();
    let TestOutcome::Done {
        delivered, message, ..
    } = service.test(&w.store, &Actor::Container)
    else {
        panic!()
    };
    assert!(!delivered);
    assert!(
        message.contains("timed out after 0 seconds") && message.contains("`serafd webhook test`"),
        "{message}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // The attempt itself ends on its own deadline and is recorded then.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while w.store.deliveries(10).unwrap().is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "the worker never recorded"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- the end of the process ----

mod stopping {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::time::Instant;

    use seraf_store::{BackupHook, BackupStage, SealState, StoreError};

    use super::*;
    use crate::notify::{NotifyHandle, start_with};
    use crate::serve::stop_all;

    /// What the UI's own wait adds at most: the stop must end well before Docker's ten seconds.
    const BOUND: Duration = Duration::from_secs(8);
    /// Each answer of the slow receiver. Six of them in a row are far past [`BOUND`].
    const SLOW: Duration = Duration::from_secs(2);

    fn private_dir() -> tempfile::TempDir {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = tempfile::tempdir_in(base).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn file_store() -> (tempfile::TempDir, PathBuf, Arc<Store>) {
        let dir = private_dir();
        let path = dir.path().join("seraf.db");
        let store = Store::open(&path).unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(PASS).unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        (dir, path, Arc::new(store))
    }

    fn log_len(db: &Path) -> u64 {
        let mut name = db.as_os_str().to_owned();
        name.push("-wal");
        std::fs::metadata(PathBuf::from(name)).map_or(0, |m| m.len())
    }

    fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !ok() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// `count` variables whose 7-day reminder is due at the clock's next setting.
    fn due(w: &World, count: usize) {
        let mut last = 0;
        for i in 0..count {
            last = last.max(w.variable(&format!("KEY_{i}"), 40));
        }
        w.clock.set(last - 7 * DAY);
    }

    /// The scheduler thread as the daemon runs it.
    fn start(w: &World) -> Arc<NotifyHandle> {
        Arc::new(
            start_with(
                Arc::clone(&w.store),
                w.clock.clone(),
                WebhookSink::new(Arc::clone(&w.service)),
                Schedule {
                    poll: Duration::from_millis(10),
                    ..Schedule::default()
                },
            )
            .unwrap(),
        )
    }

    fn pending_count(store: &Store) -> u32 {
        store.webhook_status().unwrap().pending
    }

    #[test]
    fn a_clean_stop_does_not_wait_for_a_slow_receiver() {
        let (dir, db, store) = file_store();
        let w = World::tls_on(store, Behavior::Slow(SLOW), limits());
        due(&w, 6);
        let notifier = start(&w);
        wait_for("the first request", || !w.receiver.seen().is_empty());

        let began = Instant::now();
        let guard = stop_all(
            &w.store,
            &dir.path().join("control.sock"),
            None,
            &notifier,
            None,
        );
        let took = began.elapsed();

        assert!(took < BOUND, "the stop took {took:?}");
        assert_eq!(w.store.state(), SealState::Sealed);
        assert_eq!(log_len(&db), 0, "the log is empty");
        assert!(w.receiver.seen().len() < 6, "the batch was cut short");
        drop(guard);
        notifier.stop();
    }

    #[test]
    fn a_delivery_cut_off_by_a_stop_is_sent_again_with_the_same_id_after_the_unseal() {
        let (dir, db, store) = file_store();
        let open = Arc::new(AtomicBool::new(false));
        // Far longer than the stop: the exchange must not time out by itself.
        let long = Limits {
            exchange: Duration::from_secs(30),
            ..limits()
        };
        let w = World::tls_on(store, Behavior::Gate(Arc::clone(&open)), long);
        due(&w, 1);
        let notifier = start(&w);
        wait_for("the first request", || !w.receiver.seen().is_empty());

        // The receiver holds the answer back: the stop leaves the delivery behind.
        let guard = stop_all(
            &w.store,
            &dir.path().join("control.sock"),
            None,
            &notifier,
            None,
        );
        assert_eq!(w.store.state(), SealState::Sealed);
        // Now it answers; the delivery thread finds the store sealed and records nothing.
        open.store(true, Ordering::SeqCst);
        notifier.stop();
        assert_eq!(log_len(&db), 0, "nothing was written after the last seal");
        drop(guard);
        drop(notifier);
        // The process ends: the first store is closed before the database is opened again.
        let World {
            store,
            service,
            clock,
            receiver,
            ..
        } = w;
        drop(store);

        // The next start: the notice is still pending, and is sent again with the same id.
        let reopened = Store::open(&db).unwrap();
        reopened
            .unseal(&Passphrase::from_bytes(PASS).unwrap())
            .unwrap();
        assert_eq!(pending_count(&reopened), 1);
        let mut notifier = Notifier::new(
            clock.clone(),
            WebhookSink::new(service),
            Schedule::default(),
        );
        notifier.step(&reopened);
        let seen = receiver.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].header("webhook-id"), seen[1].header("webhook-id"));
        assert!(seen[0].header("webhook-id").is_some());
        assert_eq!(pending_count(&reopened), 0);
        // Only the second attempt is in the history: the cut-off one was never recorded.
        assert_eq!(history(&reopened).len(), 1);
    }

    #[test]
    fn the_stop_ends_a_batch_between_notices() {
        let stop = Stop::new();
        let on_request = stop.clone();
        let w = World::tls(
            Behavior::OnRequest(Arc::new(move || on_request.set())),
            limits(),
        );
        due(&w, 3);
        let mut notifier = w.notifier().with_stop(stop);
        notifier.step(&w.store);
        // The first notice was sent (its request set the stop); the other two were not begun.
        assert_eq!(w.receiver.seen().len(), 1);
        assert_eq!(pending_count(&w.store), 2);
        // A pass after the stop plans and sends nothing.
        w.clock.set(w.clock.wall.load(Ordering::SeqCst));
        notifier.step(&w.store);
        assert_eq!(w.receiver.seen().len(), 1);
        assert_eq!(pending_count(&w.store), 2);
    }

    #[test]
    fn a_hung_backup_and_a_slow_webhook_together_end_in_time() {
        let (dir, _db, store) = file_store();
        // Longer than the wait for the scheduler: that wait is what ends the stop.
        let w = World::tls_on(store, Behavior::Slow(Duration::from_secs(4)), limits());
        due(&w, 3);
        let notifier = start(&w);
        wait_for("the first request", || !w.receiver.seen().is_empty());
        // The backup hangs while the first notice is on its way: the scheduler holds no
        // database lock during the exchange.
        let backups = private_dir();
        let (hang_tx, hanging) = mpsc::channel();
        let hang_tx = Mutex::new(hang_tx);
        let hook: BackupHook = Arc::new(move |stage| {
            if stage == BackupStage::Vacuum {
                hang_tx.lock().unwrap().send(()).unwrap();
                true
            } else {
                false
            }
        });
        w.store.set_backup_hook(Some(hook));
        let (result_tx, result) = mpsc::channel();
        {
            let (store, to) = (Arc::clone(&w.store), backups.path().to_path_buf());
            std::thread::spawn(move || {
                let _ = result_tx.send(store.backup_into(&to, false).map(|_| ()));
            });
        }
        hanging.recv_timeout(Duration::from_secs(30)).unwrap();

        let began = Instant::now();
        let guard = stop_all(
            &w.store,
            &dir.path().join("control.sock"),
            None,
            &notifier,
            None,
        );
        let took = began.elapsed();

        assert!(took < BOUND, "the stop took {took:?}");
        let err = result.recv_timeout(Duration::from_secs(30)).unwrap();
        assert!(matches!(err, Err(StoreError::BackupCancelled)), "{err:?}");
        assert_eq!(w.store.state(), SealState::Sealed);
        drop(guard);
        notifier.stop();
    }
}
