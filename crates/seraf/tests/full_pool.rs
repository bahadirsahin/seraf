//! `seraf` against a real runner API server whose places for connections without a client
//! certificate are all taken: the server says nothing, drops the connection after its wait,
//! and `seraf` connects again. The limits are the server's own (16 connections from one
//! address once a job-token issuer is set up); only its wait is shorter here than 5 seconds.
//!
//! The issuer has a pinned key, made here for each test, so nothing is fetched. Assertions
//! never print a token or a value.

// `assert_eq!` would print both sides, and one of them is a value.
#![allow(clippy::unwrap_used, clippy::manual_assert_eq)]

use std::collections::BTreeSet;
use std::io::Read as _;
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData as _, SigningKey as _};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName};
use seraf::{Env, Input, Memory, Options, RetryPolicy, run};
use seraf_auth::audit::Actor;
use seraf_core::{
    IdentityKind, IdentityName, OidcIssuerName, OidcTrigger, RepositorySlug, SecretValue,
    VariableName,
};
use seraf_oidc::{Algorithm, ClaimMap, Field, IssuerRules, Presence};
use seraf_pki::{CaCertificate, EnrollmentToken, TokenMacKey};
use seraf_store::{
    EnvironmentCondition, IssuerKeys, KdfParams, OidcIssuerSpec, OidcRepositorySpec, OidcTrustSpec,
    Passphrase, Pattern, PinnedKeys, RecoveryKey, RefCondition, Rule, Store, Target,
    TrustConditions,
};
use serafd::api::issuers::IssuerHub;
use serafd::api::{ApiConfig, MAX_UNVERIFIED_PER_SOURCE_WITH_ISSUER, RunnerApi, start};
use serafd::ca;
use serafd::control::records::Listener;

const ISSUER: &str = "https://issuer.example.com";
const AUDIENCE: &str = "https://seraf.example.com";
const VALUE: &str = "fixture-value";
/// The server's wait for a free place in these tests.
const WAIT: Duration = Duration::from_millis(500);
/// The first pause of `seraf` before it connects again.
const PAUSE: Duration = Duration::from_secs(1);

struct Server {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    _api: RunnerApi,
    port: u16,
    ca_der: Vec<u8>,
    key: KeyPair,
}

fn start_server() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("seraf.db")).unwrap();
    let (record, ca_key, _) = ca::generate(ca::FIRST_CA_ID, ca::now()).unwrap();
    store
        .initialize_with_ca(
            &Passphrase::from_bytes(b"a long enough test passphrase").unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
            Some((&record, &ca_key)),
        )
        .unwrap();
    let store = Arc::new(store);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    seed(&store, &key);

    let hub = IssuerHub::new(Arc::clone(&store)).unwrap();
    let mut config = ApiConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![ServerName::try_from("ci.example.org").unwrap()],
    );
    config.shutdown_grace = Duration::from_millis(500);
    config.unverified_wait = WAIT;
    // The connections that fill the pool stay until the test lets them go.
    config.unverified_lifetime = Duration::from_secs(120);
    config.issuers = Some(Arc::clone(&hub));
    let api = start(Arc::clone(&store), config).unwrap();
    let end = Instant::now() + Duration::from_secs(20);
    while api.control().status.get() != Listener::Listening {
        assert!(Instant::now() < end, "the listener did not open");
        std::thread::sleep(Duration::from_millis(10));
    }
    // What the control server does after `oidc issuer add`.
    hub.refresh_issuers();
    assert!(hub.any_set_up());
    let port = api.control().status.local_addr().unwrap().port();
    Server {
        _dir: dir,
        store,
        _api: api,
        port,
        ca_der: record.cert_der,
        key,
    }
}

/// The repository `web` with one variable, and an issuer whose jobs on `main` may read it.
fn seed(store: &Store, key: &KeyPair) {
    let actor = Actor::Container;
    let web = RepositorySlug::new("web").unwrap();
    let repo = store.ensure_repository(&web).unwrap();
    store
        .set_variable(
            &Target::Repository(repo),
            &VariableName::new("DEPLOY").unwrap(),
            &SecretValue::new(VALUE.to_owned()).unwrap(),
            true,
        )
        .unwrap();

    let issuer = OidcIssuerName::new("fixture").unwrap();
    let map = ClaimMap::new("repository_id")
        .unwrap()
        .with(Field::Ref, "ref", Presence::Required)
        .unwrap()
        .with(Field::Environment, "environment", Presence::Optional)
        .unwrap()
        .with(Field::Trigger, "event_name", Presence::Required)
        .unwrap();
    store
        .add_oidc_issuer_as(
            &actor,
            &OidcIssuerSpec {
                name: issuer.clone(),
                preset: None,
                rules: IssuerRules::new(ISSUER, AUDIENCE, &[Algorithm::Es256], map).unwrap(),
                keys: IssuerKeys::Pinned(PinnedKeys::new(key_set(key).as_bytes())),
                triggers: BTreeSet::from([OidcTrigger::new("push").unwrap()]),
            },
        )
        .unwrap();
    store
        .add_oidc_repository_as(
            &actor,
            &OidcRepositorySpec {
                issuer: issuer.clone(),
                external_id: "repo-1".to_owned(),
                owner_id: None,
                repository: web.clone(),
            },
        )
        .unwrap();
    let who = IdentityName::new("web-deploy").unwrap();
    store.create_job_identity_as(&actor, &who, None).unwrap();
    store
        .add_rule_as(&actor, &who, &Rule::Repository(Pattern::Exact(web)))
        .unwrap();
    store
        .add_oidc_trust_as(
            &actor,
            &OidcTrustSpec {
                issuer,
                external_id: "repo-1".to_owned(),
                identity: who,
                conditions: TrustConditions {
                    git_ref: RefCondition::Exact("refs/heads/main".to_owned()),
                    environment: EnvironmentCondition::Any,
                    step: None,
                    extra_triggers: BTreeSet::new(),
                },
            },
        )
        .unwrap();
}

fn key_set(key: &KeyPair) -> String {
    // An uncompressed point: 4, then x and y of 32 bytes each.
    let point = key.der_bytes();
    assert!(point.len() == 65 && point[0] == 4);
    let part = |b: &[u8]| Base64UrlUnpadded::encode_string(b);
    serde_json::json!({"keys": [{
        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "k1",
        "x": part(&point[1..33]), "y": part(&point[33..]),
    }]})
    .to_string()
}

/// The two numbers of a DER signature, as the 64 bytes that a token carries.
fn fixed(der: &[u8]) -> Vec<u8> {
    let mut rest = &der[2..];
    let mut out = Vec::new();
    for _ in 0..2 {
        let len = usize::from(rest[1]);
        let number = &rest[2..2 + len];
        let number = &number[number.iter().take_while(|b| **b == 0).count()..];
        out.resize(out.len() + 32 - number.len(), 0);
        out.extend_from_slice(number);
        rest = &rest[2 + len..];
    }
    out
}

struct Ran {
    code: u8,
    out: String,
    err: String,
    took: Duration,
}

impl Server {
    fn addr(&self) -> String {
        format!("localhost:{}", self.port)
    }

    fn pin(&self) -> String {
        CaCertificate::from_der(&self.ca_der)
            .unwrap()
            .pin()
            .to_string()
    }

    /// Takes every place that one address may have.
    fn fill(&self) -> Vec<StreamOwned<ClientConnection, TcpStream>> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca_der.clone()))
            .unwrap();
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let config = Arc::new(config);
        (0..MAX_UNVERIFIED_PER_SOURCE_WITH_ISSUER)
            .map(|_| {
                let name = ServerName::try_from("localhost").unwrap();
                let session = ClientConnection::new(Arc::clone(&config), name).unwrap();
                let tcp = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                let mut held = StreamOwned::new(session, tcp);
                // The server's first byte says that the connection has its place.
                held.read_exact(&mut [0]).unwrap();
                held
            })
            .collect()
    }

    fn job_token(&self) -> String {
        let now = ca::now_secs();
        let part =
            |v: &serde_json::Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
        let signed = format!(
            "{}.{}",
            part(&serde_json::json!({"alg": "ES256", "kid": "k1", "typ": "JWT"})),
            part(&serde_json::json!({
                "iss": ISSUER, "aud": AUDIENCE, "sub": "job", "iat": now, "exp": now + 600,
                "repository_id": "repo-1", "ref": "refs/heads/main", "event_name": "push",
            })),
        );
        let signature = fixed(&self.key.sign(signed.as_bytes()).unwrap());
        format!("{signed}.{}", Base64UrlUnpadded::encode_string(&signature))
    }

    /// A one-time token for a new runner identity.
    fn enrollment_token(&self) -> String {
        let info = self
            .store
            .create_identity(
                &IdentityName::new("runner-1").unwrap(),
                IdentityKind::Runner,
            )
            .unwrap();
        let mac = TokenMacKey::from_bytes(self.store.enrollment_token_key().unwrap().as_bytes());
        let now = ca::now_secs();
        let new = EnrollmentToken::generate(
            &mac,
            info.id,
            info.kind,
            serafd::api::pki::unix_time(now),
            Duration::from_secs(900),
        )
        .unwrap();
        self.store
            .put_enrollment_token_for(
                &info.name,
                info.id,
                new.token.id().to_bytes(),
                &new.verifier.to_bytes(),
                info.kind,
                now,
                i64::try_from(new.binding.expires_at.as_secs()).unwrap(),
            )
            .unwrap();
        new.token.to_text().expose_secret().to_owned()
    }

    /// `seraf get DEPLOY` as a job, with the pauses that users get.
    fn job_get(&self) -> Ran {
        let env = Env::from_pairs([
            ("SERAF_ID_TOKEN", self.job_token().as_str()),
            ("SERAF_SERVER", self.addr().as_str()),
            ("SERAF_CA_PIN", self.pin().as_str()),
        ]);
        seraf(&env, Input::Process, &["get", "DEPLOY"])
    }
}

fn seraf(env: &Env, input: Input, args: &[&str]) -> Ran {
    let options = Options {
        retry: RetryPolicy::default(),
        now: None,
        detect: false,
        input,
        fail_write_at: None,
    };
    let mut out = Memory::new(false);
    let mut err = Vec::new();
    let begun = Instant::now();
    let all = std::iter::once("seraf").chain(args.iter().copied());
    let code = run(all, env, &mut out, &mut err, &options);
    Ran {
        code,
        out: String::from_utf8(out.bytes).unwrap(),
        err: String::from_utf8(err).unwrap(),
        took: begun.elapsed(),
    }
}

/// Runs `work` against the full pool and frees the places about when `seraf` connects for the
/// second time. Later is fine too: that connection waits as well, and there is a third.
fn with_places_freed_after_a_drop(server: &Server, work: impl FnOnce() -> Ran) -> Ran {
    let held = server.fill();
    std::thread::scope(|s| {
        s.spawn(move || {
            std::thread::sleep(WAIT + PAUSE);
            drop(held);
        });
        work()
    })
}

#[test]
fn a_job_that_the_full_server_dropped_connects_again_and_gets_its_value() {
    let server = start_server();
    let ran = with_places_freed_after_a_drop(&server, || server.job_get());
    assert!(ran.code == 0, "{} {}", ran.code, ran.err);
    assert!(ran.out.trim_end() == VALUE);
    // Served on the second connection: a place on the first would have come sooner.
    assert!(ran.took >= WAIT + PAUSE, "only {:?}", ran.took);
}

#[test]
fn an_enrollment_that_the_full_server_dropped_connects_again_with_the_same_token() {
    let server = start_server();
    let token = server.enrollment_token();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (addr, pin) = (server.addr(), server.pin());
    let ran = with_places_freed_after_a_drop(&server, || {
        seraf(
            &Env::default(),
            Input::bytes(token.as_bytes()),
            &[
                "--config-dir",
                dir.path().to_str().unwrap(),
                "enroll",
                "--server",
                &addr,
                "--ca-pin",
                &pin,
                "--token-stdin",
            ],
        )
    });
    assert!(ran.code == 0, "{} {}", ran.code, ran.err);
    assert!(ran.took >= WAIT + PAUSE, "only {:?}", ran.took);
}

#[test]
fn a_job_at_a_server_that_stays_full_ends_with_the_text_about_free_places() {
    let server = start_server();
    let held = server.fill();
    let ran = server.job_get();
    assert!(ran.code == 4 && ran.out.is_empty(), "{}", ran.code);
    assert!(
        ran.err
            .contains("closed the connection before answering: it has no free place"),
        "{}",
        ran.err
    );
    // Three connections, each dropped after the server's wait, and the two pauses.
    assert!(ran.took >= 3 * WAIT + 3 * PAUSE, "only {:?}", ran.took);
    drop(held);
}
