//! Tests 65, 66 and 68: the `seraf` library against a real runner API server, in process.
//!
//! The server is `serafd`'s own, over loopback, with a file store. The client side is
//! `seraf::run`, the same entry point `main` calls. Enrolling is done here through the
//! library's TLS and gRPC pieces, because `seraf enroll` is a later pull request.
//!
//! Assertions never print a value, a token or a response: they compare with `==` and use
//! fixed messages.

// `assert_eq!` would print both sides: these tests handle values and compare with
// `assert!(a == b)` and fixed messages instead.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::manual_assert_eq
)]

use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use seraf::client::{Headers, Target};
use seraf::config::ServerAddr;
use seraf::{Env, Memory, Options, RetryPolicy, run};
use seraf_core::{
    EnvironmentName, IdentityKind, IdentityName, RepositorySlug, SecretValue, VariableName,
};
use seraf_pki::{
    Ca, ClientCertRequest, ClientKey, EnrollmentToken, TokenMacKey, VerifiedCsr,
    certificates_to_pem,
};
use seraf_proto::v1::EnrollRequest;
use seraf_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use seraf_store::{KdfParams, Passphrase, Pattern, RecoveryKey, Rule, Store, Target as VarTarget};
use serafd::api::{ApiConfig, RunnerApi, start};
use serafd::ca;
use serafd::control::records::Listener;

const PASSPHRASE: &[u8] = b"a long enough test passphrase";
/// Values with the awkward bytes a script might store.
const PLAIN: &str = "line one\nline two with  spaces and a tab\t\r\n";
const SECURED: &str = "fixture-secured-value\n\tend \r\n";

struct Server {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    api: RunnerApi,
    port: u16,
    ca_der: Vec<u8>,
}

fn start_server() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("seraf.db")).unwrap();
    let (record, key, _) = ca::generate(ca::FIRST_CA_ID, ca::now()).unwrap();
    store
        .initialize_with_ca(
            &Passphrase::from_bytes(PASSPHRASE).unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
            Some((&record, &key)),
        )
        .unwrap();
    let store = Arc::new(store);

    let repo = RepositorySlug::new("web").unwrap();
    let repo_id = store.ensure_repository(&repo).unwrap();
    let env_id = store
        .ensure_environment(&repo_id, &EnvironmentName::new("production").unwrap())
        .unwrap();
    let put = |target: &VarTarget, name: &str, value: &str, secured: bool| {
        store
            .set_variable(
                target,
                &VariableName::new(name).unwrap(),
                &SecretValue::new(value.to_owned()).unwrap(),
                secured,
            )
            .unwrap();
    };
    put(&VarTarget::Global, "GLOBAL_VAR", "global value", false);
    put(
        &VarTarget::Repository(repo_id.clone()),
        "PLAIN_VAR",
        PLAIN,
        false,
    );
    put(&VarTarget::Repository(repo_id), "SECRET_VAR", SECURED, true);
    put(
        &VarTarget::Environment(env_id),
        "PLAIN_VAR",
        "production value",
        false,
    );

    let mut config = ApiConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![ServerName::try_from("ci.example.org").unwrap()],
    );
    config.refresh_interval = Duration::from_millis(50);
    config.shutdown_grace = Duration::from_millis(500);
    config.enroll_per_source = 1000;
    let api = start(Arc::clone(&store), config).unwrap();
    api.control().notifier.poke(true);
    let end = Instant::now() + Duration::from_secs(20);
    while api.control().status.get() != Listener::Listening {
        assert!(Instant::now() < end, "the listener did not open");
        std::thread::sleep(Duration::from_millis(10));
    }
    let port = api.control().status.local_addr().unwrap().port();
    Server {
        _dir: dir,
        store,
        api,
        port,
        ca_der: record.cert_der,
    }
}

impl Server {
    fn addr(&self) -> String {
        format!("localhost:{}", self.port)
    }

    /// A pending runner identity that may read the repository `web` (all of its
    /// environments but not protected ones) and the global variables, and its token.
    fn token_for(&self, who: &str) -> String {
        let name = IdentityName::new(who).unwrap();
        let info = self
            .store
            .create_identity(&name, IdentityKind::Runner)
            .unwrap();
        for rule in [
            Rule::Global,
            Rule::Environment {
                repository: Pattern::Exact(RepositorySlug::new("web").unwrap()),
                environment: Pattern::Any,
                allow_protected: false,
            },
        ] {
            self.store.add_rule(&name, &rule).unwrap();
        }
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
        let expires = i64::try_from(new.binding.expires_at.as_secs()).unwrap();
        self.store
            .put_enrollment_token_for(
                &info.name,
                info.id,
                new.token.id().to_bytes(),
                &new.verifier.to_bytes(),
                info.kind,
                now,
                expires,
            )
            .unwrap();
        new.token.to_text().expose_secret().to_owned()
    }

    /// Enrolls through the library and writes the files of a configuration directory.
    fn enroll(&self, who: &str, server: &str) -> tempfile::TempDir {
        let ticket = self.token_for(who);
        let pair = ClientKey::generate().unwrap();
        let csr = pair.csr_der().unwrap();

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca_der.clone()))
            .unwrap();
        let tls = seraf::tls::client_config(roots, None).unwrap();
        let target = Target {
            server: ServerAddr::parse(&self.addr()).unwrap(),
            config_path: PathBuf::from("client.toml"),
            ca_path: PathBuf::from("ca.pem"),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let response = runtime.block_on(async {
            let channel = seraf::client::connect(&target, &tls, &RetryPolicy::none())
                .await
                .unwrap();
            EnrollmentServiceClient::with_interceptor(channel, Headers)
                .enroll(EnrollRequest { token: ticket, csr })
                .await
                .unwrap()
                .into_inner()
        });
        let issued = response.certificate.as_ref().unwrap();
        let leaf = CertificateDer::from(issued.certificate.clone());
        let cas: Vec<CertificateDer<'static>> = issued
            .ca_certificates
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();

        let guard = tempfile::tempdir().unwrap();
        write_dir(
            guard.path(),
            server,
            &certificates_to_pem(&cas),
            pair.to_pkcs8_pem().as_str(),
            &certificates_to_pem(&[leaf]),
        );
        guard
    }
}

fn write_dir(dir: &Path, server: &str, pem_c: &str, pem_a: &str, pem_b: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(dir.join("client.toml"), format!("server = \"{server}\"\n")).unwrap();
    std::fs::write(dir.join("ca.pem"), pem_c).unwrap();
    let creds = dir.join("credentials.pem");
    std::fs::write(&creds, format!("{pem_a}{pem_b}")).unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct Ran {
    code: u8,
    out: Vec<u8>,
    err: String,
}

fn seraf_in(dir: &Path, env: &Env, terminal: bool, args: &[&str]) -> Ran {
    seraf_with(dir, env, terminal, &Options::default(), args)
}

fn seraf_with(dir: &Path, env: &Env, terminal: bool, options: &Options, args: &[&str]) -> Ran {
    let mut out = Memory::new(terminal);
    let mut err = Vec::new();
    let mut all = vec!["seraf", "--config-dir", dir.to_str().unwrap()];
    all.extend_from_slice(args);
    let code = run(all, env, &mut out, &mut err, options);
    Ran {
        code,
        out: out.bytes,
        err: String::from_utf8(err).unwrap(),
    }
}

fn no_env() -> Env {
    Env::default()
}

// Test 68.
#[test]
fn enroll_get_ls_and_status_end_to_end() {
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path().to_owned();
    let env = no_env();

    // `get`: the exact bytes of a plain value, with the repository from a flag.
    let r = seraf_in(
        &dir,
        &env,
        false,
        &["--repo", "web", "--no-env", "get", "PLAIN_VAR"],
    );
    assert!(r.code == 0 && r.err.is_empty());
    assert!(
        r.out == PLAIN.as_bytes(),
        "a plain value comes out as stored"
    );

    // The environment's value wins over the repository's.
    let r = seraf_in(
        &dir,
        &env,
        false,
        &["--repo", "web", "--env", "production", "get", "PLAIN_VAR"],
    );
    assert!(r.code == 0 && r.out == b"production value");

    // A global value is reachable from any repository the rules name.
    let r = seraf_in(&dir, &env, false, &["--repo", "web", "get", "GLOBAL_VAR"]);
    assert!(r.code == 0 && r.out == b"global value");

    // A secured value to a pipe, byte for byte, with its newlines and tab.
    let r = seraf_in(&dir, &env, false, &["--repo", "web", "get", "SECRET_VAR"]);
    assert!(r.code == 0 && r.out == SECURED.as_bytes());

    // To a terminal it is refused (C18) and nothing is written, unless --reveal.
    let r = seraf_in(&dir, &env, true, &["--repo", "web", "get", "SECRET_VAR"]);
    assert!(r.code == 1 && r.out.is_empty());
    assert!(
        r.err
            .contains("`SECRET_VAR` is secured and standard output is a terminal")
    );
    assert!(!r.err.contains("fixture-secured-value"));
    let r = seraf_in(
        &dir,
        &env,
        true,
        &["--repo", "web", "get", "SECRET_VAR", "--reveal"],
    );
    assert!(r.code == 0 && r.out == SECURED.as_bytes());
    // A plain value on a terminal gets one newline more.
    let r = seraf_in(&dir, &env, true, &["--repo", "web", "get", "GLOBAL_VAR"]);
    assert!(r.code == 0 && r.out == b"global value\n");

    // Not found: G1 and G2, exit 2.
    let r = seraf_in(&dir, &env, false, &["--repo", "web", "get", "NOPE"]);
    assert!(r.code == 2 && r.out.is_empty());
    assert!(
        r.err
            .contains("variable `NOPE` not found for repository `web` (no environment)")
    );
    assert!(r.err.contains("seraf ls"));
    let r = seraf_in(
        &dir,
        &env,
        false,
        &["--repo", "web", "get", "PLAIN_VAR", "--version", "99"],
    );
    assert!(r.code == 2);
    assert!(r.err.contains("has no version 99"));
    // An older version that exists reads back.
    let r = seraf_in(
        &dir,
        &env,
        false,
        &["--repo", "web", "get", "PLAIN_VAR", "--version", "1"],
    );
    assert!(r.code == 0 && r.out == PLAIN.as_bytes());

    // A repository outside the rules: denied, exit 3, and the same words as for one that
    // does not exist.
    let denied = seraf_in(
        &dir,
        &env,
        false,
        &["--repo", "secret-repo", "get", "PLAIN_VAR"],
    );
    assert!(denied.code == 3 && denied.out.is_empty());
    assert!(
        denied
            .err
            .contains("no access to repository `secret-repo` (no environment)")
    );
    assert!(denied.err.contains("ask an operator"));

    // No repository at all: C7 and exit 64, with no connection needed.
    let r = seraf_in(&dir, &env, false, &["get", "PLAIN_VAR"]);
    assert!(r.code == 64 && r.err.contains("no repository given"));

    // `ls`: names, scopes, versions, never values.
    let r = seraf_in(
        &dir,
        &env,
        false,
        &["--repo", "web", "--env", "production", "ls"],
    );
    assert!(r.code == 0);
    let table = String::from_utf8(r.out).unwrap();
    let mut lines = table.lines();
    assert!(lines.next().unwrap().starts_with("NAME"));
    let rows: Vec<Vec<&str>> = lines.map(|l| l.split_whitespace().collect()).collect();
    let row = |name: &str| rows.iter().find(|r| r[0] == name).unwrap().clone();
    assert!(rows.len() == 3, "three names are visible");
    assert!(row("GLOBAL_VAR")[1..4] == ["no", "global", "1"]);
    assert!(row("PLAIN_VAR")[1..4] == ["no", "environment", "1"]);
    assert!(row("SECRET_VAR")[1..4] == ["yes", "repository", "1"]);
    assert!(!table.contains("fixture-secured-value") && !table.contains("production value"));

    let r = seraf_in(&dir, &env, false, &["--repo", "web", "ls", "--json"]);
    assert!(r.code == 0);
    let json: serde_json::Value = serde_json::from_slice(&r.out).unwrap();
    let list = json.as_array().unwrap();
    assert!(list.len() == 3);
    let secret = list.iter().find(|v| v["name"] == "SECRET_VAR").unwrap();
    assert!(secret["secured"] == true && secret["scope"] == "repository" && secret["version"] == 1);
    assert!(secret["updated_at"].as_i64().unwrap() > 1_700_000_000);

    // `status`: identity, certificate, pins, rules, and where the context came from.
    let env_ctx = Env::from_pairs([("SERAF_REPO", "web")]);
    let r = seraf_in(&dir, &env_ctx, false, &["--no-env", "status"]);
    assert!(r.code == 0 && r.err.is_empty());
    let text = String::from_utf8(r.out).unwrap();
    assert!(text.contains(&format!("localhost:{}", server.port)));
    assert!(text.contains("runner-1 (runner, id "));
    assert!(text.contains("P-384, serial "));
    assert!(text.contains("current"));
    assert!(text.contains("renewal due from"));
    assert!(text.contains("sha256:"));
    assert!(text.contains("repository:  web (from variable SERAF_REPO)"));
    assert!(text.contains("environment: none (flag --no-env)"));
    assert!(text.contains("web"), "the rules are listed");
    // Without any context, status still works.
    let r = seraf_in(&dir, &env, false, &["status"]);
    assert!(r.code == 0);
    assert!(
        String::from_utf8(r.out)
            .unwrap()
            .contains("repository:  not set")
    );

    // Platform presets work end to end (GitHub Actions: the part after the slash).
    let gh = Env::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_REPOSITORY", "someone/web"),
    ]);
    let r = seraf_in(&dir, &gh, false, &["get", "GLOBAL_VAR"]);
    assert!(r.code == 0 && r.out == b"global value");
    // Bitbucket Pipelines, with a deployment environment.
    let bb = Env::from_pairs([
        ("BITBUCKET_BUILD_NUMBER", "7"),
        ("BITBUCKET_REPO_SLUG", "web"),
        ("BITBUCKET_DEPLOYMENT_ENVIRONMENT", "production"),
    ]);
    let r = seraf_in(&dir, &bb, false, &["get", "PLAIN_VAR"]);
    assert!(r.code == 0 && r.out == b"production value");
    // The detected context never grants access: a repository outside the rules is denied.
    let other = Env::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_REPOSITORY", "someone/other"),
    ]);
    let r = seraf_in(&dir, &other, false, &["get", "GLOBAL_VAR"]);
    assert!(r.code == 3);

    drop(server.api);
}

// Test 66: a wrong CA bundle gives C11, and it is not retried.
#[test]
fn a_wrong_ca_bundle_is_c11() {
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path().to_owned();
    let other = Ca::generate(UnixTime::now()).unwrap();
    std::fs::write(
        dir.join("ca.pem"),
        certificates_to_pem(&[other.certificate().der().clone()]),
    )
    .unwrap();
    let start = Instant::now();
    let r = seraf_in(&dir, &no_env(), false, &["--repo", "web", "ls"]);
    assert!(r.code == 1 && r.out.is_empty());
    assert!(r.err.contains("is not signed by a CA in "));
    assert!(r.err.contains("ca.pem"));
    assert!(r.err.contains("enroll again"));
    assert!(start.elapsed() < Duration::from_millis(900), "not retried");
}

// Test 66: a server name that is not in the certificate gives C12.
//
// The runner API's certificate always covers `localhost`, so this uses a small TLS server
// of its own, with a certificate from a Seraf CA for another name.
#[test]
fn a_server_name_mismatch_is_c12() {
    let now = UnixTime::now();
    let ca = Ca::generate(now).unwrap();
    let issuer = Issuer::from_ca_cert_der(
        ca.certificate().der(),
        KeyPair::try_from(ca.export_key().as_pkcs8_der()).unwrap(),
    )
    .unwrap();
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = CertificateParams::new(vec!["other.example".to_owned()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = params.signed_by(&leaf_key, &issuer).unwrap();

    let config = rustls::ServerConfig::builder_with_provider(Arc::new(seraf::tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    let config = Arc::new(config);
    std::thread::spawn(move || {
        while let Ok((mut tcp, _)) = listener.accept() {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
            // The client walks away at the certificate; the outcome here does not matter.
            let _ = conn.complete_io(&mut tcp);
        }
    });

    let guard = tempfile::tempdir().unwrap();
    let dir = guard.path().to_owned();
    let pair = ClientKey::generate().unwrap();
    let csr = VerifiedCsr::from_der(&pair.csr_der().unwrap()).unwrap();
    let issued = ca
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: seraf_core::IdentityId::generate().unwrap(),
                kind: IdentityKind::Runner,
                name: &IdentityName::new("runner-1").unwrap(),
                not_after_cap: None,
            },
            now,
        )
        .unwrap();
    write_dir(
        &dir,
        &format!("localhost:{port}"),
        &certificates_to_pem(&[ca.certificate().der().clone()]),
        pair.to_pkcs8_pem().as_str(),
        &certificates_to_pem(&[issued.der]),
    );
    let start = Instant::now();
    let r = seraf_in(&dir, &no_env(), false, &["--repo", "web", "ls"]);
    assert!(r.code == 1 && r.out.is_empty());
    assert!(r.err.contains("is not valid for `localhost`"));
    assert!(r.err.contains("it lists other.example"));
    assert!(r.err.contains("--server-name localhost"));
    assert!(start.elapsed() < Duration::from_millis(900), "not retried");
    assert!(
        accepted.load(Ordering::SeqCst) == 1,
        "one connection, no retry"
    );
}

// Test 66: an expired local certificate is C2, before any connection.
#[test]
fn an_expired_certificate_is_c2_before_any_connection() {
    // A listener that counts connections: there must be none.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    let now = UnixTime::now().as_secs();
    let long_ago = UnixTime::since_unix_epoch(Duration::from_secs(now - 90 * 86_400));
    let ca = Ca::generate(long_ago).unwrap();
    let pair = ClientKey::generate().unwrap();
    let csr = VerifiedCsr::from_der(&pair.csr_der().unwrap()).unwrap();
    let id = seraf_core::IdentityId::generate().unwrap();
    let name = IdentityName::new("runner-1").unwrap();
    let issued = ca
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: id,
                kind: IdentityKind::Runner,
                name: &name,
                not_after_cap: None,
            },
            long_ago,
        )
        .unwrap();
    let guard = tempfile::tempdir().unwrap();
    let dir = guard.path().to_owned();
    write_dir(
        &dir,
        &format!("127.0.0.1:{port}"),
        &certificates_to_pem(&[ca.certificate().der().clone()]),
        pair.to_pkcs8_pem().as_str(),
        &certificates_to_pem(&[issued.der]),
    );
    let r = seraf_in(&dir, &no_env(), false, &["--repo", "web", "ls"]);
    assert!(r.code == 3 && r.out.is_empty());
    assert!(r.err.starts_with("seraf: certificate expired on "));
    assert!(r.err.contains("seraf enroll"));
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "no connection was made"
    );
}

// Test 65: failures to connect are retried twice, and only those.
#[test]
fn a_connection_closed_during_the_handshake_is_tried_three_times() {
    // A server that accepts and closes at once.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path().to_owned();
    std::fs::write(
        dir.join("client.toml"),
        format!("server = \"localhost:{port}\"\n"),
    )
    .unwrap();
    let options = Options {
        retry: RetryPolicy {
            delays: vec![Duration::from_millis(5), Duration::from_millis(5)],
        },
        ..Options::default()
    };
    let r = seraf_with(&dir, &no_env(), false, &options, &["--repo", "web", "ls"]);
    assert!(r.code == 4 && r.out.is_empty());
    assert!(r.err.contains("connection to localhost:"));
    assert!(
        accepted.load(Ordering::SeqCst) == 3,
        "one attempt and two retries"
    );
}

#[test]
fn a_refused_connection_is_c8_and_exit_4() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path().to_owned();
    std::fs::write(
        dir.join("client.toml"),
        format!("server = \"127.0.0.1:{port}\"\n"),
    )
    .unwrap();
    let options = Options {
        retry: RetryPolicy::none(),
        ..Options::default()
    };
    let r = seraf_with(&dir, &no_env(), false, &options, &["--repo", "web", "ls"]);
    assert!(r.code == 4);
    assert!(r.err.contains("connection refused"));
    assert!(r.err.contains("serafd status"));
}

#[test]
fn answers_from_the_server_are_not_retried() {
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path().to_owned();
    let start = Instant::now();
    let r = seraf_in(&dir, &no_env(), false, &["--repo", "web", "get", "NOPE"]);
    assert!(r.code == 2);
    // The default policy would wait one second before a retry.
    assert!(start.elapsed() < Duration::from_millis(900));
}

// Test 62: a certificate the server does not trust is a TLS alert about this machine's
// certificate: exit 3 (C13).
#[test]
fn a_certificate_from_another_ca_is_refused_with_c13() {
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path().to_owned();

    // Another CA signs this machine's certificate: the server's CA bundle is still right.
    let now = UnixTime::now();
    let other = Ca::generate(now).unwrap();
    let pair = ClientKey::generate().unwrap();
    let csr = VerifiedCsr::from_der(&pair.csr_der().unwrap()).unwrap();
    let name = IdentityName::new("runner-1").unwrap();
    let issued = other
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: seraf_core::IdentityId::generate().unwrap(),
                kind: IdentityKind::Runner,
                name: &name,
                not_after_cap: None,
            },
            now,
        )
        .unwrap();
    let creds = dir.join("credentials.pem");
    let mut file = std::fs::File::create(&creds).unwrap();
    write!(
        file,
        "{}{}",
        pair.to_pkcs8_pem().as_str(),
        certificates_to_pem(&[issued.der])
    )
    .unwrap();
    drop(file);
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();

    let r = seraf_in(&dir, &no_env(), false, &["--repo", "web", "ls"]);
    assert!(r.code == 3 && r.out.is_empty());
    assert!(
        r.err
            .contains("the server refused this machine's certificate")
    );
    assert!(r.err.contains("seraf enroll"));
}

// A server that speaks only TLS 1.2 is refused: the client offers TLS 1.3 alone.
#[test]
fn a_tls12_only_server_fails_the_handshake() {
    let now = UnixTime::now();
    let ca = Ca::generate(now).unwrap();
    let creds = ca
        .issue_server(seraf_pki::ServerRole::Grpc, &[], now)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(creds.chain.clone(), creds.private_key())
    .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    std::thread::spawn(move || {
        while let Ok((mut tcp, _)) = listener.accept() {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
            let _ = conn.complete_io(&mut tcp);
        }
    });

    let pair = ClientKey::generate().unwrap();
    let csr = VerifiedCsr::from_der(&pair.csr_der().unwrap()).unwrap();
    let issued = ca
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: seraf_core::IdentityId::generate().unwrap(),
                kind: IdentityKind::Runner,
                name: &IdentityName::new("runner-1").unwrap(),
                not_after_cap: None,
            },
            now,
        )
        .unwrap();
    let guard = tempfile::tempdir().unwrap();
    write_dir(
        guard.path(),
        &format!("localhost:{port}"),
        &certificates_to_pem(&[ca.certificate().der().clone()]),
        pair.to_pkcs8_pem().as_str(),
        &certificates_to_pem(&[issued.der]),
    );
    let r = seraf_in(guard.path(), &no_env(), false, &["--repo", "web", "ls"]);
    assert!(r.code == 1 && r.out.is_empty());
    assert!(r.err.contains("the TLS handshake with localhost:"));
    assert!(r.err.contains("failed"));
    assert!(
        accepted.load(Ordering::SeqCst) == 1,
        "a protocol mismatch is not retried"
    );
}
