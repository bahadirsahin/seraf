//! Tests 65, 66, 68, 76 and 77: the `seraf` library against a real runner API server, in
//! process. `seraf run` replaces its process, so its tests start the real binary.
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
    clippy::manual_assert_eq,
    clippy::assert_is_empty,
    clippy::many_single_char_names
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use seraf::client::{Headers, Target};
use seraf::config::ServerAddr;
use seraf::{Env, Memory, Options, RetryPolicy, run};
use seraf_auth::audit::Actor;
use seraf_core::{
    EnvironmentName, FileName, IdentityKind, IdentityName, RepositorySlug, SecretValue,
    ValueFormat, VariableName,
};
use seraf_pki::{
    Ca, ClientCertRequest, ClientKey, EnrollmentToken, TokenMacKey, VerifiedCsr,
    certificates_to_pem,
};
use seraf_proto::v1::EnrollRequest;
use seraf_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use seraf_store::{
    ExpirySpec, KdfParams, LifecycleChange, Passphrase, Pattern, RecoveryKey, Rule, SecuredChoice,
    Store, Target as VarTarget, TargetName, ValueChange,
};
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

/// Gives repository `web` variables with an expiry, and one that is disabled, through the
/// store, which is the only way to create them until the lifecycle commands exist.
fn put_lifecycle(server: &Server) -> i64 {
    let now = ca::now_secs();
    let repo = server
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let target = VarTarget::Repository(repo);
    let day = 86_400;
    for (name, expires) in [
        ("LATER_90D", Some(now + 90 * day)),
        ("SOON_5D", Some(now + 5 * day)),
        ("MID_10D", Some(now + 10 * day)),
        ("OFF_5D", Some(now + 5 * day)),
        ("NO_EXPIRY", None),
    ] {
        server
            .store
            .set_variable(
                &target,
                &VariableName::new(name).unwrap(),
                &SecretValue::new("value".to_owned()).unwrap(),
                false,
            )
            .unwrap();
        let change = LifecycleChange {
            enabled: (name == "OFF_5D").then_some(false),
            expiry: expires.map_or(ExpirySpec::Keep, ExpirySpec::At),
            ..LifecycleChange::default()
        };
        if !change.is_empty() {
            server
                .store
                .set_variable_lifecycle_as(
                    &Actor::Container,
                    &TargetName::Repository(RepositorySlug::new("web").unwrap()),
                    &VariableName::new(name).unwrap(),
                    &change,
                )
                .unwrap();
        }
    }
    now
}

#[test]
fn ls_shows_expiry_and_expiring_lists_only_served_variables_soonest_first() {
    let server = start_server();
    let now = put_lifecycle(&server);
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path();
    let env = no_env();
    let names_of = |r: &Ran| -> Vec<String> {
        String::from_utf8(r.out.clone())
            .unwrap()
            .lines()
            .skip(1)
            .map(|l| l.split_whitespace().next().unwrap().to_owned())
            .collect()
    };

    // The plain listing has the column; the disabled variable is not there.
    let r = seraf_in(dir, &env, false, &["--repo", "web", "ls"]);
    assert!(r.code == 0 && r.err.is_empty());
    let table = String::from_utf8(r.out.clone()).unwrap();
    assert!(table.lines().next().unwrap().ends_with("EXPIRES (UTC)"));
    let names = names_of(&r);
    assert!(
        !names.iter().any(|n| n == "OFF_5D"),
        "a disabled name is not listed"
    );
    assert!(names.iter().any(|n| n == "NO_EXPIRY"));

    // Default window: 30 days.
    let r = seraf_in(dir, &env, false, &["--repo", "web", "ls", "--expiring"]);
    assert!(r.code == 0 && r.err.is_empty());
    assert!(names_of(&r) == ["SOON_5D", "MID_10D"]);
    let r = seraf_in(
        dir,
        &env,
        false,
        &["--repo", "web", "ls", "--expiring", "--within", "100"],
    );
    assert!(names_of(&r) == ["SOON_5D", "MID_10D", "LATER_90D"]);
    let r = seraf_in(
        dir,
        &env,
        false,
        &["--repo", "web", "ls", "--expiring", "--within", "1"],
    );
    assert!(r.code == 0 && names_of(&r).is_empty());

    // JSON carries Unix seconds, or null.
    let r = seraf_in(dir, &env, false, &["--repo", "web", "ls", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&r.out).unwrap();
    let list = json.as_array().unwrap();
    let get = |n: &str| list.iter().find(|v| v["name"] == n).unwrap();
    assert!(get("NO_EXPIRY")["expires_at"].is_null());
    assert!(get("SOON_5D")["expires_at"].as_i64().unwrap() == now + 5 * 86_400);
    let r = seraf_in(
        dir,
        &env,
        false,
        &["--repo", "web", "ls", "--json", "--expiring"],
    );
    let json: serde_json::Value = serde_json::from_slice(&r.out).unwrap();
    assert!(json.as_array().unwrap().len() == 2);

    // Bad windows are usage errors.
    for bad in [
        ["--within", "7"].as_slice(),
        &["--expiring", "--within", "0"],
    ] {
        let mut args = vec!["--repo", "web", "ls"];
        args.extend_from_slice(bad);
        let r = seraf_in(dir, &env, false, &args);
        assert!(r.code == 64 && r.out.is_empty());
    }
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
    assert!(row("GLOBAL_VAR")[1..5] == ["no", "text", "global", "1"]);
    assert!(row("PLAIN_VAR")[1..5] == ["no", "text", "environment", "1"]);
    assert!(row("SECRET_VAR")[1..5] == ["yes", "text", "repository", "1"]);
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

// ---------------------------------------------------------------------------
// Tests 76 and 77: `seraf run` and `seraf export`.
//
// `run` replaces the process, so these tests start the real `seraf` binary with an empty
// environment of its own; the server stays in this process. `export` runs in process.
// ---------------------------------------------------------------------------

/// Stores one more variable in the repository `web`.
fn add_repo_var(server: &Server, name: &str, value: &str) {
    let repo = RepositorySlug::new("web").unwrap();
    let id = server.store.ensure_repository(&repo).unwrap();
    server
        .store
        .set_variable(
            &VarTarget::Repository(id),
            &VariableName::new(name).unwrap(),
            &SecretValue::new(value.to_owned()).unwrap(),
            false,
        )
        .unwrap();
}

struct Spawned {
    status: std::process::ExitStatus,
    out: Vec<u8>,
    err: String,
    pid: u32,
}

impl Spawned {
    fn code(&self) -> Option<i32> {
        self.status.code()
    }
}

/// Runs the real binary with `env` as its whole environment and the repository `web`.
fn spawn_seraf(dir: &Path, env: &[(&str, &str)], args: &[&str]) -> Spawned {
    let mut child = Command::new(env!("CARGO_BIN_EXE_seraf"))
        .env_clear()
        .envs(env.iter().copied())
        .arg("--config-dir")
        .arg(dir)
        .args(["--repo", "web", "--no-env"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let mut err = Vec::new();
    child.stderr.take().unwrap().read_to_end(&mut err).unwrap();
    let status = child.wait().unwrap();
    Spawned {
        status,
        out,
        err: String::from_utf8_lossy(&err).into_owned(),
        pid,
    }
}

/// The names that `/usr/bin/env` printed.
fn env_names(out: &[u8]) -> BTreeSet<String> {
    String::from_utf8_lossy(out)
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, _)| name)
        .filter(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        })
        .map(str::to_owned)
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// A command that prints one variable's value, nothing else.
fn print_var(name: &str) -> [String; 3] {
    [
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        format!("printf %s \"${name}\""),
    ]
}

// Test 76: what `run` sets, and how the command starts.
#[test]
fn run_sets_only_the_requested_names_and_becomes_the_command() {
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path();

    // Only the requested names, with the prefix; nothing else is added.
    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "PLAIN_VAR,GLOBAL_VAR",
            "--prefix",
            "CI_",
            "--",
            "/usr/bin/env",
        ],
    );
    assert!(r.code() == Some(0) && r.err.is_empty());
    assert!(env_names(&r.out) == set(&["CI_GLOBAL_VAR", "CI_PLAIN_VAR"]));

    // The value is exact, newlines and all.
    let printer = print_var("CI_PLAIN_VAR");
    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "PLAIN_VAR",
            "--prefix",
            "CI_",
            "--",
            &printer[0],
            &printer[1],
            &printer[2],
        ],
    );
    assert!(r.code() == Some(0) && r.out == PLAIN.as_bytes());

    // Without --only: everything the context shows, secured values too.
    let r = spawn_seraf(dir, &[], &["run", "--", "/usr/bin/env"]);
    assert!(r.code() == Some(0));
    assert!(env_names(&r.out) == set(&["GLOBAL_VAR", "PLAIN_VAR", "SECRET_VAR"]));
    let printer = print_var("SECRET_VAR");
    let r = spawn_seraf(
        dir,
        &[],
        &["run", "--", &printer[0], &printer[1], &printer[2]],
    );
    assert!(r.out == SECURED.as_bytes());

    // The environment it was started with is kept, and a variable wins over it.
    let r = spawn_seraf(
        dir,
        &[("KEEP_ME", "1"), ("GLOBAL_VAR", "old")],
        &["run", "--only", "GLOBAL_VAR", "--", "/usr/bin/env"],
    );
    assert!(env_names(&r.out) == set(&["KEEP_ME", "GLOBAL_VAR"]));
    let printer = print_var("GLOBAL_VAR");
    let r = spawn_seraf(
        dir,
        &[("GLOBAL_VAR", "old")],
        &[
            "run",
            "--only",
            "GLOBAL_VAR",
            "--",
            &printer[0],
            &printer[1],
            &printer[2],
        ],
    );
    assert!(r.out == b"global value");

    // Nothing of the values reaches standard error.
    assert!(!r.err.contains("global value"));
}

#[test]
fn run_keeps_the_process_id_and_passes_the_exit_status_through() {
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path();

    // `exec`, not a fork: the command is the process that was started.
    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "GLOBAL_VAR",
            "--",
            "/bin/sh",
            "-c",
            "echo $$",
        ],
    );
    assert!(r.code() == Some(0));
    assert!(
        String::from_utf8_lossy(&r.out).trim() == r.pid.to_string(),
        "the command runs in the process that was started"
    );

    // The exit code is the command's.
    for code in [0, 1, 7, 42, 255] {
        let script = format!("exit {code}");
        let r = spawn_seraf(
            dir,
            &[],
            &[
                "run",
                "--only",
                "GLOBAL_VAR",
                "--",
                "/bin/sh",
                "-c",
                &script,
            ],
        );
        assert!(r.code() == Some(code), "the exit code passes through");
    }
    // A signal is the command's too: there is no process in between to turn it into a code.
    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "GLOBAL_VAR",
            "--",
            "/bin/sh",
            "-c",
            "kill -KILL $$",
        ],
    );
    assert!(r.code().is_none() && r.status.signal() == Some(9));

    // 127: not found.
    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "GLOBAL_VAR",
            "--",
            "/nonexistent/seraf-test",
        ],
    );
    assert!(r.code() == Some(127) && r.out.is_empty());
    assert!(
        r.err
            .contains("cannot run `/nonexistent/seraf-test`: not found")
    );
    assert!(r.err.contains("check the command name and PATH"));
    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "GLOBAL_VAR",
            "--",
            "seraf-test-no-such-command",
        ],
    );
    assert!(r.code() == Some(127));

    // 126: found, but not executable.
    let scripts = tempfile::tempdir().unwrap();
    let file = scripts.path().join("script.sh");
    std::fs::write(&file, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    for target in [file.to_str().unwrap(), scripts.path().to_str().unwrap()] {
        let r = spawn_seraf(dir, &[], &["run", "--only", "GLOBAL_VAR", "--", target]);
        assert!(r.code() == Some(126) && r.out.is_empty());
        assert!(r.err.contains("check that it is executable"));
    }
}

#[test]
fn the_command_gets_the_callers_umask_and_no_core_dumps() {
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    // Start `seraf` from a shell that has umask 027.
    let output = Command::new("/bin/sh")
        .args([
            "-c",
            "umask 027; exec \"$0\" \"$@\"",
            env!("CARGO_BIN_EXE_seraf"),
        ])
        .env_clear()
        .arg("--config-dir")
        .arg(guard.path())
        .args([
            "--repo",
            "web",
            "--no-env",
            "run",
            "--only",
            "GLOBAL_VAR",
            "--",
        ])
        .args(["/bin/sh", "-c", "umask; ulimit -c"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.code() == Some(0));
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut lines = text.lines();
    let mask = u32::from_str_radix(lines.next().unwrap_or_default(), 8).unwrap();
    assert!(
        mask == 0o027,
        "the command has the umask seraf was started with"
    );
    assert!(lines.next() == Some("0"), "core dumps stay off");
}

#[test]
fn run_with_a_missing_only_name_exits_2_and_starts_nothing() {
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path();

    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "NOPE,PLAIN_VAR,ALSO_NOPE",
            "--",
            "/bin/sh",
            "-c",
            "echo ran",
        ],
    );
    assert!(r.code() == Some(2));
    assert!(r.out.is_empty(), "the command must not start");
    assert!(
        r.err.contains(
            "not found for repository `web` (no environment): ALSO_NOPE, NOPE: check the names with `seraf ls`"
        )
    );
    assert!(!r.err.contains("line one"));

    // Secured values can be asked for by name, and are set.
    let printer = print_var("SECRET_VAR");
    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "SECRET_VAR",
            "--",
            &printer[0],
            &printer[1],
            &printer[2],
        ],
    );
    assert!(r.code() == Some(0) && r.out == SECURED.as_bytes());
}

#[test]
fn run_and_export_refuse_the_names_that_change_how_programs_start() {
    let server = start_server();
    add_repo_var(&server, "LD_PRELOAD", "/tmp/not-used.so");
    add_repo_var(&server, "PATH", "/tmp/not-used");
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path();
    let ran = ["/bin/sh", "-c", "echo ran"];

    // Without --only the refused names are found in the answer: C19, nothing starts.
    let r = spawn_seraf(dir, &[], &["run", "--", ran[0], ran[1], ran[2]]);
    assert!(r.code() == Some(1) && r.out.is_empty());
    assert!(
        r.err
            .contains("`LD_PRELOAD` cannot be set by seraf because it changes how programs start")
    );
    assert!(
        r.err
            .contains("rename the variable on the server, or use --prefix")
    );
    assert!(!r.err.contains("/tmp/not-used"));

    // With --only they are found before any connection is made.
    for name in ["PATH", "LD_PRELOAD"] {
        let r = spawn_seraf(dir, &[], &["run", "--only", name, "--", "/bin/true"]);
        assert!(r.code() == Some(1) && r.out.is_empty());
        assert!(r.err.contains(&format!("`{name}` cannot be set by seraf")));
    }

    // A prefix is the way out.
    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "PATH,LD_PRELOAD",
            "--prefix",
            "X_",
            "--",
            "/usr/bin/env",
        ],
    );
    assert!(r.code() == Some(0));
    assert!(env_names(&r.out) == set(&["X_PATH", "X_LD_PRELOAD"]));

    // A prefix can also make a name refused.
    let r = spawn_seraf(
        dir,
        &[],
        &[
            "run",
            "--only",
            "PRELOAD",
            "--prefix",
            "LD_",
            "--",
            "/bin/true",
        ],
    );
    assert!(r.code() == Some(1));
    assert!(r.err.contains("`LD_PRELOAD` cannot be set by seraf"));

    // `export`: the shell format refuses them, JSON is only data.
    let env = no_env();
    let r = seraf_in(dir, &env, false, &["--repo", "web", "export"]);
    assert!(r.code == 1 && r.out.is_empty());
    assert!(r.err.contains("`LD_PRELOAD` cannot be set by seraf"));
    let r = seraf_in(
        dir,
        &env,
        false,
        &["--repo", "web", "export", "--format", "json"],
    );
    assert!(r.code == 0);
    let parsed: BTreeMap<String, String> = serde_json::from_slice(&r.out).unwrap();
    assert!(parsed.contains_key("PATH") && parsed.contains_key("LD_PRELOAD"));
    let r = seraf_in(
        dir,
        &env,
        false,
        &[
            "--repo", "web", "export", "--prefix", "X_", "--only", "PATH",
        ],
    );
    assert!(r.code == 0 && r.out == b"export X_PATH='/tmp/not-used'\n");
}

// Test 77: `export`.
#[test]
fn export_writes_shell_and_json_and_keeps_secured_values_off_terminals() {
    let server = start_server();
    let guard = server.enroll("runner-1", &server.addr());
    let dir = guard.path();
    let env = no_env();
    let export = |terminal: bool, args: &[&str]| {
        let mut all = vec!["--repo", "web", "export"];
        all.extend_from_slice(args);
        seraf_in(dir, &env, terminal, &all)
    };

    // Shell: secured values are left out by default.
    let r = export(false, &[]);
    assert!(r.code == 0 && r.err.is_empty());
    let expected = format!("export GLOBAL_VAR='global value'\nexport PLAIN_VAR='{PLAIN}'\n");
    assert!(r.out == expected.as_bytes(), "plain values, sorted, quoted");

    // With --include-secured they are in, to a pipe.
    let r = export(false, &["--include-secured"]);
    assert!(r.code == 0);
    let expected = format!(
        "export GLOBAL_VAR='global value'\nexport PLAIN_VAR='{PLAIN}'\nexport SECRET_VAR='{SECURED}'\n"
    );
    assert!(r.out == expected.as_bytes());

    // And what `eval` in a shell gives back is what is stored.
    let mut child = Command::new("/bin/sh")
        .args([
            "-c",
            "eval \"$(cat)\"; printf '%s\\0%s\\0%s' \"$PLAIN_VAR\" \"$SECRET_VAR\" \"$GLOBAL_VAR\"",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), &r.out).unwrap();
    let evaluated = child.wait_with_output().unwrap();
    let parts: Vec<&[u8]> = evaluated.stdout.split(|b| *b == 0).collect();
    assert!(parts.len() == 3);
    assert!(parts[0] == PLAIN.as_bytes() && parts[1] == SECURED.as_bytes());
    assert!(parts[2] == b"global value");

    // To a terminal: plain values are written, secured ones are never.
    let r = export(true, &[]);
    assert!(r.code == 0 && !r.out.is_empty());
    assert!(!String::from_utf8_lossy(&r.out).contains("SECRET_VAR"));
    let r = export(true, &["--include-secured"]);
    assert!(r.code == 1 && r.out.is_empty());
    assert!(
        r.err
            .contains("`seraf export --include-secured` would write secured values to a terminal")
    );
    assert!(!r.err.contains("fixture-secured-value"));
    let r = export(true, &["--include-secured", "--format", "json"]);
    assert!(r.code == 1 && r.out.is_empty());

    // JSON: one object, read back by serde_json.
    let r = export(false, &["--format", "json", "--include-secured"]);
    assert!(r.code == 0);
    let parsed: BTreeMap<String, String> = serde_json::from_slice(&r.out).unwrap();
    assert!(parsed.len() == 3);
    assert!(parsed["PLAIN_VAR"] == PLAIN);
    assert!(parsed["SECRET_VAR"] == SECURED);
    assert!(parsed["GLOBAL_VAR"] == "global value");
    let r = export(false, &["--format", "json"]);
    let parsed: BTreeMap<String, String> = serde_json::from_slice(&r.out).unwrap();
    assert!(parsed.len() == 2 && !parsed.contains_key("SECRET_VAR"));

    // --only and --prefix.
    let r = export(
        false,
        &["--format", "json", "--only", "PLAIN_VAR", "--prefix", "P_"],
    );
    let parsed: BTreeMap<String, String> = serde_json::from_slice(&r.out).unwrap();
    assert!(parsed.len() == 1 && parsed["P_PLAIN_VAR"] == PLAIN);

    // A secured name asked for by --only, without --include-secured, is left out, not
    // missing. A name that does not exist is missing.
    let r = export(false, &["--only", "SECRET_VAR"]);
    assert!(r.code == 0 && r.out.is_empty());
    let r = export(false, &["--only", "SECRET_VAR", "--format", "json"]);
    assert!(r.code == 0 && r.out == b"{}\n");
    let r = export(false, &["--only", "SECRET_VAR,NOPE"]);
    assert!(r.code == 2 && r.out.is_empty());
    assert!(
        r.err
            .contains("not found for repository `web` (no environment): NOPE: check the names")
    );

    // A narrower context sees the environment's value.
    let r = seraf_in(
        dir,
        &env,
        false,
        &[
            "--repo",
            "web",
            "--env",
            "production",
            "export",
            "--only",
            "PLAIN_VAR",
        ],
    );
    assert!(r.code == 0 && r.out == b"export PLAIN_VAR='production value'\n");
}

// ---------------------------------------------------------------------------
// ADR 0026: multiline and file values on `get`, `ls` and `export`
// ---------------------------------------------------------------------------

/// The bytes of a file that is not text: NUL, high bytes, CR and LF.
const BINARY: [u8; 12] = [
    0x00, 0xff, 0x80, 0xfe, 0x0d, 0x0a, b'k', b'e', b'y', 0x00, 0x01, 0xc3,
];
/// A second, text file.
const TEXT_FILE: &str = "[section]\nkey = value\r\nlast line without a newline";

/// A private-key looking block, built at run time so that no scanner sees a key header in
/// the source.
fn pem_like() -> String {
    let label = ["OPENSSH", "PRIVATE", "KEY"].join(" ");
    format!("-----BEGIN {label}-----\nZmFrZSBmaXh0dXJl\n-----END {label}-----\n")
}

/// Stores a value in the repository `web` in a format.
fn put_format(
    server: &Server,
    name: &str,
    content: &[u8],
    format: ValueFormat,
    file_name: Option<&str>,
    secured: bool,
) {
    use base64ct::{Base64, Encoding};
    let repo = server
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let text = if format == ValueFormat::File {
        Base64::encode_string(content)
    } else {
        String::from_utf8(content.to_vec()).unwrap()
    };
    let value = SecretValue::new(text).unwrap();
    let file_name = file_name.map(|n| FileName::new(n).unwrap());
    server
        .store
        .put_variable_change(
            &VarTarget::Repository(repo),
            &VariableName::new(name).unwrap(),
            ValueChange::New {
                value: &value,
                format,
                file_name: file_name.as_ref(),
            },
            if secured {
                SecuredChoice::Secured
            } else {
                SecuredChoice::Plain
            },
        )
        .unwrap();
}

/// A server with one variable of each kind, and the runner's configuration directory.
fn formats_server() -> (Server, tempfile::TempDir) {
    let server = start_server();
    put_format(
        &server,
        "F_TEXT",
        b"just text",
        ValueFormat::Text,
        None,
        false,
    );
    put_format(
        &server,
        "F_MULTI",
        b"line one\nline two\n\tindented\n",
        ValueFormat::Multiline,
        None,
        false,
    );
    put_format(
        &server,
        "F_MULTI_SECRET",
        pem_like().as_bytes(),
        ValueFormat::Multiline,
        None,
        true,
    );
    put_format(
        &server,
        "F_FILE",
        &BINARY,
        ValueFormat::File,
        Some("release.jks"),
        false,
    );
    put_format(
        &server,
        "F_FILE_SECRET",
        TEXT_FILE.as_bytes(),
        ValueFormat::File,
        Some("conf.ini"),
        true,
    );
    let guard = server.enroll("runner-1", &server.addr());
    (server, guard)
}

fn get_args<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut all = vec!["--repo", "web", "--no-env", "get"];
    all.extend_from_slice(extra);
    all
}

/// The entries of `dir`, sorted.
fn entries(dir: &Path) -> Vec<String> {
    let mut all: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    all.sort();
    all
}

#[test]
fn get_delivers_each_format_to_a_pipe_byte_for_byte() {
    let (_server, guard) = formats_server();
    let dir = guard.path();
    let env = no_env();
    let get = |terminal: bool, extra: &[&str]| seraf_in(dir, &env, terminal, &get_args(extra));

    let r = get(false, &["F_TEXT"]);
    assert!(r.code == 0 && r.err.is_empty() && r.out == b"just text");
    let r = get(false, &["F_MULTI"]);
    assert!(r.code == 0 && r.out == b"line one\nline two\n\tindented\n");
    let r = get(false, &["F_MULTI_SECRET"]);
    assert!(r.code == 0 && r.out == pem_like().as_bytes());
    // A file comes out as the decoded bytes, secured or not.
    let r = get(false, &["F_FILE"]);
    assert!(r.code == 0 && r.err.is_empty());
    assert!(r.out == BINARY, "the binary file differs");
    let r = get(false, &["F_FILE_SECRET"]);
    assert!(r.code == 0 && r.out == TEXT_FILE.as_bytes());
    // --base64: the stored text.
    let r = get(false, &["F_FILE", "--base64"]);
    assert!(r.code == 0);
    let stored = {
        use base64ct::{Base64, Encoding};
        Base64::encode_string(&BINARY)
    };
    assert!(r.out == stored.as_bytes());
    // --base64 is for files.
    let r = get(false, &["F_TEXT", "--base64"]);
    assert!(r.code == 64 && r.out.is_empty());
    assert!(
        r.err
            .contains("--base64 is for file values and `F_TEXT` is text")
    );
    assert!(r.err.contains("leave out --base64"));
    let r = get(false, &["F_MULTI", "--base64"]);
    assert!(r.code == 64 && r.err.contains("`F_MULTI` is multiline"));
    // Flags that do not fit, before anything is fetched.
    let r = get(false, &["F_FILE", "--force"]);
    assert!(r.code == 64 && r.err.contains("add --to-file PATH, or leave out --force"));
    let r = get(false, &["F_FILE", "--base64", "--to-file", "/tmp/never"]);
    assert!(r.code == 64 && r.err.contains("use one of them"));
}

#[test]
fn a_file_is_refused_on_a_terminal_even_with_reveal_and_text_keeps_its_rules() {
    let (_server, guard) = formats_server();
    let dir = guard.path();
    let env = no_env();
    let get = |extra: &[&str]| seraf_in(dir, &env, true, &get_args(extra));
    for extra in [
        vec!["F_FILE"],
        vec!["F_FILE", "--reveal"],
        vec!["F_FILE_SECRET"],
        vec!["F_FILE_SECRET", "--reveal"],
    ] {
        let r = get(&extra);
        assert!(r.code == 1 && r.out.is_empty(), "a file reached a terminal");
        assert!(
            r.err
                .contains("is a file, and files are never written to a terminal")
        );
        assert!(r.err.contains("`seraf get "));
        assert!(r.err.contains("--to-file PATH") && r.err.contains("pipe it to a command"));
        assert!(!r.err.contains("release.jks") && !r.err.contains("conf.ini"));
    }
    // Text and Multiline: today's rules.
    let r = get(&["F_MULTI"]);
    assert!(r.code == 0 && r.out == b"line one\nline two\n\tindented\n\n");
    let r = get(&["F_MULTI_SECRET"]);
    assert!(r.code == 1 && r.out.is_empty() && r.err.contains("is secured"));
    let r = get(&["F_MULTI_SECRET", "--reveal"]);
    assert!(r.code == 0 && r.out == pem_like().as_bytes());
    // --base64 prints text, so it follows the rules of text.
    let r = get(&["F_FILE", "--base64"]);
    assert!(r.code == 0 && r.out.ends_with(b"\n"));
    let r = get(&["F_FILE_SECRET", "--base64"]);
    assert!(r.code == 1 && r.err.contains("is secured"));
}

#[test]
fn to_file_writes_every_format_with_mode_0600_and_one_notice() {
    let (_server, guard) = formats_server();
    let dir = guard.path();
    let env = no_env();
    let out = tempfile::tempdir().unwrap();
    std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let cases: [(&str, Vec<u8>, &str); 5] = [
        ("F_TEXT", b"just text".to_vec(), "format text, 9 bytes"),
        (
            "F_MULTI",
            b"line one\nline two\n\tindented\n".to_vec(),
            "format multiline, 28 bytes",
        ),
        (
            "F_MULTI_SECRET",
            pem_like().into_bytes(),
            "format multiline, ",
        ),
        (
            "F_FILE",
            BINARY.to_vec(),
            "format file, 12 bytes, file name \"release.jks\"",
        ),
        (
            "F_FILE_SECRET",
            TEXT_FILE.as_bytes().to_vec(),
            "format file, 50 bytes, file name \"conf.ini\"",
        ),
    ];
    for (name, bytes, notice) in cases {
        let path = out.path().join(format!("{name}.out"));
        let shown = path.to_str().unwrap();
        // A terminal does not matter: a file is not a terminal.
        let r = seraf_in(dir, &env, true, &get_args(&[name, "--to-file", shown]));
        assert!(r.code == 0, "{name}: {}", r.err);
        assert!(r.out.is_empty(), "nothing goes to standard output");
        assert!(std::fs::read(&path).unwrap() == bytes, "{name} differs");
        assert!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777 == 0o600,
            "{name} has the wrong mode"
        );
        assert!(
            r.err
                .starts_with(&format!("seraf: wrote `{name}` to {shown} ("))
        );
        assert!(r.err.contains(notice), "{}", r.err);
        assert!(r.err.trim_end().ends_with("mode 0600)"));
        assert!(r.err.lines().count() == 1, "one line on standard error");
        assert!(!r.err.contains("fixture") && !r.err.contains("FAKE"));
    }
    assert!(entries(out.path()).len() == 5, "no temporary file is left");
}

#[test]
fn to_file_never_overwrites_without_force_and_never_follows_a_symlink() {
    let (_server, guard) = formats_server();
    let dir = guard.path();
    let env = no_env();
    let out = tempfile::tempdir().unwrap();
    std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let put = |extra: &[&str]| seraf_in(dir, &env, false, &get_args(extra));

    // An existing file.
    let target = out.path().join("key");
    std::fs::write(&target, b"old").unwrap();
    let t = target.to_str().unwrap();
    let r = put(&["F_FILE", "--to-file", t]);
    assert!(r.code == 1 && r.out.is_empty());
    assert!(r.err.contains("already exists and was not changed"));
    assert!(r.err.contains("add --force to replace it"));
    assert!(std::fs::read(&target).unwrap() == b"old");
    let r = put(&["F_FILE", "--to-file", t, "--force"]);
    assert!(r.code == 0, "{}", r.err);
    assert!(std::fs::read(&target).unwrap() == BINARY);

    // A symlink to a file, and a dangling one: not followed, with or without --force.
    let victim = out.path().join("victim");
    std::fs::write(&victim, b"precious").unwrap();
    let link = out.path().join("link");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let l = link.to_str().unwrap();
    let r = put(&["F_FILE", "--to-file", l]);
    assert!(r.code == 1 && std::fs::read(&victim).unwrap() == b"precious");
    let r = put(&["F_FILE", "--to-file", l, "--force"]);
    assert!(r.code == 0);
    assert!(std::fs::read(&victim).unwrap() == b"precious");
    assert!(!std::fs::symlink_metadata(&link).unwrap().is_symlink());
    let dangling = out.path().join("dangling");
    let behind = out.path().join("behind");
    std::os::unix::fs::symlink(&behind, &dangling).unwrap();
    let d = dangling.to_str().unwrap();
    assert!(put(&["F_FILE", "--to-file", d]).code == 1);
    assert!(put(&["F_FILE", "--to-file", d, "--force"]).code == 0);
    assert!(!behind.exists(), "a dangling symlink was followed");

    // A directory as PATH, with and without --force, and with a trailing slash.
    let sub = out.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let s = sub.to_str().unwrap();
    for extra in [vec!["--to-file", s], vec!["--to-file", s, "--force"]] {
        let mut args = vec!["F_FILE"];
        args.extend(extra);
        let r = put(&args);
        assert!(r.code == 1 && r.err.contains("it is a directory"));
        assert!(r.err.contains("give --to-file the path of a file"));
    }
    let slash = format!("{s}/");
    let r = put(&["F_FILE", "--to-file", &slash]);
    assert!(r.code == 64 && r.err.contains("does not end in a file name"));
    assert!(entries(&sub).is_empty());

    // A missing directory.
    let missing = out.path().join("nope/key");
    let r = put(&["F_FILE", "--to-file", missing.to_str().unwrap()]);
    assert!(r.code == 1 && r.err.contains("cannot open the directory"));

    // Only what the test made is there: no temporary file.
    let mut left = entries(out.path());
    left.retain(|n| n.starts_with('.'));
    assert!(left.is_empty(), "a temporary file was left behind");
}

#[test]
fn to_file_refuses_a_directory_that_other_users_can_swap_files_in() {
    let (_server, guard) = formats_server();
    let dir = guard.path();
    let env = no_env();
    let out = tempfile::tempdir().unwrap();
    let shared = out.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    let target = shared.join("key");
    let t = target.to_str().unwrap();
    for mode in [0o775, 0o777] {
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
        let r = seraf_in(dir, &env, false, &get_args(&["F_FILE", "--to-file", t]));
        assert!(r.code == 1 && r.out.is_empty());
        assert!(
            r.err
                .contains("can be written by other users and is not sticky")
        );
        assert!(
            r.err
                .contains("use a private directory, such as one from `mktemp -d`")
        );
        assert!(entries(&shared).is_empty());
    }
    // Sticky, like /tmp, is fine.
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let r = seraf_in(dir, &env, false, &get_args(&["F_FILE", "--to-file", t]));
    assert!(r.code == 0, "{}", r.err);
    assert!(std::fs::read(&target).unwrap() == BINARY);
}

#[test]
fn the_real_binary_writes_the_file_with_mode_0600_whatever_the_callers_umask() {
    let (_server, guard) = formats_server();
    let dir = guard.path();
    let out = tempfile::tempdir().unwrap();
    std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    for (n, mask) in ["0", "022", "077", "0277"].into_iter().enumerate() {
        let name = format!("key{n}");
        // A relative path, in the working directory.
        let script = format!(
            "umask {mask}; exec \"$0\" --config-dir \"$1\" --repo web --no-env get F_FILE --to-file {name}"
        );
        let output = Command::new("/bin/sh")
            .args(["-c", &script, env!("CARGO_BIN_EXE_seraf")])
            .arg(dir)
            .current_dir(out.path())
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        let path = out.path().join(&name);
        assert!(std::fs::read(&path).unwrap() == BINARY);
        assert!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777 == 0o600,
            "umask {mask} changed the mode"
        );
    }
}

#[test]
fn ls_shows_the_format_in_the_table_and_in_json() {
    let (_server, guard) = formats_server();
    let dir = guard.path();
    let env = no_env();
    let r = seraf_in(dir, &env, false, &["--repo", "web", "--no-env", "ls"]);
    assert!(r.code == 0);
    let table = String::from_utf8(r.out).unwrap();
    let header: Vec<&str> = table.lines().next().unwrap().split_whitespace().collect();
    assert!(header[..4] == ["NAME", "SECURED", "FORMAT", "SCOPE"]);
    let rows: Vec<Vec<&str>> = table
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().collect())
        .collect();
    let row = |name: &str| rows.iter().find(|r| r[0] == name).unwrap().clone();
    assert!(row("F_TEXT")[1..3] == ["no", "text"]);
    assert!(row("F_MULTI")[1..3] == ["no", "multiline"]);
    assert!(row("F_MULTI_SECRET")[1..3] == ["yes", "multiline"]);
    assert!(row("F_FILE")[1..3] == ["no", "file"]);
    assert!(row("F_FILE_SECRET")[1..3] == ["yes", "file"]);
    // Variables that were stored before formats are text.
    assert!(row("PLAIN_VAR")[1..3] == ["no", "text"]);
    assert!(!table.contains("release.jks") && !table.contains("conf.ini"));

    let r = seraf_in(
        dir,
        &env,
        false,
        &["--repo", "web", "--no-env", "ls", "--json"],
    );
    assert!(r.code == 0);
    let json: serde_json::Value = serde_json::from_slice(&r.out).unwrap();
    let find = |name: &str| {
        json.as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name)
            .unwrap()
            .clone()
    };
    assert!(find("F_TEXT")["format"] == "text");
    assert!(find("F_MULTI")["format"] == "multiline");
    assert!(find("F_FILE")["format"] == "file");
    assert!(find("F_FILE_SECRET")["format"] == "file" && find("F_FILE_SECRET")["secured"] == true);
    assert!(find("PLAIN_VAR")["format"] == "text");
    // The other keys are still there.
    assert!(find("F_FILE")["scope"] == "repository" && find("F_FILE")["version"] == 1);
}

#[test]
fn export_leaves_files_out_in_both_formats_with_one_notice() {
    let (_server, guard) = formats_server();
    let dir = guard.path();
    let env = no_env();
    let export = |terminal: bool, extra: &[&str]| {
        let mut all = vec!["--repo", "web", "--no-env", "export"];
        all.extend_from_slice(extra);
        seraf_in(dir, &env, terminal, &all)
    };

    // Shell, with secured values: Multiline is there, files are not.
    let r = export(false, &["--include-secured"]);
    assert!(r.code == 0);
    let text = String::from_utf8(r.out.clone()).unwrap();
    assert!(text.contains("export F_MULTI='line one\nline two\n\tindented\n'\n"));
    assert!(text.contains("export F_TEXT='just text'\n"));
    assert!(text.contains(&format!("export F_MULTI_SECRET='{}'\n", pem_like())));
    assert!(
        !text.contains("F_FILE") && !text.contains("AP+A"),
        "a file was exported"
    );
    assert!(r.err.lines().count() == 1);
    assert!(
        r.err
            .starts_with("seraf: left out the file variables `F_FILE`, `F_FILE_SECRET`: ")
    );
    assert!(r.err.contains("export writes no files"));
    assert!(r.err.contains("`seraf get NAME --to-file PATH`") && r.err.contains("`seraf run`"));

    // What `eval` gives back for Multiline is what is stored.
    let mut child = Command::new("/bin/sh")
        .args(["-c", "eval \"$(cat)\"; printf '%s' \"$F_MULTI\""])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), &r.out).unwrap();
    let evaluated = child.wait_with_output().unwrap();
    assert!(evaluated.stdout == b"line one\nline two\n\tindented\n");

    // Without --include-secured the secured file is not even fetched: only the plain one is
    // named.
    let r = export(false, &[]);
    assert!(r.code == 0);
    assert!(r.err.contains("`F_FILE`") && !r.err.contains("F_FILE_SECRET"));
    assert!(!String::from_utf8(r.out).unwrap().contains("F_FILE"));

    // JSON.
    let r = export(false, &["--format", "json", "--include-secured"]);
    assert!(r.code == 0);
    let parsed: BTreeMap<String, String> = serde_json::from_slice(&r.out).unwrap();
    assert!(parsed["F_MULTI"] == "line one\nline two\n\tindented\n");
    assert!(parsed["F_MULTI_SECRET"] == pem_like());
    assert!(!parsed.keys().any(|k| k.starts_with("F_FILE")));
    assert!(r.err.contains("left out the file variables"));

    // With a prefix the notice names the variables, not the environment names.
    let r = export(false, &["--prefix", "P_", "--include-secured"]);
    assert!(r.err.contains("`F_FILE`") && !r.err.contains("P_F_FILE"));

    // A terminal: plain values only; a secured file does not cause the refusal of C51.
    let r = export(true, &[]);
    assert!(r.code == 0 && !String::from_utf8_lossy(&r.out).contains("F_FILE"));
    let r = export(true, &["--include-secured"]);
    assert!(r.code == 1 && r.err.contains("would write secured values to a terminal"));

    // Naming a file with --only: exit 64, with the same advice, and nothing written.
    for extra in [
        vec!["--only", "F_FILE"],
        vec!["--only", "F_TEXT,F_FILE", "--format", "json"],
        vec!["--only", "F_FILE_SECRET", "--include-secured"],
        // A secured file is not fetched without --include-secured, and is refused all the same.
        vec!["--only", "F_FILE_SECRET"],
        vec!["--only", "F_TEXT,F_FILE_SECRET", "--format", "json"],
    ] {
        let r = export(false, &extra);
        assert!(r.code == 64 && r.out.is_empty(), "{extra:?}");
        assert!(r.err.contains("--only names the file variable"));
        assert!(r.err.contains("export writes no files"));
        assert!(r.err.contains("`seraf get NAME --to-file PATH`") && r.err.contains("`seraf run`"));
    }
    // Text and Multiline can be named.
    let r = export(false, &["--only", "F_TEXT,F_MULTI", "--format", "json"]);
    assert!(r.code == 0 && r.err.is_empty());
    let parsed: BTreeMap<String, String> = serde_json::from_slice(&r.out).unwrap();
    assert!(parsed.len() == 2);
}

#[test]
fn run_still_delivers_every_value_as_before() {
    // B3 changes `run`. Until then it behaves as it did: a file value is its stored text.
    let (_server, guard) = formats_server();
    let dir = guard.path();
    let r = spawn_seraf(
        dir,
        &[],
        &["run", "--only", "F_MULTI,F_FILE", "--"]
            .into_iter()
            .chain(["/bin/sh", "-c", "printf '%s|%s' \"$F_MULTI\" \"$F_FILE\""])
            .collect::<Vec<_>>(),
    );
    assert!(r.code() == Some(0), "{}", r.err);
    let stored = {
        use base64ct::{Base64, Encoding};
        Base64::encode_string(&BINARY)
    };
    assert!(r.out == format!("line one\nline two\n\tindented\n|{stored}").as_bytes());
}
