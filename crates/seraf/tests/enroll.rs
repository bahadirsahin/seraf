//! Tests 69 to 75: `seraf enroll`, `renew` and `unenroll` against a real runner API
//! server, in process.
//!
//! The server is `serafd`'s own, over loopback, with a file store; the client is
//! `seraf::run`, the entry point `main` calls. Tokens come in through
//! [`seraf::Input`], the way standard input would give them.
//!
//! Assertions never print a token, a key or a response: they compare with `==` and use
//! fixed messages.

// `assert_eq!` would print both sides: these tests handle tokens and key files and compare
// with `assert!(a == b)` and fixed messages instead.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::manual_assert_eq,
    clippy::assert_is_empty
)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::fcntl::{Flock, FlockArg};
use rustls_pki_types::{ServerName, UnixTime};
use seraf::files::{LOCK, steps_for};
use seraf::{Env, Input, Memory, Options, RetryPolicy, run};
use seraf_core::{IdentityKind, IdentityName, RepositorySlug, SecretValue, VariableName};
use seraf_pki::{Ca, CaCertificate, CaPin, EnrollmentToken, TokenMacKey, certificates_from_pem};
use seraf_store::{KdfParams, Passphrase, Pattern, RecoveryKey, Rule, Store, Target as VarTarget};
use serafd::api::{ApiConfig, RunnerApi, start};
use serafd::ca;
use serafd::control::records::Listener;

const PASSPHRASE: &[u8] = b"a long enough test passphrase";

struct Server {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    _api: RunnerApi,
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
    store
        .set_variable(
            &VarTarget::Repository(repo_id),
            &VariableName::new("PLAIN_VAR").unwrap(),
            &SecretValue::new("a plain value".to_owned()).unwrap(),
            false,
        )
        .unwrap();

    let mut config = ApiConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![ServerName::try_from("ci.example.org").unwrap()],
    );
    config.refresh_interval = Duration::from_millis(50);
    config.shutdown_grace = Duration::from_millis(500);
    config.enroll_per_source = 1000;
    let api = start(Arc::clone(&store), config).unwrap();
    // No signal here: `start` opens the port by itself. A signal that comes after that would end
    // the cycle, and port 0 would give the next one another port.
    let end = Instant::now() + Duration::from_secs(20);
    while api.control().status.get() != Listener::Listening {
        assert!(Instant::now() < end, "the listener did not open");
        std::thread::sleep(Duration::from_millis(10));
    }
    let port = api.control().status.local_addr().unwrap().port();
    Server {
        _dir: dir,
        store,
        _api: api,
        port,
        ca_der: record.cert_der,
    }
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

    /// A pending runner identity that may read the repository `web`, and its token.
    fn token_for(&self, who: &str) -> String {
        let name = IdentityName::new(who).unwrap();
        let info = self
            .store
            .create_identity(&name, IdentityKind::Runner)
            .unwrap();
        self.store
            .add_rule(
                &name,
                &Rule::Environment {
                    repository: Pattern::Exact(RepositorySlug::new("web").unwrap()),
                    environment: Pattern::Any,
                    allow_protected: false,
                },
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
}

struct Ran {
    code: u8,
    out: String,
    err: String,
}

#[derive(Default)]
struct Setup {
    token: Option<String>,
    now: Option<UnixTime>,
    fail_write_at: Option<usize>,
    env: Option<Env>,
}

fn seraf(dir: &Path, setup: &Setup, args: &[&str]) -> Ran {
    let options = Options {
        retry: RetryPolicy::none(),
        now: setup.now,
        detect: false,
        input: setup
            .token
            .as_ref()
            .map_or(Input::Process, |t| Input::bytes(t.as_bytes())),
        fail_write_at: setup.fail_write_at,
    };
    let mut out = Memory::new(false);
    let mut err = Vec::new();
    let mut all = vec!["seraf", "--config-dir", dir.to_str().unwrap()];
    all.extend_from_slice(args);
    let env = setup.env.clone().unwrap_or_default();
    let code = run(all, &env, &mut out, &mut err, &options);
    Ran {
        code,
        out: String::from_utf8(out.bytes).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

fn plain(dir: &Path, args: &[&str]) -> Ran {
    seraf(dir, &Setup::default(), args)
}

/// `seraf enroll` against `server` with `token`, writing into `dir`.
fn enroll(server: &Server, dir: &Path, token: &str, extra: &[&str]) -> Ran {
    let addr = server.addr();
    let pin = server.pin();
    let mut args = vec![
        "enroll",
        "--server",
        &addr,
        "--ca-pin",
        &pin,
        "--token-stdin",
    ];
    args.extend_from_slice(extra);
    seraf(
        dir,
        &Setup {
            token: Some(token.to_owned()),
            ..Setup::default()
        },
        &args,
    )
}

/// A read that needs the credentials to work.
fn reads_ok(dir: &Path) -> bool {
    let r = plain(dir, &["--repo", "web", "--no-env", "get", "PLAIN_VAR"]);
    r.code == 0 && r.out == "a plain value"
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().mode() & 0o777
}

fn creds(dir: &Path) -> Vec<u8> {
    std::fs::read(dir.join("credentials.pem")).unwrap()
}

fn is_root() -> bool {
    nix::unistd::geteuid().is_root()
}

/// A directory for one machine, inside a temporary one: `seraf enroll` makes it.
fn machine() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("seraf");
    (tmp, dir)
}

// Test 69.
#[test]
fn a_wrong_pin_aborts_before_any_call() {
    let server = start_server();
    let token = server.token_for("runner-pin");
    let (_tmp, dir) = machine();
    let audit_before = server.store.audit_events(1000).unwrap().len();

    let wrong = CaPin::from_bytes([7_u8; 32]).to_string();
    let addr = server.addr();
    let r = seraf(
        &dir,
        &Setup {
            token: Some(token.clone()),
            ..Setup::default()
        },
        &[
            "enroll",
            "--server",
            &addr,
            "--ca-pin",
            &wrong,
            "--token-stdin",
        ],
    );
    assert!(r.code == 1 && r.out.is_empty(), "a wrong pin exits 1");
    assert!(r.err.contains("does not match --ca-pin"));
    assert!(r.err.contains("intercepting"));
    assert!(!r.err.contains(&token), "the token is never printed");

    // Nothing was written and the server saw nothing: no audit entry, and the token is
    // still unused, so the right pin enrolls with it.
    for name in ["ca.pem", "client.toml", "credentials.pem"] {
        assert!(!dir.join(name).exists(), "no file is written");
    }
    assert!(server.store.audit_events(1000).unwrap().len() == audit_before);
    let r = enroll(&server, &dir, &token, &[]);
    assert!(r.code == 0, "the same token still works with the right pin");
    assert!(r.err.is_empty() && r.out.starts_with("enrolled as runner-pin"));
    assert!(reads_ok(&dir));

    // The alias --pin works, and a pin that is not a pin is a usage error.
    let (_t2, dir2) = machine();
    let r = seraf(
        &dir2,
        &Setup {
            token: Some("unused".into()),
            ..Setup::default()
        },
        &[
            "enroll",
            "--server",
            &addr,
            "--ca-pin",
            "sha256:12",
            "--token-stdin",
        ],
    );
    assert!(r.code == 64 && r.err.contains("--ca-pin `sha256:12` is not valid"));
    assert!(!dir2.exists(), "nothing is made for a usage error");
}

// Test 70.
#[test]
fn the_token_is_never_taken_from_the_command_line_or_the_environment() {
    let server = start_server();
    let token = server.token_for("runner-argv");
    let (_tmp, dir) = machine();
    let addr = server.addr();
    let pin = server.pin();

    for args in [
        // As a positional argument.
        vec!["enroll", "--server", &addr, "--ca-pin", &pin, &token],
        // As an option, with a space and with `=`.
        vec![
            "enroll", "--server", &addr, "--ca-pin", &pin, "--token", &token,
        ],
        vec![
            "enroll",
            "--server",
            &addr,
            "--ca-pin",
            &pin,
            "--token=x",
            &token,
        ],
    ] {
        let joined = args.join(" ");
        let r = plain(&dir, &args);
        assert!(r.code == 64, "a token on the command line is a usage error");
        assert!(r.out.is_empty());
        assert!(!r.err.contains(&token) && !r.err.contains("seraf_enr_"));
        assert!(joined.contains(&token), "the test did pass the token");
    }
    // A token given as the value of another option is not repeated either.
    let r = plain(&dir, &["enroll", "--server", &addr, "--ca-pin", &token]);
    assert!(r.code == 64 && !r.err.contains(&token));
    let r = plain(&dir, &["enroll", "--server", &token, "--ca-pin", &pin]);
    assert!(r.code == 64 && !r.err.contains(&token));
    assert!(!dir.exists(), "nothing was written");

    // The environment is not read for a token either: with nothing on standard input
    // there is nothing to enroll with.
    let env = Env::from_pairs([
        ("SERAF_ENROLL_TOKEN", token.as_str()),
        ("SERAF_TOKEN", token.as_str()),
    ]);
    let r = seraf(
        &dir,
        &Setup {
            token: Some(String::new()),
            env: Some(env),
            ..Setup::default()
        },
        &[
            "enroll",
            "--server",
            &addr,
            "--ca-pin",
            &pin,
            "--token-stdin",
        ],
    );
    assert!(r.code == 64 && r.err.contains("no token on standard input"));
    assert!(!dir.exists());

    // Malformed tokens are caught here, before any connection: the server address is a
    // port nobody listens on, and the message is still about the token (C15).
    let flipped = {
        let mut chars: Vec<char> = token.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        chars.into_iter().collect::<String>()
    };
    for (bad, words) in [
        (flipped.as_str(), "checksum mismatch"),
        ("hello", "does not start with seraf_enr_"),
        ("seraf_enr_ABC", "wrong length"),
    ] {
        let r = seraf(
            &dir,
            &Setup {
                token: Some(bad.to_owned()),
                ..Setup::default()
            },
            &[
                "enroll",
                "--server",
                "localhost:1",
                "--ca-pin",
                &pin,
                "--token-stdin",
            ],
        );
        assert!(r.code == 1, "a malformed token exits 1");
        assert!(r.err.contains("the enrollment token is not valid"));
        assert!(r.err.contains(words));
        assert!(!r.err.contains(bad) && !r.err.contains(&token));
        assert!(!r.err.contains("cannot connect"), "no connection was tried");
        assert!(!dir.exists());
    }
}

// Test 71.
#[test]
fn files_have_the_right_modes_and_a_crash_leaves_usable_files() {
    let server = start_server();

    // Modes: the directory is 0700 and every file 0600; client.toml has the defaults.
    let token = server.token_for("runner-modes");
    let (_tmp, dir) = machine();
    let r = enroll(
        &server,
        &dir,
        &token,
        &["--default-repo", "web", "--default-env", "production"],
    );
    assert!(r.code == 0 && r.err.is_empty());
    assert!(mode(&dir) == 0o700, "the directory is private");
    for name in ["ca.pem", "client.toml", "credentials.pem", LOCK] {
        assert!(mode(&dir.join(name)) == 0o600, "a file is private");
    }
    let toml = std::fs::read_to_string(dir.join("client.toml")).unwrap();
    assert!(
        toml == format!(
            "server = \"{}\"\nrepository = \"web\"\nenvironment = \"production\"\n",
            server.addr()
        )
    );
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(names.len() == 4, "no temporary file is left behind");
    // The pem has the key and the one certificate, and the CA is the server's.
    let pem = String::from_utf8(creds(&dir)).unwrap();
    assert!(pem.matches("BEGIN PRIVATE KEY").count() == 1);
    assert!(pem.matches("BEGIN CERTIFICATE").count() == 1);
    let bundle = std::fs::read(dir.join("ca.pem")).unwrap();
    let cas = certificates_from_pem(&bundle).unwrap();
    assert!(cas.len() == 1 && cas[0].as_ref() == server.ca_der.as_slice());
    // The defaults work: no --repo is needed.
    let r = plain(&dir, &["get", "PLAIN_VAR"]);
    assert!(r.code == 0 && r.out == "a plain value");

    // A bad default is refused before the token is spent.
    let token2 = server.token_for("runner-bad-default");
    let (_t2, dir2) = machine();
    let r = enroll(&server, &dir2, &token2, &["--default-repo", ".github"]);
    assert!(r.code == 64 && r.err.contains("--default-repo"));
    assert!(!dir2.exists());

    // A directory that others can write is refused before the token is spent.
    let (t3, dir3) = machine();
    std::fs::create_dir(&dir3).unwrap();
    std::fs::set_permissions(&dir3, std::fs::Permissions::from_mode(0o777)).unwrap();
    let r = enroll(&server, &dir3, &token2, &[]);
    assert!(r.code == 1 && r.err.contains("can be changed by other users"));
    assert!(!dir3.join("credentials.pem").exists());
    drop(t3);
    let (_t4, dir4) = machine();
    assert!(
        enroll(&server, &dir4, &token2, &[]).code == 0,
        "the token was not spent"
    );

    // --owner: only root can give files away; without root another user is refused.
    // (The root side is in the `root_` tests, which need uid 0.)
    if !is_root() {
        let token5 = server.token_for("runner-owner");
        let (_t5, dir5) = machine();
        let r = enroll(&server, &dir5, &token5, &["--owner", "root"]);
        assert!(r.code == 64 && r.err.contains("only root can give files to `root`"));
        assert!(!dir5.exists());
        let r = enroll(&server, &dir5, &token5, &["--owner", "no-such-user-here"]);
        assert!(r.code == 64 && r.err.contains("does not exist"));
        // The user itself is fine.
        let me = nix::unistd::User::from_uid(nix::unistd::geteuid())
            .unwrap()
            .unwrap();
        let r = enroll(&server, &dir5, &token5, &["--owner", &me.name]);
        assert!(r.code == 0 && reads_ok(&dir5));
        assert!(mode(&dir5) == 0o700);
    }
}

// Test 71, a crash while enrolling.
#[test]
fn a_crash_while_enrolling_leaves_whole_files() {
    let server = start_server();
    // At every step of the writes: each file is whole, and the machine either is enrolled
    // and works, or is not enrolled at all (C1). The server allows ten enrollments a
    // minute, and there are ten steps.
    for at in 0..steps_for(3) {
        let who = format!("runner-crash-{at}");
        let token = server.token_for(&who);
        let (_t, dir) = machine();
        let addr = server.addr();
        let pin = server.pin();
        let r = seraf(
            &dir,
            &Setup {
                token: Some(token),
                fail_write_at: Some(at),
                ..Setup::default()
            },
            &[
                "enroll",
                "--server",
                &addr,
                "--ca-pin",
                &pin,
                "--token-stdin",
            ],
        );
        assert!(r.code == 1 && r.err.contains("cannot write"));
        assert!(r.err.contains("ask an operator for a new one"));
        let leftovers = std::fs::read_dir(&dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count();
        assert!(leftovers == 0, "no temporary file is left behind");
        if dir.join("credentials.pem").exists() {
            assert!(reads_ok(&dir));
        } else {
            let r = plain(&dir, &["--repo", "web", "ls"]);
            assert!(r.code == 3 && r.err.contains("not enrolled"));
        }
    }
}

// Test 71, a crash while renewing.
#[test]
fn a_crash_while_renewing_keeps_the_old_credentials_working() {
    let server = start_server();
    // The old credentials keep working, with the new bundle.
    let token = server.token_for("runner-renew-crash");
    let (_t, dir) = machine();
    assert!(enroll(&server, &dir, &token, &[]).code == 0);
    let before = creds(&dir);
    for at in [3, 5] {
        let r = seraf(
            &dir,
            &Setup {
                fail_write_at: Some(at),
                ..Setup::default()
            },
            &["renew", "--force"],
        );
        assert!(r.code == 1 && r.err.contains("cannot write"));
        assert!(r.err.contains("run `seraf renew` again"));
        assert!(creds(&dir) == before, "the old credentials are unchanged");
        assert!(reads_ok(&dir), "the old credentials still work");
    }
    // And the next renewal goes through.
    let r = plain(&dir, &["renew", "--force"]);
    assert!(r.code == 0 && r.out.starts_with("renewed: "));
    assert!(creds(&dir) != before);
    assert!(reads_ok(&dir));
}

// Test 72.
#[test]
fn renewal_waits_for_its_threshold_and_never_runs_twice() {
    let server = start_server();
    let token = server.token_for("runner-threshold");
    let (_tmp, dir) = machine();
    assert!(enroll(&server, &dir, &token, &[]).code == 0);
    let first = creds(&dir);

    // A fresh certificate is not due: nothing happens, and it says when.
    let r = plain(&dir, &["renew"]);
    assert!(r.code == 0 && r.err.is_empty());
    assert!(r.out.starts_with("certificate valid until "));
    assert!(r.out.contains("renewal is due from "));
    assert!(r.out.contains("--force"));
    assert!(creds(&dir) == first, "nothing is renewed before it is due");

    // Another process holds the lock: a second renewal is refused without a call.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join(LOCK))
        .unwrap();
    let held = Flock::lock(lock, FlockArg::LockExclusiveNonblock).unwrap();
    let r = plain(&dir, &["renew", "--force"]);
    assert!(r.code == 1 && r.out.is_empty());
    assert!(
        r.err
            .starts_with("seraf: another `seraf renew` is running for ")
    );
    assert!(r.err.contains("wait for it to finish"));
    assert!(creds(&dir) == first, "a locked renewal changes nothing");
    let r = plain(&dir, &["unenroll"]);
    assert!(r.code == 1 && r.err.contains("another `seraf unenroll` is running"));
    assert!(dir.join("credentials.pem").exists());
    drop(held);

    // Two thirds of 30 days later it is due, by the injected clock.
    let later =
        UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() + 21 * 86_400));
    let r = seraf(
        &dir,
        &Setup {
            now: Some(later),
            ..Setup::default()
        },
        &["renew"],
    );
    assert!(r.code == 0 && r.out.starts_with("renewed: "));
    let second = creds(&dir);
    assert!(second != first, "a due certificate is renewed");
    assert!(reads_ok(&dir));

    // --force renews a certificate that is not due.
    let r = plain(&dir, &["renew", "--force"]);
    assert!(r.code == 0 && r.out.starts_with("renewed: "));
    assert!(creds(&dir) != second);
    assert!(reads_ok(&dir));
    assert!(mode(&dir.join("credentials.pem")) == 0o600);
}

// Test 73.
#[test]
fn the_ca_bundle_is_replaced_on_renewal() {
    let server = start_server();
    let token = server.token_for("runner-bundle");
    let (_tmp, dir) = machine();
    assert!(enroll(&server, &dir, &token, &[]).code == 0);

    // A CA that the server does not use is in the bundle (as an old one would be).
    let stale = Ca::generate(UnixTime::now()).unwrap();
    let mut bundle = std::fs::read_to_string(dir.join("ca.pem")).unwrap();
    bundle.push_str(&seraf_pki::certificates_to_pem(&[stale
        .certificate()
        .der()
        .clone()]));
    std::fs::write(dir.join("ca.pem"), &bundle).unwrap();
    std::fs::set_permissions(dir.join("ca.pem"), std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(certificates_from_pem(bundle.as_bytes()).unwrap().len() == 2);
    assert!(reads_ok(&dir), "an extra CA does not stop the machine");

    let r = plain(&dir, &["renew", "--force"]);
    assert!(r.code == 0);
    let after = std::fs::read(dir.join("ca.pem")).unwrap();
    let cas = certificates_from_pem(&after).unwrap();
    assert!(cas.len() == 1, "the bundle is the server's, not added to");
    assert!(cas[0].as_ref() == server.ca_der.as_slice());
    assert!(mode(&dir.join("ca.pem")) == 0o600);
    assert!(reads_ok(&dir));
}

// Test 74.
#[test]
fn p256_enrolls_and_renews() {
    let server = start_server();
    let token = server.token_for("runner-p256");
    let (_tmp, dir) = machine();
    let r = enroll(&server, &dir, &token, &["--key-type", "p256"]);
    assert!(r.code == 0 && r.err.is_empty());
    assert!(reads_ok(&dir), "a P-256 key can read");
    let status = |dir: &Path| plain(dir, &["status"]).out;
    assert!(status(&dir).contains("P-256, serial "));

    // The default is P-384.
    let token2 = server.token_for("runner-p384");
    let (_t2, dir2) = machine();
    assert!(enroll(&server, &dir2, &token2, &[]).code == 0);
    assert!(status(&dir2).contains("P-384, serial "));

    // Renewal keeps the key type.
    let before = creds(&dir);
    let r = plain(&dir, &["renew", "--force"]);
    assert!(r.code == 0 && r.err.is_empty());
    assert!(creds(&dir) != before);
    assert!(reads_ok(&dir));
    assert!(status(&dir).contains("P-256, serial "));
    let r = plain(&dir2, &["renew", "--force"]);
    assert!(r.code == 0);
    assert!(status(&dir2).contains("P-384, serial "));

    // Only the two types exist.
    let (_t3, dir3) = machine();
    let r = enroll(&server, &dir3, "unused", &["--key-type", "rsa"]);
    assert!(r.code == 64);
}

// Test 75.
#[test]
fn unenroll_revokes_and_deletes_the_files() {
    let server = start_server();
    let token = server.token_for("runner-unenroll");
    let (_tmp, dir) = machine();
    assert!(enroll(&server, &dir, &token, &[]).code == 0);

    // A copy of the credentials, to try them after the revocation.
    let copy_root = tempfile::tempdir().unwrap();
    let copy = copy_root.path().join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["ca.pem", "client.toml", "credentials.pem"] {
        std::fs::copy(dir.join(name), copy.join(name)).unwrap();
        std::fs::set_permissions(copy.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // The server cannot be reached: nothing is deleted, and it can be tried again.
    let offline_root = tempfile::tempdir().unwrap();
    let offline = offline_root.path().join("offline");
    std::fs::create_dir(&offline).unwrap();
    std::fs::set_permissions(&offline, std::fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["ca.pem", "credentials.pem"] {
        std::fs::copy(dir.join(name), offline.join(name)).unwrap();
        std::fs::set_permissions(offline.join(name), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    std::fs::write(offline.join("client.toml"), "server = \"localhost:1\"\n").unwrap();
    std::fs::set_permissions(
        offline.join("client.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let r = plain(&offline, &["unenroll"]);
    assert!(r.code == 4 && r.out.is_empty());
    assert!(
        offline.join("credentials.pem").exists(),
        "nothing is deleted"
    );

    let r = plain(&dir, &["unenroll"]);
    assert!(r.code == 0 && r.err.is_empty());
    assert!(r.out.starts_with("unenrolled: "));
    assert!(r.out.contains("seraf enroll"));
    assert!(!dir.exists(), "the files and the empty directory are gone");

    // The server revoked it: the copy no longer works.
    let r = plain(&copy, &["--repo", "web", "ls"]);
    assert!(
        r.code == 3 && r.out.is_empty(),
        "a revoked identity is refused"
    );
    // And there is nothing left to unenroll.
    let r = plain(&dir, &["unenroll"]);
    assert!(r.code == 3 && r.err.contains("not enrolled"));
}

// The tests below need uid 0 (they are ignored otherwise): run them as root with
// `cargo test -p seraf --test enroll -- --include-ignored root_`. As root, every enroll
// needs `--owner`, so these are the only tests of the file to run that way.

/// A directory root alone controls: root refuses `/tmp` and anything under it.
fn root_tmp() -> tempfile::TempDir {
    tempfile::Builder::new().tempdir_in("/usr/local").unwrap()
}

fn root_machine() -> (tempfile::TempDir, PathBuf) {
    let tmp = root_tmp();
    let dir = tmp.path().join("seraf");
    (tmp, dir)
}

fn root_owner() -> nix::unistd::Uid {
    assert!(is_root(), "these tests must run as root");
    nix::unistd::User::from_name("nobody").unwrap().unwrap().uid
}

// Test 71, root side, and C17.
#[test]
#[ignore = "needs root"]
fn root_enrolls_for_an_owner_and_the_files_belong_to_it() {
    let uid = root_owner();
    let server = start_server();
    let (_t0, dir0) = root_machine();
    let r = plain(&dir0, &["enroll", "--server", "x", "--ca-pin", "x"]);
    assert!(r.code == 64 && r.err.contains("needs --owner"));

    let token = server.token_for("runner-owner");
    let (_t, dir) = root_machine();
    let r = enroll(&server, &dir, &token, &["--owner", "nobody"]);
    assert!(r.code == 0, "root enrolls for another user");
    for name in ["", "ca.pem", "client.toml", "credentials.pem", LOCK] {
        assert!(
            std::fs::metadata(dir.join(name)).unwrap().uid() == uid.as_raw(),
            "the files belong to the owner"
        );
    }
    assert!(mode(&dir) == 0o700);
    assert!(mode(&dir.join("credentials.pem")) == 0o600);

    // Enrolling again over the directory that now belongs to the owner works too.
    let token = server.token_for("runner-owner-again");
    assert!(enroll(&server, &dir, &token, &["--owner", "nobody"]).code == 0);
}

// H1: a symlink where the directory should be is not followed, and nothing behind it is
// changed.
#[test]
#[ignore = "needs root"]
fn root_a_symlinked_config_directory_is_refused_and_nothing_is_chowned() {
    let _ = root_owner();
    let server = start_server();
    let token = server.token_for("runner-link");
    let tmp = root_tmp();
    let target = tmp.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let r = enroll(&server, &link, &token, &["--owner", "nobody"]);
    assert!(r.code == 1 && r.err.contains("symbolic link"));
    let meta = std::fs::metadata(&target).unwrap();
    assert!(meta.uid() == 0 && meta.mode() & 0o777 == 0o755);
    assert!(std::fs::read_dir(&target).unwrap().count() == 0);
    // The token was not spent.
    let (_t, dir) = root_machine();
    assert!(enroll(&server, &dir, &token, &["--owner", "nobody"]).code == 0);
}

// H2: a planted lock file, as a symlink or a hard link, is refused and nothing it points
// at is given to the owner.
#[test]
#[ignore = "needs root"]
fn root_a_planted_lock_symlink_or_hardlink_is_refused() {
    let _ = root_owner();
    let server = start_server();
    let token = server.token_for("runner-lock");
    let tmp = root_tmp();
    let victim = tmp.path().join("victim");
    std::fs::write(&victim, b"x").unwrap();
    let dir = tmp.path().join("seraf");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    std::os::unix::fs::symlink(&victim, dir.join(LOCK)).unwrap();
    let r = enroll(&server, &dir, &token, &["--owner", "nobody"]);
    assert!(r.code == 1 && r.err.contains("symbolic link"));
    assert!(
        std::fs::metadata(&victim).unwrap().uid() == 0,
        "not chowned"
    );

    std::fs::remove_file(dir.join(LOCK)).unwrap();
    std::fs::hard_link(&victim, dir.join(LOCK)).unwrap();
    let r = enroll(&server, &dir, &token, &["--owner", "nobody"]);
    assert!(r.code == 1 && r.err.contains("not a plain file"));
    assert!(
        std::fs::metadata(&victim).unwrap().uid() == 0,
        "not chowned"
    );
    assert!(!dir.join("credentials.pem").exists());
}

/// Removes a directory when dropped, even if the test fails.
#[cfg(target_os = "macos")]
struct RemoveOnDrop(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// macOS: `/etc` is a symlink to `/private/etc`, which root owns. Root enrolls into a
// directory under it, which is how a runner gets `/etc/seraf`. A unique name is used so a
// real `/etc/seraf` is never touched, and it is removed afterwards.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs root"]
fn root_enrolls_into_etc_seraf_on_macos() {
    let uid = root_owner();
    let server = start_server();
    let token = server.token_for("runner-etc");
    let dir = PathBuf::from(format!("/etc/seraf-test-{}", std::process::id()));
    assert!(!dir.exists(), "the test directory does not exist yet");
    let _cleanup = RemoveOnDrop(dir.clone());
    let r = enroll(&server, &dir, &token, &["--owner", "nobody"]);
    assert!(r.code == 0, "root enrolls into /etc through /private/etc");
    for name in ["", "ca.pem", "client.toml", "credentials.pem", LOCK] {
        assert!(
            std::fs::metadata(dir.join(name)).unwrap().uid() == uid.as_raw(),
            "the files belong to the owner"
        );
    }
    assert!(mode(&dir) == 0o700);
    assert!(mode(&dir.join("credentials.pem")) == 0o600);
}
