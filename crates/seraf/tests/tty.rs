//! Test: `seraf enroll` through a real terminal.
//!
//! The in-process tests give the token through [`seraf::Input`]. This one runs the real
//! binary under `script`, which gives it a pseudo-terminal, waits for the prompt, and
//! types the token the way a person would (echo is off, so the token is not shown).
//! On macOS `script` is `script -q /dev/null CMD ARGS...`; on Linux it is
//! `script -qec 'CMD ARGS' /dev/null`. If `script` is not installed the test skips.
//!
//! Assertions never print a token, a key or a response: they compare with `==` and use
//! fixed messages.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::manual_assert_eq
)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rustls_pki_types::ServerName;
use seraf_core::{IdentityKind, IdentityName, RepositorySlug, SecretValue, VariableName};
use seraf_pki::{CaCertificate, EnrollmentToken, TokenMacKey};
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

/// The `script` program, if the host has one.
fn find_script() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join("script"))
            .find(|p| p.is_file())
    })
}

/// The command that runs `seraf` with `args` inside a pseudo-terminal.
fn under_script(script: &Path, bin: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(script);
    if cfg!(target_os = "macos") {
        cmd.args(["-q", "/dev/null"]).arg(bin).args(args);
    } else {
        let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let line = std::iter::once(bin.to_str().unwrap())
            .chain(args.iter().copied())
            .map(quote)
            .collect::<Vec<_>>()
            .join(" ");
        cmd.args(["-qec", &line, "/dev/null"]);
    }
    cmd
}

#[test]
fn enroll_reads_the_token_from_a_real_terminal() {
    let Some(script) = find_script() else {
        eprintln!("SKIPPED: `script` was not found on PATH, so no terminal can be made");
        return;
    };
    if nix::unistd::geteuid().is_root() {
        // As root, `enroll` needs `--owner` and a root-controlled directory (not /tmp).
        eprintln!("SKIPPED: this test must not run as root");
        return;
    }
    let server = start_server();
    let token = server.token_for("runner-tty");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("seraf");
    let bin = Path::new(env!("CARGO_BIN_EXE_seraf"));
    let addr = server.addr();
    let pin = server.pin();
    let dir_arg = dir.to_str().unwrap();
    let mut child = under_script(
        &script,
        bin,
        &[
            "--config-dir",
            dir_arg,
            "enroll",
            "--server",
            &addr,
            "--ca-pin",
            &pin,
        ],
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();

    // Everything the terminal shows, read on a thread so that waiting cannot block.
    let (tx, rx) = mpsc::channel::<u8>();
    let mut stdout = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        let mut byte = [0_u8; 1];
        while stdout.read(&mut byte).is_ok_and(|n| n == 1) {
            if tx.send(byte[0]).is_err() {
                break;
            }
        }
    });
    let mut shown = Vec::new();
    let end = Instant::now() + Duration::from_secs(30);
    // The prompt flushes pending input, so the token is typed only once it is shown.
    while !shown.ends_with(b"Enrollment token: ") {
        assert!(
            Instant::now() < end,
            "the token prompt did not appear; the terminal showed: {}",
            String::from_utf8_lossy(&shown)
        );
        if let Ok(b) = rx.recv_timeout(Duration::from_millis(100)) {
            shown.push(b);
        }
    }
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(token.as_bytes()).unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();

    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > end {
            let _ = child.kill();
            panic!("enroll did not finish");
        }
        while let Ok(b) = rx.try_recv() {
            shown.push(b);
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    drop(stdin);
    while let Ok(b) = rx.recv_timeout(Duration::from_millis(200)) {
        shown.push(b);
    }
    assert!(status.success(), "enroll through a terminal succeeds");
    assert!(
        !shown.windows(token.len()).any(|w| w == token.as_bytes()),
        "the token was not echoed"
    );
    for name in ["ca.pem", "client.toml", "credentials.pem"] {
        assert!(dir.join(name).is_file(), "the files were written");
    }

    // The new credentials work.
    let out = Command::new(bin)
        .args(["--config-dir", dir_arg, "--repo", "web", "--no-env", "get"])
        .arg("PLAIN_VAR")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success() && out.stdout == b"a plain value",
        "the enrolled machine can read a value"
    );
}
