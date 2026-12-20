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
use seraf_core::{
    FileName, IdentityKind, IdentityName, RepositorySlug, SecretValue, ValueFormat, VariableName,
};
use seraf_pki::{CaCertificate, EnrollmentToken, TokenMacKey};
use seraf_store::{
    KdfParams, Passphrase, Pattern, RecoveryKey, Rule, SecuredChoice, Store, Target as VarTarget,
    ValueChange,
};
use serafd::api::{ApiConfig, RunnerApi, start};
use serafd::ca;
use serafd::control::records::Listener;

const PASSPHRASE: &[u8] = b"a long enough test passphrase";
/// A file that is not text, with a marker that must never reach a terminal.
const TTY_FILE_MARK: &str = "tty-file-marker";
const TTY_FILE_BYTES: [u8; 21] = *b"tty-file-marker\0\xff\x80\r\n\x01";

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

    let target = VarTarget::Repository(store.ensure_repository(&repo).unwrap());
    let put = |name: &str, text: String, format, file: Option<&str>, secured: bool| {
        let value = SecretValue::new(text).unwrap();
        let file_name = file.map(|f| FileName::new(f).unwrap());
        store
            .put_variable_change(
                &target,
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
    };
    let stored = {
        use base64ct::{Base64, Encoding};
        Base64::encode_string(&TTY_FILE_BYTES)
    };
    put(
        "TTY_FILE",
        stored.clone(),
        ValueFormat::File,
        Some("k.p12"),
        false,
    );
    put(
        "TTY_FILE_SECRET",
        stored,
        ValueFormat::File,
        Some("s.p12"),
        true,
    );
    put(
        "TTY_MULTI_SECRET",
        "tty-multi-line-1\ntty-multi-line-2\n".to_owned(),
        ValueFormat::Multiline,
        None,
        true,
    );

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

/// The `get` command under a pseudo-terminal: everything the terminal showed, and whether it
/// succeeded.
fn get_on_a_terminal(script: &Path, dir: &Path, extra: &[&str]) -> (bool, Vec<u8>) {
    let bin = Path::new(env!("CARGO_BIN_EXE_seraf"));
    let mut args = vec![
        "--config-dir",
        dir.to_str().unwrap(),
        "--repo",
        "web",
        "get",
    ];
    args.extend_from_slice(extra);
    let output = under_script(script, bin, &args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (output.status.success(), output.stdout)
}

#[test]
fn get_never_writes_a_file_value_to_a_real_terminal() {
    let Some(script) = find_script() else {
        eprintln!("SKIPPED: `script` was not found on PATH, so no terminal can be made");
        return;
    };
    if nix::unistd::geteuid().is_root() {
        eprintln!("SKIPPED: this test must not run as root");
        return;
    }
    let server = start_server();
    let token = server.token_for("runner-tty-get");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("seraf");
    let bin = Path::new(env!("CARGO_BIN_EXE_seraf"));
    // Enrolled without a terminal: the token comes from standard input.
    let mut child = Command::new(bin)
        .args(["--config-dir", dir.to_str().unwrap(), "enroll", "--server"])
        .arg(server.addr())
        .args(["--ca-pin", &server.pin(), "--token-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{token}\n").as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success(), "enrolling works");

    let shown = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    // Plain and secured files, with and without --reveal: refused, and nothing of the file is
    // on the terminal.
    for extra in [
        vec!["TTY_FILE"],
        vec!["TTY_FILE", "--reveal"],
        vec!["TTY_FILE_SECRET", "--reveal"],
    ] {
        let (ok, out) = get_on_a_terminal(&script, &dir, &extra);
        let text = shown(&out);
        assert!(!ok, "a file was written to a terminal: {extra:?}");
        assert!(text.contains("is a file, and files are never written to a terminal"));
        assert!(text.contains("--to-file PATH"));
        assert!(
            !text.contains(TTY_FILE_MARK),
            "file content reached the terminal"
        );
        assert!(!out.contains(&0), "binary bytes reached the terminal");
    }
    // A secured multiline value is refused on a terminal, and shown with --reveal.
    let (ok, out) = get_on_a_terminal(&script, &dir, &["TTY_MULTI_SECRET"]);
    assert!(!ok && shown(&out).contains("is secured"));
    assert!(!shown(&out).contains("tty-multi-line"));
    let (ok, out) = get_on_a_terminal(&script, &dir, &["TTY_MULTI_SECRET", "--reveal"]);
    assert!(ok && shown(&out).contains("tty-multi-line"));
    // --to-file works from a terminal and says so on one line.
    let target = tmp.path().join("out.bin");
    let (ok, out) = get_on_a_terminal(
        &script,
        &dir,
        &["TTY_FILE", "--to-file", target.to_str().unwrap()],
    );
    assert!(ok, "--to-file works from a terminal: {}", shown(&out));
    assert!(shown(&out).contains("wrote `TTY_FILE` to "));
    assert!(std::fs::read(&target).unwrap() == TTY_FILE_BYTES);
}
