//! `serafd webhook ...` against the real binary (ADR 0024): every command, every refusal, the
//! secret shown once on standard output and nowhere else, and the URL's path never shown.
//!
//! The receiver itself is not reached from here: loopback is never allowed as a target, even
//! with `--allow-internal`, so a real delivery is tested in the unit tests of the webhook module
//! with a test-only policy. These tests cover the commands, their answers and their refusals.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::assert_is_empty,
    clippy::format_push_string,
    clippy::used_underscore_binding
)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use seraf_store::{KdfParams, Passphrase, RecoveryKey, Store};
use serafd::control::{Request, Status, call};
use zeroize::Zeroizing;

mod common;
use common::{Served, Watched};

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
const LISTEN: &str = "127.0.0.1:0";
const PW: &[u8] = b"a long enough test passphrase";
/// A token in the URL's path and query: no output of any command, log or audit entry may
/// contain it.
const TOKEN: &str = "tok-3b7f9d21-must-never-appear";

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(path).is_err() {
        assert!(Instant::now() < deadline, "the daemon never listened");
        sleep(Duration::from_millis(20));
    }
}

struct Daemon {
    child: Served,
    socket: String,
    db: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Daemon {
    fn start() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("s")
            .tempdir_in("/tmp")
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let db = dir.path().join("seraf.db");
        let socket = dir.path().join("c.sock");
        let store = Store::open(&db).unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(PW).unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        drop(store);
        let child = Command::new(BIN)
            .args(["serve", "--db"])
            .arg(&db)
            .arg("--socket")
            .arg(&socket)
            .args(["--listen", LISTEN, "--log-level", "debug"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn_watched();
        wait_for(&socket);
        Self {
            child,
            socket: socket.to_str().unwrap().to_owned(),
            db,
            _dir: dir,
        }
    }

    fn unseal(&self) {
        let r = call(
            Path::new(&self.socket),
            &Request::Unseal(Zeroizing::new(PW.to_vec())),
        )
        .unwrap();
        assert_eq!(r.status, Status::Ok, "{}", r.message);
    }

    fn webhook(&self, args: &[&str]) -> Output {
        let mut full = vec!["webhook"];
        full.extend_from_slice(args);
        full.extend(["--socket", &self.socket]);
        run(&full)
    }

    /// Stops the daemon cleanly and returns everything it logged.
    fn stop(mut self) -> (String, std::path::PathBuf, tempfile::TempDir) {
        kill(
            Pid::from_raw(i32::try_from(self.child.id()).unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        let mut log = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut log)
            .unwrap();
        let status = self.child.wait().unwrap();
        assert_eq!(status.code(), Some(0));
        (log, self.db, self._dir)
    }
}

fn with_stdin(args: &[&str], input: &[u8]) -> Output {
    use std::io::Write;
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn secret_of(out: &Output) -> String {
    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    let secret = stdout.trim_end_matches('\n');
    assert!(
        secret.starts_with("whsec_") && secret.len() == 6 + 44 && !secret.contains('\n'),
        "stdout is not the secret alone: {stdout:?}"
    );
    secret.to_owned()
}

#[test]
fn the_webhook_commands_end_to_end_and_the_secret_is_shown_once() {
    let d = Daemon::start();
    let mut printed = String::new();
    let mut note = |out: &Output| {
        printed.push_str(&format!("{}\n{}\n", text(&out.stdout), text(&out.stderr)));
    };

    // Sealed: every command says what to do.
    let out = d.webhook(&["show"]);
    note(&out);
    assert_eq!(out.status.code(), Some(4));
    assert!(
        text(&out.stderr).contains("`serafd unseal`"),
        "{}",
        text(&out.stderr)
    );
    d.unseal();

    // Nothing set yet.
    let out = d.webhook(&["show"]);
    note(&out);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains("Webhook: not set"));
    for cmd in [&["enable"][..], &["disable"], &["rotate-secret"], &["test"]] {
        let out = d.webhook(cmd);
        note(&out);
        assert_eq!(out.status.code(), Some(1), "{cmd:?}");
        assert!(
            text(&out.stderr).contains("`serafd webhook set` and type the URL"),
            "{cmd:?}: {}",
            text(&out.stderr)
        );
        assert!(out.stdout.is_empty());
    }

    // The first `set`: the secret alone on standard output, the advice on standard error.
    let url = format!("https://hooks.example.com/services/{TOKEN}?key={TOKEN}");
    let out = d.webhook(&["set", &url]);
    note(&out);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let first_secret = secret_of(&out);
    let stderr = text(&out.stderr);
    assert!(stderr.contains("https://hooks.example.com/***"), "{stderr}");
    assert!(stderr.contains("shown once"), "{stderr}");
    assert!(!stderr.contains(&first_secret) && !stderr.contains(TOKEN));

    // `--quiet` prints no advice.
    // `show` has the origin, the key id and no secret and no path.
    let out = d.webhook(&["show"]);
    note(&out);
    let shown = text(&out.stdout);
    assert!(shown.contains("Webhook: on"), "{shown}");
    assert!(
        shown.contains("URL: https://hooks.example.com/***"),
        "{shown}"
    );
    assert!(shown.contains("Internal targets: not allowed"), "{shown}");
    assert!(shown.contains("Signing key id: "), "{shown}");
    assert!(shown.contains("Last delivery: none yet"), "{shown}");
    assert!(!shown.contains(&first_secret) && !shown.contains(TOKEN));

    // A second `set` changes the URL and shows no new secret.
    let out = d.webhook(&["set", &format!("https://other.example.org/{TOKEN}")]);
    note(&out);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        !text(&out.stdout).contains("whsec_"),
        "a second set shows no secret"
    );
    assert!(text(&out.stdout).contains("https://other.example.org/***"));
    assert!(!text(&out.stderr).contains("whsec_"));

    // Refusals say what to do next, and exit 1.
    for (args, needle) in [
        (
            vec!["set", "http://hooks.example.com/x"],
            "--allow-internal",
        ),
        (
            vec!["set", "https://user:pw@hooks.example.com/x"],
            "user name or password",
        ),
        (vec!["set", "https://hooks.example.com/x#frag"], "fragment"),
        (vec!["set", "https://2130706433/x"], "host"),
        (vec!["set", "ftp://hooks.example.com/x"], "https://"),
        (vec!["set", "https://127.0.0.1/x"], "never allowed"),
        (
            vec!["set", "--allow-internal", "http://127.0.0.1:8080/x"],
            "never allowed",
        ),
        (
            vec!["set", "--allow-internal", "http://169.254.169.254/x"],
            "never allowed",
        ),
        (vec!["set", "https://[::1]/x"], "never allowed"),
        (
            vec!["set", "--allow-internal", "http://93.184.216.34/x"],
            "https:// URL for a public receiver",
        ),
        (vec!["set", "https://10.0.0.5/x"], "--allow-internal"),
        (
            vec!["set", "https://[::ffff:10.0.0.5]/x"],
            "--allow-internal",
        ),
    ] {
        let out = d.webhook(&args);
        note(&out);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = text(&out.stderr);
        assert!(stderr.contains(needle), "{args:?}: {stderr}");
        assert!(
            stderr.contains("`serafd webhook set") && stderr.contains("and type the URL"),
            "{args:?}: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    // A usage error never echoes the URL.
    let out = d.webhook(&[
        "set",
        "--bogus-flag",
        &format!("https://h.example.com/{TOKEN}"),
    ]);
    note(&out);
    assert_eq!(out.status.code(), Some(2));
    assert!(!text(&out.stderr).contains(TOKEN) && !text(&out.stderr).contains("bogus"));
    // (`set` without a URL asks on the terminal: covered by the unit tests, since a test run
    // may have a terminal.)

    // An internal target works only with the flag; the receiver stays "not allowed" otherwise.
    let out = d.webhook(&["set", "--allow-internal", "http://10.0.0.5:8080/in"]);
    note(&out);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(!text(&out.stdout).contains("whsec_"));
    assert!(text(&d.webhook(&["show"]).stdout).contains("Internal targets: allowed"));
    // Changing the URL with the flag off turns it off again.
    let out = d.webhook(&["set", "https://hooks.example.com/again"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&d.webhook(&["show"]).stdout).contains("Internal targets: not allowed"));

    // The URL from standard input: no advice about the command line, and a trailing line
    // break is not part of it.
    let mut full = vec!["webhook", "set", "-", "--allow-internal"];
    full.extend(["--socket", &d.socket]);
    let out = with_stdin(&full, format!("http://10.0.0.6:8080/{TOKEN}\n").as_bytes());
    note(&out);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        !text(&out.stderr).contains("command line"),
        "{}",
        text(&out.stderr)
    );
    assert!(!text(&out.stdout).contains("whsec_"));
    assert!(text(&d.webhook(&["show"]).stdout).contains("URL: http://10.0.0.6:8080/***"));
    // An empty or too long input is refused with the next step, and changes nothing.
    for input in [&b""[..], &b"\n"[..]] {
        let mut full = vec!["webhook", "set", "-"];
        full.extend(["--socket", &d.socket]);
        let out = with_stdin(&full, input);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            text(&out.stderr).contains("webhook set"),
            "{}",
            text(&out.stderr)
        );
    }
    assert!(text(&d.webhook(&["show"]).stdout).contains("URL: http://10.0.0.6:8080/***"));
    // On the command line, the advice is printed (and never the URL).
    let out = d.webhook(&["set", "https://hooks.example.com/again2"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        text(&out.stderr).contains("shell history"),
        "{}",
        text(&out.stderr)
    );
    assert!(!text(&out.stderr).contains("again2"));

    // Switch off and on.
    let out = d.webhook(&["disable"]);
    note(&out);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains("switched off"));
    assert!(text(&d.webhook(&["show"]).stdout).contains("Webhook: off"));
    let out = d.webhook(&["enable"]);
    note(&out);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains("switched on"));

    // Rotation shows a new secret at once, once.
    let out = d.webhook(&["rotate-secret"]);
    note(&out);
    assert_eq!(out.status.code(), Some(0));
    let second_secret = secret_of(&out);
    assert_ne!(first_secret, second_secret);
    assert!(text(&out.stderr).contains("old secret stops working at once"));
    let out = d.webhook(&["rotate-secret", "--quiet"]);
    note(&out);
    let third_secret = secret_of(&out);
    assert!(text(&out.stderr).is_empty(), "--quiet prints no advice");
    assert_ne!(second_secret, third_secret);

    // A test message to a name that resolves to loopback is refused, never sent; the second
    // one inside ten seconds waits.
    let out = d.webhook(&["set", "https://localhost:9/hook"]);
    note(&out);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out = d.webhook(&["test"]);
    note(&out);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("Webhook not sent: localhost resolves to") && stderr.contains("loopback"),
        "{stderr}"
    );
    let out = d.webhook(&["test"]);
    note(&out);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("wait "), "{}", text(&out.stderr));
    let shown = text(&d.webhook(&["show"]).stdout);
    assert!(shown.contains("webhook.test"), "{shown}");
    assert!(shown.contains("not sent: blocked_address"), "{shown}");

    // `clear` asks, and with `--yes` removes; a second one says there was nothing.
    let out = d.webhook(&["clear"]);
    note(&out);
    assert_eq!(out.status.code(), Some(1), "no terminal and no --yes");
    assert!(text(&out.stderr).contains("--yes"), "{}", text(&out.stderr));
    assert!(text(&d.webhook(&["show"]).stdout).contains("Webhook: on"));
    let out = d.webhook(&["clear", "--yes"]);
    note(&out);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&d.webhook(&["show"]).stdout).contains("Webhook: not set"));
    let out = d.webhook(&["clear", "--yes"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains("no webhook was set"));

    // After a seal, the commands refuse again.
    assert_eq!(
        call(Path::new(&d.socket), &Request::Seal).unwrap().status,
        Status::Ok
    );
    let out = d.webhook(&["set", "https://hooks.example.com/x"]);
    assert_eq!(out.status.code(), Some(4));
    assert!(text(&out.stderr).contains("`serafd unseal`"));

    // Nothing the commands printed, the daemon logged or the audit log holds has the secrets
    // or the token.
    let (log, db, _dir) = d.stop();
    let audit = {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let mut stmt = conn
            .prepare("SELECT actor || ' ' || action || ' ' || COALESCE(subject, '') || ' ' || detail FROM audit_log ORDER BY id")
            .unwrap();
        stmt.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
            .join("\n")
    };
    for action in [
        "webhook.set",
        "webhook.enable",
        "webhook.disable",
        "webhook.rotate",
        "webhook.test",
        "webhook.clear",
    ] {
        assert!(
            audit.contains(action),
            "no {action} in the audit log:\n{audit}"
        );
    }
    let mut everything = format!("{printed}\n{log}\n{audit}");
    // The secrets are of course printed once, on standard output: those lines are not part of
    // `printed` above (it holds every stdout too), so take them out before looking.
    for secret in [&first_secret, &second_secret, &third_secret] {
        everything = everything.replace(secret.as_str(), "SECRET-SHOWN-ONCE");
        assert!(!log.contains(secret.as_str()) && !audit.contains(secret.as_str()));
        let raw = &secret["whsec_".len()..];
        assert!(!log.contains(raw) && !audit.contains(raw));
    }
    assert!(
        !everything.contains(TOKEN),
        "the URL's path leaked:\n{everything}"
    );
    assert!(
        !everything.contains("whsec_"),
        "a secret leaked:\n{everything}"
    );
    // The database file holds neither in the clear.
    let bytes = fs::read(&db).unwrap();
    let has = |needle: &str| bytes.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(!has(TOKEN) && !has("whsec_") && !has(&first_secret["whsec_".len()..]));
}
