//! The real binary: `serve` as a child process, the client commands against it, and SIGTERM.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

const BIN: &str = env!("CARGO_BIN_EXE_serafd");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        sleep(Duration::from_millis(20));
    }
}

fn wait_exit(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "serafd did not exit");
        sleep(Duration::from_millis(20));
    }
}

#[test]
fn version_first_line_is_exactly_name_and_version() {
    let out = run(&["--version"]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        stdout.lines().next(),
        Some(concat!("serafd ", env!("CARGO_PKG_VERSION")))
    );
}

#[test]
fn usage_errors_exit_2() {
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_eq!(run(&["bogus"]).status.code(), Some(2));
    assert_eq!(run(&["unseal", "--passphrase", "x"]).status.code(), Some(2));
    // No option ever takes a secret.
    assert_eq!(run(&["unseal", "--recovery", "KEY"]).status.code(), Some(2));
    assert_eq!(
        run(&["recovery", "rotate", "--key", "X"]).status.code(),
        Some(2)
    );
    assert_eq!(run(&["recovery"]).status.code(), Some(2));
    assert_eq!(run(&["passphrase"]).status.code(), Some(2));
}

#[test]
fn help_lists_the_new_commands() {
    let out = run(&["--help"]);
    assert!(out.status.success());
    let help = text(&out.stdout);
    for word in ["passphrase", "recovery"] {
        assert!(help.contains(word), "{word}");
    }
    let out = run(&["unseal", "--help"]);
    assert!(text(&out.stdout).contains("--recovery"));
    let out = run(&["recovery", "--help"]);
    let help = text(&out.stdout);
    assert!(help.contains("rotate") && help.contains("status"));
}

#[test]
fn clients_report_a_missing_daemon() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    let socket = dir.path().join("none.sock");
    let socket = socket.to_str().unwrap();
    // Everything but health: 4. health: 1. None of them prompts.
    let commands: [(&[&str], i32); 10] = [
        (&["status"], 4),
        (&["seal"], 4),
        (&["unseal"], 4),
        (&["unseal", "--recovery"], 4),
        (&["init"], 4),
        (&["passphrase", "change"], 4),
        (&["passphrase", "reset"], 4),
        (&["recovery", "rotate"], 4),
        (&["recovery", "status"], 4),
        (&["health"], 1),
    ];
    for (cmd, code) in commands {
        let mut args = cmd.to_vec();
        args.extend(["--socket", socket]);
        let out = run(&args);
        assert_eq!(out.status.code(), Some(code), "{cmd:?}");
        assert!(text(&out.stdout).is_empty(), "{cmd:?}");
        assert!(text(&out.stderr).contains("not running"), "{cmd:?}");
    }
}

#[test]
fn serve_status_health_and_sigterm() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    let (db_s, socket_s) = (db.to_str().unwrap(), socket.to_str().unwrap());

    let mut child = Command::new(BIN)
        .args(["serve", "--db", db_s, "--socket", socket_s])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(&socket);

    // A fresh store is uninitialized: status says so and exits 4, health exits 0.
    let status = run(&["status", "--socket", socket_s]);
    assert_eq!(status.status.code(), Some(4));
    assert_eq!(text(&status.stdout), "uninitialized");
    let health = run(&["health", "--socket", socket_s]);
    assert_eq!(health.status.code(), Some(0));
    assert_eq!(text(&health.stdout), "uninitialized");
    // No keystore, so no recovery key: exit 4, and the word says why.
    let recovery = run(&["recovery", "status", "--socket", socket_s]);
    assert_eq!(recovery.status.code(), Some(4));
    assert_eq!(text(&recovery.stdout), "uninitialized");
    // The commands that need a terminal refuse an uninitialized store before prompting.
    for args in [
        &["unseal", "--recovery"][..],
        &["passphrase", "reset"],
        &["passphrase", "change"],
        &["recovery", "rotate"],
    ] {
        let mut full = args.to_vec();
        full.extend(["--socket", socket_s]);
        let out = run(&full);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(text(&out.stderr).contains("not initialized"), "{args:?}");
    }
    // Sealing an uninitialized store is a harmless no-op.
    assert_eq!(run(&["seal", "--socket", socket_s]).status.code(), Some(0));

    // A second daemon on the same socket and database must not start.
    let second = Command::new(BIN)
        .args(["serve", "--db", db_s, "--socket", socket_s])
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(1));
    assert!(socket.exists(), "the live daemon's socket must stay");

    // SIGTERM: exit 0, socket removed.
    let started = Instant::now();
    kill(
        Pid::from_raw(i32::try_from(child.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    let status = wait_exit(&mut child);
    assert_eq!(status.code(), Some(0), "{status:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!socket.exists());

    assert_eq!(
        run(&["status", "--socket", socket_s]).status.code(),
        Some(4)
    );
    assert_eq!(
        run(&["health", "--socket", socket_s]).status.code(),
        Some(1)
    );
}

#[test]
fn sigint_also_stops_the_daemon_cleanly() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    let mut child = Command::new(BIN)
        .args([
            "serve",
            "--db",
            db.to_str().unwrap(),
            "--socket",
            socket.to_str().unwrap(),
        ])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&socket);
    kill(
        Pid::from_raw(i32::try_from(child.id()).unwrap()),
        Signal::SIGINT,
    )
    .unwrap();
    assert_eq!(wait_exit(&mut child).code(), Some(0));
    assert!(!socket.exists());
}
