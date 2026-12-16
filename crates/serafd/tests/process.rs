//! The real binary: `serve` as a child process, the client commands against it, and SIGTERM.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use seraf_store::{KdfParams, Passphrase, RecoveryKey, Store};
use serafd::control::{Request, Status, call};
use zeroize::Zeroizing;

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
fn var_usage_errors_exit_2_and_never_echo_a_stray_value() {
    let stray = "hunter2-stray-marker";
    for (i, args) in [
        &["var", "set", "NAME"][..],
        &["var", "set", "--env", "e", "NAME"],
        &["var", "set", "--global", "--repo", "r", "NAME"],
        &["var", "set", "--global", "--secured", "--plain", "NAME"],
        &["var", "set", "--global", "--create", "NAME"],
        &["var", "set", "--global", "--value", stray, "NAME"],
        &["var", "set", "--global", "NAME", stray],
        &["var", "set", "--global", "1BAD"],
        &["var", "set", "--global", stray],
        &["var", "rm", "NAME"],
        &["var", "rm", "--global", "--yes", "bad name"],
        &["var", "ls", "--env", "e"],
        &["var", "ls", "--repo", "bad slug"],
        &["var"],
    ]
    .iter()
    .enumerate()
    {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "case {i}");
        assert!(!text(&out.stderr).contains(stray), "case {i}");
        assert!(text(&out.stdout).is_empty(), "case {i}");
    }
    let out = run(&[
        "var",
        "set",
        "--global",
        "NAME",
        stray,
        "--socket",
        "/nonexistent/s",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("shell history"));
}

#[test]
fn a_mistyped_value_is_never_echoed_by_the_parser() {
    let marker = "hunter2-parser-marker";
    let long = format!("--{marker}");
    let eq = format!("--stdin={marker}");
    let short = format!("-h{marker}");
    for (i, args) in [
        vec!["var", "set", "--global", "NAME", &long],
        vec!["var", "set", "--global", &eq, "NAME"],
        vec!["var", "set", "--global", "NAME", &short],
        vec!["var", "rm", "--global", "NAME", marker],
        vec!["var", "rm", "--global", "NAME", &long],
        vec!["var", "set", "--global", "NAME", marker],
        vec!["var", &short],
    ]
    .iter()
    .enumerate()
    {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "case {i}");
        assert!(!text(&out.stdout).contains(marker), "case {i}");
        assert!(!text(&out.stderr).contains(marker), "case {i}");
        assert!(text(&out.stderr).contains("rotate it"), "case {i}");
    }
    // Help and other commands are unaffected.
    assert_eq!(run(&["var", "set", "--help"]).status.code(), Some(0));
    assert_eq!(run(&["seal", "-h"]).status.code(), Some(0));
    assert_eq!(run(&["seal", "--bogus"]).status.code(), Some(2));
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
    let commands: [(&[&str], i32); 16] = [
        (&["status"], 4),
        (&["seal"], 4),
        (&["unseal"], 4),
        (&["unseal", "--recovery"], 4),
        (&["init"], 4),
        (&["passphrase", "change"], 4),
        (&["passphrase", "reset"], 4),
        (&["recovery", "rotate"], 4),
        (&["recovery", "status"], 4),
        (&["var", "ls"], 4),
        (&["var", "ls", "--repo", "r", "--env", "e"], 4),
        (&["var", "set", "--global", "K"], 4),
        (
            &["var", "set", "--repo", "r", "--create", "--stdin", "K"],
            4,
        ),
        (&["var", "rm", "--global", "--yes", "K"], 4),
        (&["var", "list", "--global"], 4),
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

const PW: &[u8] = b"a long enough test passphrase";
/// A value no output of any command or of the daemon may contain.
const MARKER: &str = "zq-marker-3b7f9d21-must-never-appear";

/// A database holding a keystore, sealed (weak KDF parameters).
fn initialized_db(path: &Path) {
    let store = Store::open(path).unwrap();
    store
        .initialize(
            &Passphrase::from_bytes(PW).unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
}

/// Runs a command with `input` on its standard input.
fn run_with_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// Everything a command printed.
fn printed(out: &Output) -> String {
    format!("{}\n{}", text(&out.stdout), text(&out.stderr))
}

#[test]
#[allow(clippy::too_many_lines)] // one long scenario against one daemon
fn the_var_commands_against_a_running_daemon_never_leak_a_value() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    let (db_s, socket_s) = (db.to_str().unwrap(), socket.to_str().unwrap());
    initialized_db(&db);

    let mut daemon = Command::new(BIN)
        .args([
            "serve",
            "--db",
            db_s,
            "--socket",
            socket_s,
            "--log-level",
            "debug",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(&socket);
    let unseal = call(&socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);

    let mut everything = String::new();
    let mut var = |args: &[&str], input: Option<&[u8]>| -> (Option<i32>, String, String) {
        let mut full = vec!["var"];
        full.extend_from_slice(args);
        full.extend(["--socket", socket_s]);
        let out = match input {
            Some(bytes) => run_with_stdin(&full, bytes),
            None => run(&full),
        };
        everything.push_str(&printed(&out));
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };

    // A new secured variable, with the repository and environment created.
    let (code, stdout, stderr) = var(
        &[
            "set",
            "--repo",
            "myapp",
            "--env",
            "production",
            "--create",
            "--stdin",
            "DB_PASSWORD",
        ],
        Some(MARKER.as_bytes()),
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "DB_PASSWORD set in environment myapp/production: version 1 (secured, new)"
    );
    assert!(stderr.contains("repository myapp will be created"));
    assert!(stderr.contains("environment myapp/production will be created"));
    assert!(stderr.contains("new, secured"));

    // A plain variable with a trailing newline: stored as is, with a note.
    let with_newline = format!("{MARKER}\n");
    let (code, stdout, stderr) = var(
        &["set", "--repo", "myapp", "--plain", "--stdin", "LOG_LEVEL"],
        Some(with_newline.as_bytes()),
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.ends_with("version 1 (plain, new)"), "{stdout}");
    assert!(stderr.contains("ends with a newline"));
    assert!(!stderr.contains("will be created"));
    // A global variable, and a second version of it.
    let (code, ..) = var(
        &["set", "--global", "--stdin", "G"],
        Some(MARKER.as_bytes()),
    );
    assert_eq!(code, Some(0));
    let (code, stdout, _) = var(
        &["set", "--global", "--stdin", "G"],
        Some(MARKER.as_bytes()),
    );
    assert_eq!(code, Some(0));
    assert!(stdout.ends_with("version 2 (secured)"), "{stdout}");

    // Refusals: a secured variable cannot become plain; an empty value; a missing repository.
    let (code, _, stderr) = var(
        &[
            "set",
            "--repo",
            "myapp",
            "--env",
            "production",
            "--plain",
            "--stdin",
            "DB_PASSWORD",
        ],
        Some(MARKER.as_bytes()),
    );
    assert_eq!(code, Some(1));
    assert!(stderr.contains("cannot be made plain"), "{stderr}");
    let (code, _, stderr) = var(&["set", "--global", "--stdin", "E"], Some(b""));
    assert_eq!(code, Some(1));
    assert!(stderr.contains("--allow-empty"), "{stderr}");
    let (code, ..) = var(
        &["set", "--global", "--stdin", "--allow-empty", "E"],
        Some(b""),
    );
    assert_eq!(code, Some(0));
    let (code, _, stderr) = var(&["set", "--global", "--stdin", "N"], Some(b"a\0b"));
    assert_eq!(code, Some(1));
    assert!(stderr.contains("NUL"), "{stderr}");
    let (code, _, stderr) = var(
        &["set", "--repo", "MyApp", "--stdin", "K"],
        Some(MARKER.as_bytes()),
    );
    assert_eq!(code, Some(1));
    assert!(
        stderr.contains("does not exist") && stderr.contains("case-sensitive"),
        "{stderr}"
    );
    assert!(stderr.contains("--create"));
    let (code, ..) = var(
        &[
            "set",
            "--repo",
            "myapp",
            "--env",
            "Production",
            "--stdin",
            "K",
        ],
        Some(MARKER.as_bytes()),
    );
    assert_eq!(code, Some(1));

    // Listings.
    let (code, stdout, _) = var(&["ls"], None);
    assert_eq!(code, Some(0));
    let rows: Vec<Vec<&str>> = stdout
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(rows[0][0], "SCOPE");
    assert_eq!(rows.len(), 5, "{stdout}");
    assert!(stdout.contains("DB_PASSWORD") && stdout.contains("LOG_LEVEL"));
    assert!(rows[1].starts_with(&["global", "-", "-"]));
    let (code, stdout, _) = var(&["ls", "--global"], None);
    assert_eq!((code, stdout.lines().count()), (Some(0), 3));
    let (code, stdout, _) = var(&["list", "--repo", "myapp"], None);
    assert_eq!((code, stdout.lines().count()), (Some(0), 3));
    let (code, stdout, _) = var(&["ls", "--repo", "myapp", "--env", "production"], None);
    assert_eq!(code, Some(0));
    assert_eq!(stdout.lines().count(), 2);
    assert!(stdout.contains("DB_PASSWORD") && !stdout.contains("LOG_LEVEL"));
    let (code, _, stderr) = var(&["ls", "--repo", "nope"], None);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("does not exist"));

    // Delete.
    let (code, stdout, _) = var(
        &[
            "rm",
            "--repo",
            "myapp",
            "--env",
            "production",
            "--yes",
            "DB_PASSWORD",
        ],
        None,
    );
    assert_eq!(code, Some(0));
    assert_eq!(
        stdout,
        "DB_PASSWORD deleted from environment myapp/production"
    );
    let (code, _, stderr) = var(
        &[
            "delete",
            "--repo",
            "myapp",
            "--env",
            "production",
            "--yes",
            "DB_PASSWORD",
        ],
        None,
    );
    assert_eq!(code, Some(1));
    assert!(stderr.contains("does not exist"));
    let (code, _, stderr) = var(&["ls", "--repo", "myapp", "--env", "production"], None);
    assert_eq!((code, stderr.as_str()), (Some(0), "no variables"));

    // Sealed: every var command says 4.
    assert_eq!(call(&socket, &Request::Seal).unwrap().status, Status::Ok);
    for args in [
        &["ls"][..],
        &["set", "--global", "--stdin", "K"],
        &["rm", "--global", "--yes", "G"],
    ] {
        let input = args.contains(&"--stdin").then_some(MARKER.as_bytes());
        let (code, _, stderr) = var(args, input);
        assert_eq!(code, Some(4), "{args:?}");
        assert!(stderr.contains("sealed"), "{stderr}");
    }

    kill(
        Pid::from_raw(i32::try_from(daemon.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    assert_eq!(wait_exit(&mut daemon).code(), Some(0));
    let mut daemon_stderr = String::new();
    daemon
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut daemon_stderr)
        .unwrap();

    // The value is nowhere: not on any screen, not in the daemon's log, not in
    // the audit log, and not in the database files.
    assert!(!everything.contains(MARKER), "a command printed the value");
    assert!(
        !daemon_stderr.contains(MARKER),
        "the daemon logged the value"
    );
    assert!(daemon_stderr.contains("DB_PASSWORD set in environment"));
    let conn = rusqlite::Connection::open(&db).unwrap();
    let audit: String = conn
        .prepare("SELECT created_at || actor || action || outcome || detail FROM audit_log")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>()
        .join("\n");
    for action in [
        "variable.set",
        "variable.delete",
        "repository.create",
        "environment.create",
    ] {
        assert!(audit.contains(action), "{action}");
    }
    assert!(audit.contains("environment myapp/production DB_PASSWORD version 1 secured; created"));
    assert!(!audit.contains(MARKER));
    drop(conn);
    for file in [
        db.clone(),
        db.with_extension("db-wal"),
        db.with_extension("db-shm"),
    ] {
        if let Ok(bytes) = fs::read(&file) {
            assert!(
                !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
                "{} holds the value",
                file.display()
            );
        }
    }
}
