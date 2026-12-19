//! The real binary: `serve` as a child process, the client commands against it, and SIGTERM.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::assert_is_empty)]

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
/// Any free port on loopback: tests must not fight over 8443.
const LISTEN: &str = "127.0.0.1:0";

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// Waits until a connection to the socket succeeds. The file appears at `bind`, before the
/// daemon listens, so its existence alone is not enough.
fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(path).is_err() {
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
fn an_owner_in_repo_gets_a_specific_message_with_the_name_to_use() {
    for args in [
        vec!["var", "set", "--repo", "owner/web-app", "KEY"],
        vec!["var", "ls", "--repo", "owner/web-app"],
        vec!["var", "rm", "--repo", "owner/web-app", "KEY"],
        vec!["rule", "add", "--repo", "owner/web-app", "id"],
        vec!["env", "protect", "--repo", "owner/web-app", "--env", "prod"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = text(&out.stderr);
        assert!(
            err.contains("--repo contains `/` (not shown)")
                && err.contains("the part after `/`")
                && err.contains("GITHUB_REPOSITORY")
                && !err.contains("owner/web-app"),
            "{args:?}: {err}"
        );
        assert!(!err.contains("rotate it"), "{err}");
    }
    // Another invalid slug: the rule is stated, no owner suggestion.
    let out = run(&["var", "ls", "--repo", ".bad"]);
    assert_eq!(out.status.code(), Some(2));
    let err = text(&out.stderr);
    assert!(
        err.contains("--repo is not a repository name (not shown)")
            && err.contains("1 to 128")
            && !err.contains(".bad"),
        "{err}"
    );
}

#[test]
fn an_invalid_env_gets_a_specific_message() {
    let out = run(&["var", "set", "--repo", "web-app", "--env", "pro/d", "KEY"]);
    assert_eq!(out.status.code(), Some(2));
    let err = text(&out.stderr);
    assert!(
        err.contains("--env is not an environment name (not shown)")
            && !err.contains("pro/d")
            && err.contains("1 to 64")
            && err.contains("--env production"),
        "{err}"
    );
}

#[test]
fn the_scope_options_document_the_name_rule() {
    for args in [["var", "set", "--help"], ["var", "ls", "--help"]] {
        let out = run(&args);
        let help = text(&out.stdout);
        assert!(
            help.contains("without the owner") && help.contains("not `acme/web-app`"),
            "{help}"
        );
        assert!(help.contains("Environment name"), "{help}");
    }
}

#[test]
fn ui_texts_do_not_promise_a_later_release() {
    let out = run(&["serve", "--help"]);
    assert!(!text(&out.stdout).contains("v0.2.0"));
    let out = run(&["user", "--help"]);
    assert!(!text(&out.stdout).contains("v0.2.0"));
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
    for word in ["passphrase", "recovery", "user"] {
        assert!(help.contains(word), "{word}");
    }
    let out = run(&["user", "--help"]);
    let help = text(&out.stdout);
    for word in [
        "add", "reset", "disable", "enable", "remove", "rm", "set-role", "list", "ls",
    ] {
        assert!(help.contains(word), "{word}");
    }
    let out = run(&["unseal", "--help"]);
    assert!(text(&out.stdout).contains("--recovery"));
    let out = run(&["recovery", "--help"]);
    let help = text(&out.stdout);
    assert!(help.contains("rotate") && help.contains("status"));
}

/// Usage errors of `user` exit 2 in every build, before anything is sent to a daemon.
#[test]
fn user_usage_errors_exit_2_whatever_the_build() {
    for args in [
        &["user", "add", "alice", "--role", "owner"][..],
        &["user", "add", "Alice", "--role", "admin"],
        &["user", "add", "alice", "--role", "admin", "--expires", "1m"],
        &["user", "set-role", "alice", "root"],
        &["user", "reset"],
        &["user"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
}

/// A build without the `ui` feature (the default) refuses every `user` command with a message
/// that names the feature, and exit 2, without looking for a daemon.
/// Run by `cargo test -p serafd` with default features; skipped under `--all-features`.
#[cfg(not(feature = "ui"))]
#[test]
fn user_commands_are_refused_clearly_without_the_ui_feature() {
    for args in [
        &["user", "add", "alice", "--role", "admin"][..],
        &["user", "reset", "alice"],
        &["user", "disable", "alice"],
        &["user", "enable", "alice"],
        &["user", "remove", "alice"],
        &["user", "rm", "alice"],
        &["user", "set-role", "alice", "user"],
        &["user", "list"],
        &["user", "ls"],
    ] {
        // A socket path that does not exist: a daemon-down answer would be exit 4.
        let out = run(&[&args[..2], &["--socket", "/nonexistent/c.sock"], &args[2..]].concat());
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let err = text(&out.stderr);
        assert!(err.contains("without the admin UI"), "{err}");
        assert!(
            err.contains("`ui` feature") && err.contains("release image"),
            "{err}"
        );
        assert!(!err.contains("not running"), "{err}");
    }
}

/// A build without the `ui` feature (the default) refuses the UI flags and names the next step.
/// Run by `cargo test -p serafd` with default features; skipped under `--all-features`.
#[cfg(not(feature = "ui"))]
#[test]
fn serve_ui_is_refused_clearly_without_the_ui_feature() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    let socket = dir.path().join("c.sock");
    for extra in [&["--ui"][..], &["--ui", "--ui-allow-uid", "1000"]] {
        let out = Command::new(BIN)
            .args(["serve", "--db"])
            .arg(dir.path().join("seraf.db"))
            .arg("--socket")
            .arg(&socket)
            .args(["--listen", LISTEN])
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{extra:?}");
        let err = text(&out.stderr);
        assert!(err.contains("without the admin UI"), "{err}");
        assert!(
            err.contains("`ui` feature") && err.contains("release image"),
            "{err}"
        );
        // It refused before opening anything.
        assert!(!socket.exists());
        assert!(!dir.path().join("seraf.db").exists());
    }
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
    let commands: &[(&[&str], i32)] = &[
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
        (&["identity", "add", "ci-1"], 4),
        (&["identity", "add", "--personal", "ayse"], 4),
        (&["identity", "ls"], 4),
        (&["identity", "revoke", "ci-1"], 4),
        (&["identity", "rm", "ci-1"], 4),
        (&["rule", "add", "ci-1", "--global"], 4),
        (&["rule", "add", "ci-1", "--repo", "r", "--env", "e"], 4),
        (&["rule", "add", "ci-1", "--any-repo", "--any-env"], 4),
        (&["rule", "rm", "ci-1", "--global"], 4),
        (&["rule", "ls"], 4),
        (&["rule", "ls", "ci-1"], 4),
        (&["token", "create", "ci-1"], 4),
        (&["token", "create", "ci-1", "--ttl", "30m", "--quiet"], 4),
        (&["env", "protect", "--repo", "r", "--env", "e"], 4),
        (&["env", "unprotect", "--repo", "r", "--env", "e"], 4),
        (&["env", "ls"], 4),
        (&["access", "verify"], 4),
        (
            &[
                "access",
                "accept",
                "--generation",
                "3",
                "--fingerprint",
                "00112233445566778899aabbccddeeff",
            ],
            4,
        ),
        (&["access", "reset", "--yes"], 4),
        (&["ca", "replace"], 4),
        (&["health"], 1),
    ];
    for &(cmd, code) in commands {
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
        .args([
            "serve", "--db", db_s, "--socket", socket_s, "--listen", LISTEN,
        ])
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
        .args([
            "serve", "--db", db_s, "--socket", socket_s, "--listen", LISTEN,
        ])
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
            "--listen",
            LISTEN,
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
    // A command that refuses before it reads its input may already have exited: the
    // write then fails with a broken pipe, which is not what these tests check.
    if let Err(e) = stdin.write_all(input) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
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
            "--listen",
            LISTEN,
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

    // A plain variable with a trailing newline: stored as is, with a note. Text refuses a line
    // break, so it is Multiline; runners get the same bytes as in 0.3.0.
    let with_newline = format!("{MARKER}\n");
    let (code, stdout, stderr) = var(
        &["set", "--repo", "myapp", "--plain", "--stdin", "LOG_LEVEL"],
        Some(with_newline.as_bytes()),
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.ends_with("version 1 (plain, new, multiline)"),
        "{stdout}"
    );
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
    assert_eq!(
        (code, stderr.as_str()),
        (Some(0), "no variables: add one with `serafd var set`")
    );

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

/// A time as the command line takes it: `2026-12-18T10:30:05Z`.
fn rfc3339(secs: i64) -> String {
    format!(
        "{}:{:02}Z",
        seraf_core::format_utc(secs).replace(' ', "T"),
        secs.rem_euclid(60)
    )
}

fn now_secs() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

#[test]
#[allow(clippy::too_many_lines)] // one list of cases
fn var_lifecycle_usage_errors_exit_2_and_show_only_date_shaped_values() {
    let secret = "hunter2-date-marker";
    // A value that looks like a date or a day count is shown, so the typo can be seen.
    let out = run(&[
        "var",
        "set",
        "--global",
        "--expires",
        "2027-03-18 14:00Z",
        "K",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let err = text(&out.stderr);
    assert!(err.contains("--expires `2027-03-18 14:00Z`"), "{err}");
    assert!(
        err.contains("use 30d, 90d, 365d, never, or a UTC time such as 2027-03-18T14:00Z"),
        "{err}"
    );
    let out = run(&["var", "expire", "--global", "--in", "60d", "K"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out.stderr).contains("--in `60d`"),
        "{}",
        text(&out.stderr)
    );
    let out = run(&["var", "set", "--global", "--remind", "30,5", "K"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out.stderr).contains("--remind (value not shown)"),
        "{}",
        text(&out.stderr)
    );
    let out = run(&["var", "ls", "--expiring", "--within", "0"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out.stderr).contains("--within (value not shown)")
            && !text(&out.stderr).contains("`0`"),
        "{}",
        text(&out.stderr)
    );
    // A bare number is never echoed, whatever the flag.
    for number in ["483920174", "2024", "123456"] {
        // 2024 is a valid day count, so only the others are refused here.
        let out = run(&["var", "ls", "--expiring", "--within", number]);
        assert_ne!(out.status.code(), Some(0));
        assert!(!text(&out.stderr).contains(number), "{}", text(&out.stderr));
        let out = run(&["var", "set", "--global", "--remind", number, "K"]);
        assert!(!text(&out.stderr).contains(number), "{}", text(&out.stderr));
    }
    // Anything else may be a secret typed into the wrong place: never shown.
    for args in [
        vec!["var", "set", "--global", "--expires", secret, "K"],
        vec!["var", "expire", "--global", "--at", secret, "K"],
        vec!["var", "expire", "--global", "--in", secret, "K"],
        vec!["var", "set", "--global", "--remind", secret, "K"],
        vec!["var", "ls", "--expiring", "--within", secret],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = text(&out.stderr);
        assert!(!err.contains(secret), "{args:?}: {err}");
        assert!(err.contains("(value not shown)"), "{args:?}: {err}");
        assert!(out.stdout.is_empty());
    }
    // Wrong combinations are usage errors that name no argument.
    for (i, args) in [
        &["var", "expire", "--global", "K"][..],
        &["var", "expire", "--global", "--never", "--in", "30d", "K"],
        &[
            "var",
            "expire",
            "--global",
            "--at",
            "2030-01-01T00:00Z",
            "--never",
            "K",
        ],
        &["var", "expire", "--in", "30d", "K"],
        &["var", "enable", "K"],
        &["var", "disable", "--env", "e", "K"],
        &["var", "enable", "--global", "--yes", "K"],
        &["var", "ls", "--expiring", "--disabled"],
        &["var", "ls", "--disabled", "--expired"],
        &["var", "ls", "--within", "7"],
        &["var", "set", "--global", "--remind", "none,7", "K"],
        &["var", "expire", "--global", "--in", "30d", secret],
        &["var", "enable", "--global", "1BAD"],
    ]
    .iter()
    .enumerate()
    {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "case {i}: {args:?}");
        assert!(!text(&out.stderr).contains(secret), "case {i}");
        assert!(out.stdout.is_empty(), "case {i}");
    }
    // `--remind none` alone is fine to parse: it only fails because no daemon runs.
    let out = run(&[
        "var",
        "expire",
        "--global",
        "--in",
        "30d",
        "--remind",
        "none",
        "K",
        "--socket",
        "/nonexistent/s",
    ]);
    assert_eq!(out.status.code(), Some(4));
}

#[test]
#[allow(clippy::too_many_lines)] // one long scenario against one daemon
fn the_var_lifecycle_commands_against_a_running_daemon() {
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
            "serve", "--db", db_s, "--socket", socket_s, "--listen", LISTEN,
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
    let prod = ["--repo", "myapp", "--env", "production"];
    let with_prod = |head: &[&'static str], tail: &[&'static str]| -> Vec<&'static str> {
        let mut v = head.to_vec();
        v.extend(prod);
        v.extend(tail);
        v
    };

    // A new variable with an expiry and reminders, and one created switched off.
    let (code, stdout, stderr) = var(
        &with_prod(
            &[
                "set",
                "--create",
                "--stdin",
                "--expires",
                "90d",
                "--remind",
                "30,14",
            ],
            &["DB_PASSWORD"],
        ),
        Some(MARKER.as_bytes()),
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.starts_with(
            "DB_PASSWORD set in environment myapp/production: version 1 (secured, new); expires "
        ),
        "{stdout}"
    );
    assert!(
        stdout.ends_with("(reminders 30, 14 days before)"),
        "{stdout}"
    );
    let (code, stdout, stderr) = var(
        &["set", "--global", "--stdin", "--disabled", "OFF"],
        Some(MARKER.as_bytes()),
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("OFF is disabled, so runners get \"not found\""),
        "{stdout}"
    );
    assert!(stdout.contains("`serafd var enable`"), "{stdout}");

    // A past date is refused before the value is read, and nothing is created.
    for past in ["2020-01-01T00:00Z", "1970-01-01T00:00:00Z"] {
        let (code, stdout, stderr) = var(
            &["set", "--global", "--stdin", "--expires", past, "PAST"],
            Some(MARKER.as_bytes()),
        );
        assert_eq!((code, stdout.as_str()), (Some(1), ""), "{stderr}");
        assert!(
            stderr.contains("the expiry must be in the future"),
            "{stderr}"
        );
        assert!(stderr.contains("has already passed (now: "), "{stderr}");
        assert!(stderr.contains("--expires never"), "{stderr}");
    }
    let (_, stdout, _) = var(&["ls"], None);
    assert!(!stdout.contains("PAST"), "{stdout}");

    // The listing has the state and the expiry, and the filters pick from it.
    let (code, stdout, _) = var(&["ls"], None);
    assert_eq!(code, Some(0));
    let header = stdout.lines().next().unwrap();
    assert!(
        header.contains("STATE")
            && header.contains("EXPIRES (UTC)")
            && header.split_whitespace().rev().take(3).collect::<Vec<_>>()
                == ["NAME", "FILE", "SIZE"],
        "{header}"
    );
    assert!(
        stdout
            .lines()
            .any(|l| l.contains("DB_PASSWORD") && l.contains("expires in 90 days")),
        "{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|l| l.contains("OFF") && l.contains("disabled")),
        "{stdout}"
    );
    let (code, stdout, stderr) = var(&["ls", "--expiring"], None);
    assert_eq!((code, stdout.as_str()), (Some(0), ""));
    assert!(
        stderr.contains("no variables expire within 30 days"),
        "{stderr}"
    );
    let (_, stdout, _) = var(&["ls", "--expiring", "--within", "100"], None);
    assert_eq!(stdout.lines().count(), 2, "{stdout}");
    assert!(stdout.contains("DB_PASSWORD"), "{stdout}");
    let (_, stdout, _) = var(&["ls", "--disabled"], None);
    assert!(
        stdout.contains("OFF") && !stdout.contains("DB_PASSWORD"),
        "{stdout}"
    );
    let (code, _, stderr) = var(&["ls", "--expired"], None);
    assert_eq!(code, Some(0));
    assert!(stderr.contains("no variables have expired"), "{stderr}");
    let (_, stdout, _) = var(&["ls", "--repo", "myapp", "--disabled"], None);
    assert_eq!(stdout, "");

    // `expire` changes the expiry without a new value, and keeps the chosen reminders.
    let (code, stdout, stderr) = var(
        &with_prod(&["expire", "--in", "30d"], &["DB_PASSWORD"]),
        None,
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.starts_with("DB_PASSWORD in environment myapp/production now expires "),
        "{stdout}"
    );
    assert!(
        stdout.ends_with("(reminders 30, 14 days before)"),
        "{stdout}"
    );
    let (_, stdout, _) = var(&["ls", "--expiring"], None);
    assert!(
        stdout.contains("DB_PASSWORD") && stdout.contains("expires in 30 days"),
        "{stdout}"
    );
    let (code, _, stderr) = var(
        &with_prod(&["expire", "--at", "2020-01-01T00:00Z"], &["DB_PASSWORD"]),
        None,
    );
    assert_eq!(code, Some(1));
    assert!(stderr.contains("use --never for no expiry"), "{stderr}");
    let (code, stdout, _) = var(
        &with_prod(&["expire", "--never", "--remind", "none"], &["DB_PASSWORD"]),
        None,
    );
    assert_eq!(code, Some(0));
    assert!(stdout.contains("no longer expires (it was "), "{stdout}");
    let (code, _, stderr) = var(
        &with_prod(&["expire", "--never", "--remind", "7"], &["DB_PASSWORD"]),
        None,
    );
    assert_eq!(code, Some(1));
    assert!(stderr.contains("reminders need an expiry"), "{stderr}");
    let (code, _, stderr) = var(&["expire", "--global", "--never", "NOPE"], None);
    assert_eq!(code, Some(1));
    assert_eq!(
        stderr,
        "serafd: NOPE does not exist in global: see `serafd var ls`"
    );
    let (code, _, stderr) = var(&["disable", "--repo", "nope", "OFF"], None);
    assert_eq!(code, Some(1));
    assert!(
        stderr.contains("repository 'nope' does not exist") && !stderr.contains("--create"),
        "{stderr}"
    );

    // Disable and enable.
    let (code, stdout, _) = var(&with_prod(&["disable"], &["DB_PASSWORD"]), None);
    assert_eq!(code, Some(0));
    assert!(
        stdout.starts_with("DB_PASSWORD disabled in environment myapp/production"),
        "{stdout}"
    );
    let (_, stdout, _) = var(&["ls", "--disabled"], None);
    assert!(
        stdout.contains("DB_PASSWORD") && stdout.contains("OFF"),
        "{stdout}"
    );
    let (code, stdout, _) = var(&with_prod(&["enable"], &["DB_PASSWORD"]), None);
    assert_eq!(code, Some(0));
    assert_eq!(
        stdout,
        "DB_PASSWORD enabled in environment myapp/production: runners get it again"
    );

    // An expiry that passes: listed as expired, and enabling it again says it stays withheld.
    let at = now_secs() + 3;
    let (code, _, stderr) = var(&["expire", "--global", "--at", &rfc3339(at), "OFF"], None);
    assert_eq!(code, Some(0), "{stderr}");
    while now_secs() <= at {
        sleep(Duration::from_millis(100));
    }
    let (_, stdout, _) = var(&["ls", "--expired"], None);
    assert!(
        stdout.contains("OFF") && stdout.contains("disabled, expired"),
        "{stdout}"
    );
    let (code, stdout, _) = var(&["enable", "--global", "OFF"], None);
    assert_eq!(code, Some(0));
    assert!(
        stdout.starts_with("OFF is enabled, but it expired on "),
        "{stdout}"
    );
    assert!(stdout.contains("`serafd var expire`"), "{stdout}");
    let (_, stdout, _) = var(&["ls", "--expired"], None);
    assert!(
        stdout
            .lines()
            .any(|l| l.contains("OFF") && l.contains("expired")),
        "{stdout}"
    );
    // A value update of an expired variable keeps the old expiry and says it is expired.
    let (code, stdout, _) = var(
        &["set", "--global", "--stdin", "OFF"],
        Some(MARKER.as_bytes()),
    );
    assert_eq!(code, Some(0));
    assert!(stdout.contains("it expired on "), "{stdout}");

    // `status` counts them.
    let status = run(&["status", "--socket", socket_s]);
    assert!(!printed(&status).contains(MARKER));
    assert!(
        text(&status.stdout)
            .contains("variables: 0 expiring within 30 days, 1 expired, 0 disabled"),
        "{}",
        text(&status.stdout)
    );

    // Sealed: the new commands say 4 like the others.
    assert_eq!(call(&socket, &Request::Seal).unwrap().status, Status::Ok);
    for args in [
        &["expire", "--global", "--never", "OFF"][..],
        &["enable", "--global", "OFF"],
        &["disable", "--global", "OFF"],
    ] {
        let (code, _, stderr) = var(args, None);
        assert_eq!(code, Some(4), "{args:?}");
        assert!(stderr.contains("sealed"), "{stderr}");
    }
    let sealed = run(&["status", "--socket", socket_s]);
    assert!(!text(&sealed.stdout).contains("variables:"));

    kill(
        Pid::from_raw(i32::try_from(daemon.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    assert_eq!(wait_exit(&mut daemon).code(), Some(0));
    assert!(!everything.contains(MARKER), "a command printed the value");
    // The audit log holds the lifecycle changes, made by the container.
    let conn = rusqlite::Connection::open(&db).unwrap();
    let audit: Vec<(String, String)> = conn
        .prepare("SELECT actor, action FROM audit_log WHERE action LIKE 'variable.%' ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    // The only other writer is the notification scheduler, by actor `system`, and it writes
    // nothing but reminders and expiry notices.
    assert!(
        audit.iter().all(|(actor, action)| actor == "container"
            || (actor == "system"
                && (action == "variable.reminder" || action == "variable.expired"))),
        "{audit:?}"
    );
    for action in ["variable.expiry", "variable.disable", "variable.enable"] {
        assert!(
            audit.iter().any(|(_, a)| a == action),
            "{action}: {audit:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one long scenario against one daemon
fn the_access_commands_against_a_running_daemon() {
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
            "--listen",
            LISTEN,
            "--log-level",
            "debug",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(&socket);
    let cmd = |args: &[&str]| -> (Option<i32>, String, String) {
        let mut full = args.to_vec();
        full.extend(["--socket", socket_s]);
        let out = run(&full);
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };

    // Sealed: 4, and nothing else.
    let (code, _, stderr) = cmd(&["identity", "ls"]);
    assert_eq!(code, Some(4), "{stderr}");
    assert!(stderr.contains("unseal"), "{stderr}");

    let unseal = call(&socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);

    // No CA yet: a token cannot be made, and the message says what to run.
    let (code, _, stderr) = cmd(&["identity", "add", "ci-1"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (code, stdout, stderr) = cmd(&["token", "create", "ci-1"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.is_empty());
    assert!(stderr.contains("serafd ca init"), "{stderr}");
    let (code, _, stderr) = cmd(&["ca", "init"]);
    assert_eq!(code, Some(0), "{stderr}");

    // Identities.
    let (code, stdout, _) = cmd(&["identity", "add", "--personal", "ayse"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("ayse"), "{stdout}");
    let (code, _, stderr) = cmd(&["identity", "add", "ci-1"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("serafd identity ls"), "{stderr}");
    let (code, stdout, _) = cmd(&["identity", "ls"]);
    assert_eq!(code, Some(0));
    let header = stdout.lines().next().unwrap();
    for column in ["NAME", "KIND", "STATUS", "ENROLLED", "EXPIRES", "LAST SEEN"] {
        assert!(header.contains(column), "{header}");
    }
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("ayse") && l.contains("personal"))
    );
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("ci-1") && l.contains("pending"))
    );

    // Environments and rules, and the warning that is not an error.
    let (code, _, stderr) = cmd(&["env", "protect", "--repo", "web", "--env", "prod"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (code, stdout, _) = cmd(&["env", "ls"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("web") && l.contains("prod")),
        "{stdout}"
    );
    let (code, stdout, stderr) = cmd(&["rule", "add", "ayse", "--repo", "web", "--env", "prod"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.contains("serafd: warning: "), "{stderr}");
    assert!(stderr.contains("--allow-protected"), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    let (code, _, stderr) = cmd(&["rule", "add", "ci-1", "--repo", "web", "--any-env"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("warning"), "{stderr}");
    let (code, stdout, _) = cmd(&["rule", "ls"]);
    assert_eq!(code, Some(0));
    assert!(stdout.lines().any(|l| l.starts_with("ayse")), "{stdout}");
    let (code, _, stderr) = cmd(&["rule", "rm", "ci-1", "--repo", "web", "--any-env"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (code, _, stderr) = cmd(&["rule", "rm", "ci-1", "--repo", "web", "--any-env"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("serafd rule ls"), "{stderr}");

    // A token: the full form and the quiet form.
    let (code, stdout, stderr) = cmd(&["token", "create", "ci-1", "--ttl", "30m"]);
    assert_eq!(code, Some(0), "{stderr}");
    let token_line = stdout.lines().next().unwrap();
    let token = token_line.strip_prefix("token: ").unwrap().to_owned();
    assert!(
        token.starts_with("seraf_enr_"),
        "the first line is not the token"
    );
    assert!(stdout.contains("expires: "), "no expiry line");
    assert!(stdout.contains("pin: sha256:"), "no pin line");
    assert!(stdout.contains("seraf enroll --server"), "no enroll line");
    assert!(stderr.contains("shown once"), "{stderr}");
    assert!(!stderr.contains("--server-name"), "{stderr}");
    assert!(stderr.contains("replace <server>"), "{stderr}");
    assert!(!stderr.contains(&token), "the token is on standard error");
    let (code, quiet, stderr) = cmd(&["token", "create", "ci-1", "--quiet"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        quiet.starts_with("seraf_enr_") && !quiet.contains(char::is_whitespace),
        "the quiet output is not the token alone"
    );
    assert!(quiet.ne(&token), "a second token replaces the first");
    assert!(stderr.is_empty(), "{stderr}");
    let (code, _, stderr) = cmd(&["token", "create", "nobody"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("serafd identity ls"), "{stderr}");

    // Status shows the access data, the CA and the runner API.
    let (code, stdout, stderr) = cmd(&["status"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.starts_with("unsealed"), "{stdout}");
    assert!(stdout.contains("access: verified, generation "), "{stdout}");
    assert!(stdout.contains("ca: active   ca 1 sha256:"), "{stdout}");
    assert!(stdout.contains("runner API: "), "{stdout}");

    // Verify, accept (nothing to accept) and reset.
    let (code, stdout, _) = cmd(&["access", "verify"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("everything verifies"), "{stdout}");
    let (code, _, stderr) = cmd(&[
        "access",
        "accept",
        "--generation",
        "1",
        "--fingerprint",
        "00112233445566778899aabbccddeeff",
    ]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("serafd access verify"), "{stderr}");
    assert!(stderr.contains("nothing to accept"), "{stderr}");
    // Without --yes and without a terminal there is nobody to ask: nothing changes.
    let (code, _, stderr) = cmd(&["access", "reset"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("pass --yes"), "{stderr}");
    let (code, stdout, _) = cmd(&["identity", "ls"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("ci-1"), "{stdout}");
    let (code, stdout, stderr) = cmd(&["access", "reset", "--yes"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("variables were kept"), "{stdout}");
    let (code, stdout, stderr) = cmd(&["identity", "ls"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.is_empty() && stderr.contains("no identities"),
        "{stdout} {stderr}"
    );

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
    // The daemon's log, at debug level, never holds a token.
    for t in [&token, &quiet] {
        assert!(
            !daemon_stderr.contains(t.as_str()),
            "a token reached the log"
        );
    }
}

#[test]
fn the_runner_api_opens_after_unseal_and_the_server_name_reaches_token_create() {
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
            "--listen",
            LISTEN,
            "--server-name",
            "ci.example.org",
            "--server-name",
            "10.0.0.7",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(&socket);
    let cmd = |args: &[&str]| -> (Option<i32>, String, String) {
        let mut full = args.to_vec();
        full.extend(["--socket", socket_s]);
        let out = run(&full);
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };

    // Sealed: the port is closed.
    let (code, stdout, _) = cmd(&["status"]);
    assert_eq!(code, Some(4));
    assert!(stdout.starts_with("sealed"), "{stdout}");

    let unseal = call(&socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);
    // No CA in a store made without one.
    let (_, stdout, _) = cmd(&["status"]);
    assert!(stdout.contains("runner API: closed"), "{stdout}");
    assert!(stdout.contains("serafd ca init"), "{stdout}");
    let (code, _, stderr) = cmd(&["ca", "init"]);
    assert_eq!(code, Some(0), "{stderr}");

    // With a CA the API listens. The control request pokes it, so give it a moment.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (_, stdout, _) = cmd(&["status"]);
        if stdout.contains("runner API: listening") {
            break;
        }
        assert!(Instant::now() < deadline, "the runner API never listened");
        sleep(Duration::from_millis(50));
    }

    let (code, _, stderr) = cmd(&["identity", "add", "ci-1"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (code, stdout, stderr) = cmd(&["token", "create", "ci-1"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("seraf enroll --server ci.example.org:8443 --ca-pin sha256:"),
        "the first --server-name is not in the example line"
    );
    assert!(!stderr.contains("replace <server>"), "{stderr}");

    // Seal closes it again.
    let (code, _, stderr) = cmd(&["seal"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (code, stdout, _) = cmd(&["status"]);
    assert_eq!(code, Some(4));
    assert!(stdout.starts_with("sealed"), "{stdout}");

    kill(
        Pid::from_raw(i32::try_from(daemon.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    assert_eq!(wait_exit(&mut daemon).code(), Some(0));
}

/// ADR 0023: `ca replace` is refused while sealed, before it asks anything, and says what to
/// run; the CA list shows the one CA with its pin.
#[test]
fn ca_replace_is_refused_while_sealed_and_before_any_question() {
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
            "serve", "--db", db_s, "--socket", socket_s, "--listen", LISTEN,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&socket);
    let cmd = |args: &[&str]| -> (Option<i32>, String, String) {
        let mut full = args.to_vec();
        full.extend(["--socket", socket_s]);
        // No terminal input: a command that asked anything would fail, not hang.
        let out = Command::new(BIN)
            .args(&full)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };

    let (code, stdout, stderr) = cmd(&["ca", "replace"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("`serafd unseal`"), "{stderr}");
    assert!(stderr.contains("`serafd ca replace`"), "{stderr}");

    let unseal = call(&socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);
    let (code, _, stderr) = cmd(&["ca", "init"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (code, stdout, _) = cmd(&["ca", "show"]);
    assert_eq!(code, Some(0));
    let pin = stdout
        .lines()
        .find_map(|l| l.strip_prefix("pin: "))
        .unwrap()
        .to_owned();
    let (_, status, _) = cmd(&["status"]);
    assert!(
        status.contains(&format!("ca: active   ca 1 {pin}, expires")),
        "{status}"
    );
    // One CA: one line.
    assert_eq!(status.lines().filter(|l| l.starts_with("ca: ")).count(), 1);
    assert!(!stdout.contains("PRIVATE KEY"));

    kill(
        Pid::from_raw(i32::try_from(daemon.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    assert_eq!(wait_exit(&mut daemon).code(), Some(0));
}

#[test]
fn a_bad_server_name_or_listen_address_is_a_usage_error() {
    for args in [
        &["serve", "--server-name", "not a name"][..],
        &["serve", "--listen", "not-an-address"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2));
    }
}

#[test]
fn enroll_limits_outside_their_bounds_are_usage_errors_that_name_the_range() {
    for (flag, value, range) in [
        ("--enroll-limit", "0", "1..=600"),
        ("--enroll-limit", "601", "1..=600"),
        ("--enroll-limit-per-source", "0", "1..=60"),
        ("--enroll-limit-per-source", "61", "1..=60"),
    ] {
        let out = run(&["serve", flag, value]);
        assert_eq!(out.status.code(), Some(2), "{flag} {value}");
        assert!(text(&out.stderr).contains(range), "{flag} {value}");
    }
}

#[test]
fn serve_logs_the_enrollment_limits_once_at_start() {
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
            "--listen",
            LISTEN,
            "--enroll-limit",
            "7",
            "--enroll-limit-per-source",
            "2",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(&socket);
    kill(
        Pid::from_raw(i32::try_from(child.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    let mut log = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut log)
        .unwrap();
    wait_exit(&mut child);
    let wanted = "enrollment limits: 7 a minute in total, 2 a minute from one source";
    assert_eq!(log.matches(wanted).count(), 1, "{log}");
    assert!(
        log.lines()
            .any(|l| l.contains(" INFO ") && l.contains(wanted)),
        "{log}"
    );
}

#[test]
fn a_key_with_control_characters_is_logged_on_one_line() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    initialized_db(&db);
    let other = "2026-12-20T00:00:00.000000Z  INFO other";
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "INSERT INTO protected_environments VALUES (?1, 'production', 1, zeroblob(32))",
            [format!("a/b\n{other}\r\u{1b}[2J")],
        )
        .unwrap();

    let mut child = Command::new(BIN)
        .args([
            "serve",
            "--db",
            db.to_str().unwrap(),
            "--socket",
            socket.to_str().unwrap(),
            "--listen",
            LISTEN,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(&socket);
    let unseal = call(&socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);
    kill(
        Pid::from_raw(i32::try_from(child.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    let mut log = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut log)
        .unwrap();
    wait_exit(&mut child);

    // The row is named in the log, and all of it is on one line.
    assert!(log.contains(other), "{log}");
    assert!(!log.lines().any(|l| l.starts_with(other)), "{log}");
    assert!(!log.contains(['\r', '\u{1b}']), "{log}");
}

#[test]
fn a_secret_shaped_like_owner_and_name_in_repo_is_never_shown() {
    let secret = "wJalrXUtnFEMIK7MDENG/bPxRfiCYEXAMPLEKEY";
    for args in [
        vec!["var", "set", "--repo", secret, "KEY"],
        vec!["var", "ls", "--repo", secret],
        vec!["var", "expire", "--repo", secret, "--never", "KEY"],
        vec!["rule", "add", "--repo", secret, "id"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = text(&out.stderr);
        assert!(err.contains("(not shown)"), "{args:?}: {err}");
        assert!(!err.contains("wJalrXUtnFEMIK7MDENG"), "{args:?}");
        assert!(!err.contains("bPxRfiCYEXAMPLEKEY"), "{args:?}");
    }
}
