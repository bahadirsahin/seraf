//! `serafd access remove-rows` with the real binary (ADR 0027): a policy that fails its check is
//! named by `access verify`, removed, and the data is accepted without the other rows going
//! away; and every row in doubt is removed after a restart. The runner API stays closed until
//! `access accept` has been run.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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
const PW: &[u8] = b"a long enough test passphrase";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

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

fn pass() -> Passphrase {
    Passphrase::from_bytes(PW).unwrap()
}

struct Daemon {
    child: Served,
    socket: PathBuf,
}

impl Daemon {
    fn start(db: &Path, socket: &Path) -> Self {
        let child = Command::new(BIN)
            .args([
                "serve",
                "--db",
                db.to_str().unwrap(),
                "--socket",
                socket.to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn_watched();
        wait_for(socket);
        Self {
            child,
            socket: socket.to_path_buf(),
        }
    }

    fn unseal(&self) {
        let answer = call(&self.socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
        assert_eq!(answer.status, Status::Ok, "{}", answer.message);
    }

    /// Runs a command of the binary. Every call here either needs no question or carries
    /// `--yes`, so nothing is read from a terminal.
    fn cmd(&self, args: &[&str]) -> Output {
        let mut full = args.to_vec();
        full.extend(["--socket", self.socket.to_str().unwrap()]);
        Command::new(BIN)
            .args(&full)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Stops it with SIGTERM, which seals, and returns what it logged.
    fn stop(mut self) -> String {
        kill(
            Pid::from_raw(i32::try_from(self.child.id()).unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "serafd did not exit");
            sleep(Duration::from_millis(20));
        }
        let mut log = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut log)
            .unwrap();
        log
    }

    /// `status` until the runner API listens.
    fn wait_until_listening(&self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let status = text(&self.cmd(&["status"]).stdout);
            if status.contains("runner API: listening") {
                return;
            }
            assert!(Instant::now() < deadline, "never listened: {status}");
            sleep(Duration::from_millis(50));
        }
    }

    fn assert_runner_api_closed(&self) {
        let status = self.cmd(&["status"]);
        let shown = text(&status.stdout);
        assert_eq!(status.status.code(), Some(1), "{shown}");
        assert!(shown.contains("runner API: closed"), "{shown}");
    }
}

struct Scene {
    _dir: tempfile::TempDir,
    db: PathBuf,
    socket: PathBuf,
}

/// A database with a CA, an issuer, a mapping and three policies, the one for `refs/heads/p0`
/// changed on disk behind the store's back.
fn scene() -> Scene {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    {
        let store = Store::open(&db).unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
    }
    // The CA comes from the daemon, so that the runner API can listen once the data is accepted.
    let daemon = Daemon::start(&db, &socket);
    daemon.unseal();
    let ca = daemon.cmd(&["ca", "init"]);
    assert_eq!(ca.status.code(), Some(0), "{}", text(&ca.stderr));
    daemon.stop();
    {
        let store = Store::open(&db).unwrap();
        store.unseal(&pass()).unwrap();
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        store.store_more_policies_for_tests(job, 2);
    }
    let conn = rusqlite::Connection::open(&db).unwrap();
    let changed = conn
        .execute(
            "UPDATE oidc_trust SET created_at = created_at + 5 WHERE ref_value = 'refs/heads/p0'",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
    Scene {
        _dir: dir,
        db,
        socket,
    }
}

/// The job-token rows of `access verify`, each as its line.
fn row_lines(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter(|l| {
            l.starts_with("  oidc_")
                && l.split_whitespace()
                    .next()
                    .is_some_and(|first| first.contains(':'))
        })
        .map(str::to_owned)
        .collect()
}

fn id_of(line: &str) -> String {
    line.split_whitespace().next().unwrap().to_owned()
}

/// The generation and fingerprint `access verify` prints, as `access accept` takes them.
fn accept_numbers(stdout: &str) -> (String, String) {
    let find = |prefix: &str| {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no `{prefix}` line in {stdout}"))
            .trim()
            .to_owned()
    };
    (find("generation in the database: "), find("fingerprint: "))
}

fn accept(daemon: &Daemon) {
    let verify = daemon.cmd(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    let (generation, fingerprint) = accept_numbers(&text(&verify.stdout));
    let accepted = daemon.cmd(&[
        "access",
        "accept",
        "--generation",
        &generation,
        "--fingerprint",
        &fingerprint,
    ]);
    assert_eq!(
        accepted.status.code(),
        Some(0),
        "{}",
        text(&accepted.stderr)
    );
}

#[test]
fn a_damaged_policy_is_removed_by_its_id_and_the_other_rows_stay() {
    let w = scene();
    let daemon = Daemon::start(&w.db, &w.socket);
    daemon.unseal();
    daemon.assert_runner_api_closed();

    // `access verify` names the row that failed.
    let verify = daemon.cmd(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    let shown = text(&verify.stdout);
    let rows = row_lines(&shown);
    assert_eq!(rows.len(), 5, "{shown}");
    let failed: Vec<&String> = rows
        .iter()
        .filter(|l| l.contains("failed its check"))
        .collect();
    assert_eq!(failed.len(), 1, "{shown}");
    assert!(failed[0].contains("refs/heads/p0"), "{shown}");
    let damaged = id_of(failed[0]);
    let others: Vec<String> = rows
        .iter()
        .map(|l| id_of(l))
        .filter(|i| *i != damaged)
        .collect();

    // The advice names the command.
    assert!(
        shown.contains("with `serafd access remove-rows ID...`"),
        "{shown}"
    );

    // Removing it: the list, then the count. `--yes` skips only the question.
    let removed = daemon.cmd(&["access", "remove-rows", &damaged, "--yes"]);
    let said = text(&removed.stdout);
    assert_eq!(removed.status.code(), Some(0), "{}", text(&removed.stderr));
    assert!(
        said.starts_with("These job-token rows will be removed:\n  "),
        "{said}"
    );
    assert!(
        said.contains(&format!("  {damaged} failed its check: ")),
        "the line is the one `access verify` shows: {said}"
    );
    assert!(
        said.ends_with(
            "1 row removed. Now run `serafd access verify` and follow what it says. Don't seal or restart the server before the access check passes again: the rows that are left would then be in doubt too, and someone who can write to the volume could bring the removed ones back"
        ),
        "{said}"
    );

    // The check has not passed, and the runner API is still closed.
    daemon.assert_runner_api_closed();
    let verify = daemon.cmd(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    let after = row_lines(&text(&verify.stdout));
    assert_eq!(
        after.iter().map(|l| id_of(l)).collect::<Vec<_>>().len(),
        4,
        "{after:?}"
    );
    assert!(after.iter().all(|l| !l.contains(&damaged)));
    assert!(
        after.iter().all(|l| l.contains(" current: ")),
        "the rows that are left are proven current by the server: {after:?}"
    );

    // Accepting ends it, and the other rows are still there.
    accept(&daemon);
    let verify = daemon.cmd(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stdout));
    let rows = row_lines(&text(&verify.stdout));
    let mut now: Vec<String> = rows.iter().map(|l| id_of(l)).collect();
    let mut want = others;
    now.sort();
    want.sort();
    assert_eq!(now, want);
    assert_eq!(daemon.cmd(&["status"]).status.code(), Some(0));
    daemon.wait_until_listening();

    // The check passes now: the command says what to use instead.
    let again = daemon.cmd(&["access", "remove-rows", &want[0], "--yes"]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(
        text(&again.stderr),
        "serafd: the access check has not failed: remove single policies with `serafd oidc trust rm ID`; `serafd oidc trust ls` shows their ids"
    );
    assert_eq!(text(&again.stdout), "");
    daemon.stop();

    // The removal is in the audit log with the container as the actor, and no row content.
    let store = Store::open(&w.db).unwrap();
    store.unseal(&pass()).unwrap();
    let events = store.audit_events(100).unwrap();
    let entry = events
        .iter()
        .find(|e| e.action == "access.oidc_remove")
        .expect("an audit entry");
    assert_eq!(entry.actor, "container");
    assert!(entry.detail.contains(&damaged), "{}", entry.detail);
    for content in ["refs/heads", "https://", "ci-job"] {
        assert!(!entry.detail.contains(content), "{}", entry.detail);
    }
}

#[test]
fn every_row_in_doubt_is_removed_after_a_restart() {
    let w = scene();
    let daemon = Daemon::start(&w.db, &w.socket);
    daemon.unseal();
    let verify = daemon.cmd(&["access", "verify"]);
    let damaged = id_of(
        row_lines(&text(&verify.stdout))
            .iter()
            .find(|l| l.contains("failed its check"))
            .unwrap(),
    );
    // Every row is proven but the damaged one, so there is none in doubt yet.
    let none = daemon.cmd(&["access", "remove-rows", "--all-in-doubt", "--yes"]);
    assert_eq!(none.status.code(), Some(1));
    assert!(
        text(&none.stderr).contains("no job-token row is in doubt"),
        "{}",
        text(&none.stderr)
    );
    let removed = daemon.cmd(&["access", "remove-rows", &damaged, "--yes"]);
    assert_eq!(removed.status.code(), Some(0), "{}", text(&removed.stderr));
    // The advice told not to seal or restart: the server forgets what it proved.
    daemon.stop();

    let daemon = Daemon::start(&w.db, &w.socket);
    daemon.unseal();
    daemon.assert_runner_api_closed();
    let verify = daemon.cmd(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    let rows = row_lines(&text(&verify.stdout));
    assert_eq!(rows.len(), 4, "{}", text(&verify.stdout));
    assert!(
        rows.iter().all(|l| l.contains("may be an old copy")),
        "{rows:?}"
    );

    // Named rows are still removed one by one; here every row goes at once.
    let all = daemon.cmd(&["access", "remove-rows", "--all-in-doubt", "--yes"]);
    let said = text(&all.stdout);
    assert_eq!(all.status.code(), Some(0), "{}", text(&all.stderr));
    assert!(
        said.starts_with("These job-token rows will be removed:\n  "),
        "{said}"
    );
    assert_eq!(row_lines(&said).len(), 4, "{said}");
    assert!(said.contains("4 rows removed. Now run `serafd access verify`"));
    daemon.assert_runner_api_closed();
    let verify = daemon.cmd(&["access", "verify"]);
    assert_eq!(verify.status.code(), Some(1));
    assert_eq!(row_lines(&text(&verify.stdout)).len(), 0);

    accept(&daemon);
    assert_eq!(daemon.cmd(&["access", "verify"]).status.code(), Some(0));
    daemon.wait_until_listening();
    daemon.stop();
}

#[test]
fn the_usage_errors_exit_2_and_a_stopped_daemon_exits_4() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    let socket = dir.path().join("none.sock");
    let s = socket.to_str().unwrap();
    let run = |args: &[&str]| {
        Command::new(BIN)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
            .status
            .code()
    };
    let id = "oidc_trust:0123456789abcdef";
    assert_eq!(run(&["access", "remove-rows", "--socket", s]), Some(2));
    assert_eq!(
        run(&["access", "remove-rows", id, "--all-in-doubt", "--socket", s]),
        Some(2)
    );
    assert_eq!(
        run(&["access", "remove-rows", "nonsense", "--socket", s]),
        Some(2)
    );
    // More ids than a request carries: the usage code, before any daemon is asked.
    let many: Vec<&str> = std::iter::repeat_n(id, 1001).collect();
    let mut args = vec!["access", "remove-rows", "--yes", "--socket", s];
    args.extend(many);
    assert_eq!(run(&args), Some(2));
    // Nothing listens: 4.
    assert_eq!(
        run(&["access", "remove-rows", id, "--yes", "--socket", s]),
        Some(4)
    );
    assert_eq!(
        run(&[
            "access",
            "remove-rows",
            "--all-in-doubt",
            "--yes",
            "--socket",
            s
        ]),
        Some(4)
    );
}
