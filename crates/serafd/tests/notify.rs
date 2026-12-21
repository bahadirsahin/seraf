//! The real binary and the notification scheduler (ADR 0024): an expiry is noticed once,
//! also across a restart.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use seraf_auth::audit::Actor;
use seraf_core::{SecretValue, VariableName};
use seraf_store::{
    ExpirySpec, KdfParams, LifecycleChange, Passphrase, RecoveryKey, SecuredChoice, Store, Target,
    TargetName,
};
use serafd::control::{Request, Status, call};
use zeroize::Zeroizing;

mod common;
use common::{Served, Watched};

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
const LISTEN: &str = "127.0.0.1:0";
const PW: &[u8] = b"a long enough test passphrase";

fn now_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn passphrase() -> Passphrase {
    Passphrase::from_bytes(PW).unwrap()
}

/// Adds global variables that expire in the next second and have no reminders, and waits
/// until they have expired.
fn variables_that_expire_soon(db: &Path, names: &[&str]) {
    let store = Store::open(db).unwrap();
    match store.unseal(&passphrase()) {
        Ok(()) => {}
        Err(_) => store
            .initialize(
                &passphrase(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap(),
    }
    // A margin of a few seconds: on a slow runner, writing the rows can cross a second
    // boundary, and an expiry that is already due is refused (ExpiryInPast).
    let expires_at = now_secs() + 3;
    for n in names {
        let name = VariableName::new(*n).unwrap();
        store
            .put_variable(
                &Target::Global,
                &name,
                &SecretValue::new("v".to_owned()).unwrap(),
                SecuredChoice::Keep,
            )
            .unwrap();
        store
            .set_variable_lifecycle_as(
                &Actor::Container,
                &TargetName::Global,
                &name,
                &LifecycleChange {
                    expiry: ExpirySpec::At(expires_at),
                    reminders: Some(seraf_store::Reminders::NONE),
                    ..LifecycleChange::default()
                },
            )
            .unwrap();
    }
    drop(store);
    while now_secs() < expires_at {
        sleep(Duration::from_millis(50));
    }
}

/// `serve`, with its log lines on a channel.
fn serve(db: &Path, socket: &Path) -> (Served, Receiver<String>) {
    let mut child = Command::new(BIN)
        .args(["serve", "--db"])
        .arg(db)
        .arg("--socket")
        .arg(socket)
        .args(["--listen", LISTEN])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn_watched();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(socket).is_err() {
        assert!(Instant::now() < deadline, "the daemon never listened");
        sleep(Duration::from_millis(20));
    }
    (child, rx)
}

/// Reads log lines until one has `needle`; returns every line read, that one last.
fn read_until(rx: &Receiver<String>, needle: &str) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut lines = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) => {
                let hit = line.contains(needle);
                lines.push(line);
                if hit {
                    return lines;
                }
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                panic!("the log never said `{needle}`; it said: {lines:#?}")
            }
        }
    }
}

fn stop(mut child: Served) {
    kill(
        Pid::from_raw(i32::try_from(child.id()).unwrap()),
        Signal::SIGTERM,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "serafd did not stop");
        sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0), "a clean stop exits 0");
}

/// The `variable.expired` entries of the closed database, one `subject` per entry.
fn expired_entries(db: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(db).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT subject FROM audit_log WHERE actor = 'system' AND action = 'variable.expired' \
             ORDER BY id",
        )
        .unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn an_expiry_is_noticed_once_and_a_restart_neither_repeats_nor_misses_one() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    variables_that_expire_soon(&db, &["FIRST_KEY"]);

    // First run: it unseals, the scheduler wakes at once and notices the expiry.
    let (daemon, log) = serve(&db, &socket);
    let unseal = call(&socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);
    let lines = read_until(&log, "variable FIRST_KEY (global) expired on");
    let line = lines.last().unwrap();
    // The line says what to do next, and holds no value.
    assert!(
        line.contains("serafd var expire --global --in 90d FIRST_KEY"),
        "{line}"
    );
    stop(daemon);
    assert_eq!(expired_entries(&db), vec!["variable:global:::FIRST_KEY"]);

    // A second variable expires while the daemon is down. After the restart the first is not
    // announced again, and the second is not missed.
    variables_that_expire_soon(&db, &["SECOND_KEY"]);
    let (daemon, log) = serve(&db, &socket);
    let unseal = call(&socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
    assert_eq!(unseal.status, Status::Ok);
    let lines = read_until(&log, "variable SECOND_KEY (global) expired on");
    // Both were judged in the same pass, so a repeat of the first would be among these.
    assert!(
        !lines.iter().any(|l| l.contains("variable FIRST_KEY")),
        "{lines:#?}"
    );
    stop(daemon);
    assert_eq!(
        expired_entries(&db),
        vec![
            "variable:global:::FIRST_KEY",
            "variable:global:::SECOND_KEY"
        ]
    );
}
