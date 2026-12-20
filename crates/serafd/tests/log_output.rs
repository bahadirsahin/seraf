//! `serve` with a log that cannot be written: stderr is a pipe whose reader is gone.
//!
//! The daemon keeps serving, and SIGTERM still ends it cleanly.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use serafd::control::{Request, Status, call};

mod common;
use common::Watched;

const BIN: &str = env!("CARGO_BIN_EXE_serafd");

/// The log is broken before the daemon starts.
#[test]
fn a_log_that_is_broken_from_the_start_does_not_stop_the_daemon() {
    serve_with_a_broken_log(false);
}

/// The log breaks while the daemon runs, so that only the later lines (and the stop) fail.
#[test]
fn a_log_that_breaks_while_running_does_not_stop_the_daemon() {
    serve_with_a_broken_log(true);
}

fn serve_with_a_broken_log(after_start: bool) {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("c.sock");
    let mut child = Command::new(BIN)
        .args(["serve", "--db"])
        .arg(dir.path().join("seraf.db"))
        .arg("--socket")
        .arg(&socket)
        .args(["--listen", "127.0.0.1:0", "--log-level", "debug"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn_watched();
    // Nobody reads the log any more: every write to it fails (with EPIPE).
    if !after_start {
        drop(child.stderr.take());
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "the daemon never listened");
        sleep(Duration::from_millis(20));
    }
    if after_start {
        drop(child.stderr.take());
    }
    // Each request logs a line at this level, and every line fails to write.
    for _ in 0..3 {
        let answer = call(&socket, &Request::Seal).expect("the daemon still answers");
        assert_eq!(answer.status, Status::Ok);
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "the daemon ended while the log was broken"
    );

    // The stop logs too, and still ends cleanly.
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
        assert!(Instant::now() < deadline, "the daemon did not stop");
        sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0), "{status:?}");
    assert!(!socket.exists(), "the control socket was left behind");
}
