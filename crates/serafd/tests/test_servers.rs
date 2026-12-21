//! A test server ends with the test process that started it, however that process ends.
//!
//! The test starts a second copy of this test binary (the holder), which starts a server through
//! the shared helper and waits. The first test then kills the holder at once, as a timeout or a
//! SIGKILL would, and checks that the server is gone.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::sys::signal::kill;
use nix::unistd::Pid;

mod common;
use common::Watched;

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
/// Set for the holder only.
const HOLD: &str = "SERAF_TEST_HOLD_DIR";

/// Whether the process is gone (a zombie that nobody has collected counts as gone).
fn gone(pid: i32) -> bool {
    if kill(Pid::from_raw(pid), None).is_err() {
        return true;
    }
    let out = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().starts_with('Z')
}

/// Run only by [`a_server_ends_when_its_test_process_is_killed`]: starts a server, says where,
/// and waits to be killed. Without the variable it does nothing.
#[test]
fn holder() {
    let Ok(dir) = std::env::var(HOLD) else { return };
    let dir = std::path::Path::new(&dir);
    let server = Command::new(BIN)
        .args(["serve", "--db"])
        .arg(dir.join("seraf.db"))
        .arg("--socket")
        .arg(dir.join("c.sock"))
        .args(["--listen", "127.0.0.1:0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn_watched();
    // A line of its own: the harness has already written "test holder ... " on this one.
    println!("\nSERVER {}", server.id());
    // A bound, so that a failed test does not leave this behind for long.
    sleep(Duration::from_secs(60));
}

#[test]
fn a_server_ends_when_its_test_process_is_killed() {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut holder = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "holder", "--nocapture", "--test-threads", "1"])
        .env(HOLD, dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = BufReader::new(holder.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find_map(|line| line.strip_prefix("SERVER ").map(str::to_owned))
        .expect("the holder never started a server")
        .parse::<i32>()
        .unwrap();
    assert!(!gone(pid), "the server is not running");

    // The test process ends without running any of its guards.
    holder.kill().unwrap();
    holder.wait().unwrap();

    let deadline = Instant::now() + Duration::from_secs(8);
    while !gone(pid) {
        if Instant::now() > deadline {
            // Do not leave it behind: it is not our child, so end it by number.
            let _ = kill(Pid::from_raw(pid), nix::sys::signal::Signal::SIGKILL);
            panic!("the server was still running 8 seconds after its test process ended");
        }
        sleep(Duration::from_millis(50));
    }
}
