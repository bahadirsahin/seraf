//! Shared by the tests that start a real `serafd serve` (and by `seraf`'s version test, which
//! includes this file by path).
//!
//! A test kills its server in a `Drop` guard, but a guard does not run when the test process is
//! stopped from outside (Ctrl-C, a test runner's timeout, SIGKILL). [`Watched::spawn_watched`]
//! starts the server together with a small watcher process. The test process holds the write end
//! of a pipe that only the watcher reads; the operating system closes it however the test
//! process ends. The watcher then stops the server. It needs nothing from the server, so it also
//! works for the released programs that the version test starts.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::ops::{Deref, DerefMut};
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, Command, Stdio};

/// The watcher: waits for the end of its input, then asks the server (`$1`) to stop and, if it
/// is still there after three seconds, ends it.
const WATCHER: &str = r#"
while read -r _line; do :; done
kill -TERM "$1" 2>/dev/null
for _ in 1 2 3; do
    kill -0 "$1" 2>/dev/null || exit 0
    sleep 1
done
kill -KILL "$1" 2>/dev/null
"#;

/// A server process and its watcher. Dropping it ends both: the server first, then the watcher
/// (so that the watcher never acts on a process number that is already free).
pub struct Served {
    child: Child,
    watcher: Child,
    // Closed last, after the watcher is gone.
    _hold: Option<ChildStdin>,
}

/// `spawn_watched` for a [`Command`].
pub trait Watched {
    /// Starts the command, and a watcher that stops it when this process ends.
    fn spawn_watched(&mut self) -> Served;
}

impl Watched for Command {
    fn spawn_watched(&mut self) -> Served {
        let child = self.spawn().unwrap();
        let mut watcher = Command::new("sh")
            .args(["-c", WATCHER, "watcher"])
            .arg(child.id().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // Its own process group, so that a signal to the test's group does not take it.
            .process_group(0)
            .spawn()
            .unwrap();
        let hold = watcher.stdin.take();
        Served {
            child,
            watcher,
            _hold: hold,
        }
    }
}

impl Deref for Served {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl DerefMut for Served {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = self.watcher.kill();
        let _ = self.watcher.wait();
    }
}
