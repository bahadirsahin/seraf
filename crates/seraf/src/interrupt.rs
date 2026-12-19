//! Signals for the commands that must clean up before they end (ADR 0026, step B3):
//! `seraf run` with File values and `seraf get --to-file`.
//!
//! The handlers are tokio's. A handler does not run any code of ours: it records the signal,
//! and the runtime hands the event to whoever waits for it. Work that is synchronous (writing
//! a file, creating a directory) therefore is never cut short: a signal that arrives meanwhile
//! is held until the runtime is polled again. That is the point: an interrupted write must
//! finish, or fail and remove its temporary file, and only then may the process end.
//!
//! * **When.** The handlers are installed after the values are fetched, so that Ctrl-C while
//!   waiting for the server works as before (the default action ends the process). `run`
//!   installs them before it creates its directory; `get --to-file` just before the write.
//! * **Looking.** [`Signals::pending`] lets the runtime poll its driver (a 1 ms sleep) and then
//!   looks once without waiting. The sleep is needed: tokio learns of a signal when its
//!   driver runs, which a synchronous write never lets it do.
//! * **Ignored signals.** A signal that was ignored when `seraf` started (`nohup`, or `&` in a
//!   script) must stay ignored, for the command too: a handler would turn the signal back to
//!   its default action in the command, which is not what the user asked for. On Linux the
//!   mask of ignored signals is read from `SigIgn` in `/proc/self/status`, and no handler is
//!   installed for those. **On macOS there is no way to ask without `unsafe` code**, which is
//!   forbidden here: the handlers are installed for every signal of the list, so a signal that
//!   was ignored is held (and ends `get --to-file` after its write) and is not ignored by the
//!   command. `SIGCHLD` is the exception on both systems: it is always watched, because `run`
//!   cannot wait for its command without it.
//! * **Known limits.** SIGINT or SIGQUIT sent only to `seraf` while it is in the foreground of a
//!   terminal is not forwarded to the command (it looks like the terminal's own, see
//!   `commands::run`). A signal sent to the whole process group reaches the command twice
//!   when it is forwarded as well (outside a terminal's foreground, or just after the start),
//!   and some tools treat a second signal as "quit at once".
//! * **Processes.** Handlers stay installed until the process ends. In a process that goes on
//!   (a test binary) a signal of the list is therefore no longer fatal.

use std::io;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use nix::sys::signal::Signal;
use tokio::signal::unix::{SignalKind, signal};

/// Signals belong to the whole process, and a handler gets every signal sent to it: tests that
/// send signals, or run something that forwards them, take turns.
#[cfg(test)]
pub(crate) static SIGNAL_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Sends `sig` to the calling thread (`raise`), so that its handler has run when this returns. A signal
/// sent to the process may be taken by any thread, and a test with other threads then does not
/// know when it has been seen.
#[cfg(test)]
pub(crate) fn raise(sig: Signal) {
    nix::sys::signal::raise(sig).unwrap();
}

/// What `get --to-file` holds back while it writes.
pub const HELD_BY_GET: [Signal; 3] = [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP];

/// What `run` forwards to its command: the signals that stop, reload or ask something of a
/// program, and the two that are free for use.
pub const FORWARDED_BY_RUN: [Signal; 6] = [
    Signal::SIGTERM,
    Signal::SIGHUP,
    Signal::SIGINT,
    Signal::SIGQUIT,
    Signal::SIGUSR1,
    Signal::SIGUSR2,
];

/// One thing that woke the waiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A signal of the list.
    Signal(Signal),
    /// A child changed state (it ended, or it stopped or continued).
    Child,
}

/// The handlers that are installed, and the events they have collected.
pub struct Signals {
    streams: Vec<(Signal, tokio::signal::unix::Signal)>,
    child: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    /// Installs a handler for each signal of `wanted` that was not ignored at start, and, with
    /// `watch_child`, one for `SIGCHLD`. Must run inside a tokio runtime with the signal driver
    /// enabled.
    ///
    /// # Errors
    ///
    /// The operating system's error if a handler cannot be installed.
    pub fn install(wanted: &[Signal], watch_child: bool) -> io::Result<Self> {
        Self::install_except(wanted, watch_child, ignored_at_start())
    }

    fn install_except(wanted: &[Signal], watch_child: bool, ignored: u64) -> io::Result<Self> {
        let mut streams = Vec::with_capacity(wanted.len());
        for &sig in wanted {
            if ignored & mask_bit(sig) != 0 {
                continue;
            }
            streams.push((sig, signal(SignalKind::from_raw(sig as i32))?));
        }
        let child = if watch_child {
            Some(signal(SignalKind::child())?)
        } else {
            None
        };
        Ok(Self { streams, child })
    }

    /// The signals that have a handler.
    #[must_use]
    pub fn handled(&self) -> Vec<Signal> {
        self.streams.iter().map(|(s, _)| *s).collect()
    }

    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Event> {
        for (sig, stream) in &mut self.streams {
            if let Poll::Ready(Some(())) = stream.poll_recv(cx) {
                return Poll::Ready(Event::Signal(*sig));
            }
        }
        if let Some(child) = &mut self.child
            && let Poll::Ready(Some(())) = child.poll_recv(cx)
        {
            return Poll::Ready(Event::Child);
        }
        Poll::Pending
    }

    /// Waits for the next event.
    pub async fn next(&mut self) -> Event {
        std::future::poll_fn(|cx| self.poll_event(cx)).await
    }

    /// The first signal of the list that has arrived and was not taken yet, if any. The
    /// runtime is given a moment to poll its driver first (see the module documentation).
    /// A change of a child is not reported.
    pub async fn pending(&mut self) -> Option<Signal> {
        tokio::time::sleep(Duration::from_millis(1)).await;
        let mut cx = Context::from_waker(Waker::noop());
        for (sig, stream) in &mut self.streams {
            if let Poll::Ready(Some(())) = stream.poll_recv(&mut cx) {
                return Some(*sig);
            }
        }
        None
    }
}

/// Runs `work`, which is synchronous and must not be cut short (it writes a file), with the
/// signals of `wanted` held back, and then exits for the first one that came.
///
/// The handlers are installed just before. If a signal is already there, `work` does not run.
/// Otherwise it runs to the end, and a signal that arrived meanwhile is seen afterwards: the
/// result is then printed on `err` if it was a failure (it is still worth saying), and the
/// error returned has an empty message and the code 128 plus the number. Otherwise the result
/// is returned as it is.
///
/// # Errors
///
/// C79 if the handlers cannot be installed, the failure of `work`, and the signal's exit code.
pub async fn held_during<W>(
    wanted: &[Signal],
    err: &mut dyn io::Write,
    work: W,
) -> Result<(), crate::exit::Failure>
where
    W: FnOnce(&mut dyn io::Write) -> Result<(), crate::exit::Failure>,
{
    let mut held = Signals::install(wanted, false).map_err(|e| install_failed(&e))?;
    if let Some(sig) = held.pending().await {
        return Err(crate::exit::Failure::new(exit_code(sig), ""));
    }
    let result = work(&mut *err);
    match held.pending().await {
        None => result,
        Some(sig) => {
            if let Err(failure) = result {
                // A line that cannot be printed is not worth failing for.
                let _ = writeln!(err, "seraf: {}", failure.message);
            }
            Err(crate::exit::Failure::new(exit_code(sig), ""))
        }
    }
}

/// The exit code a shell reports for a process ended by `sig`: 128 plus its number.
#[must_use]
pub fn exit_code(sig: Signal) -> u8 {
    u8::try_from(128 + sig as i32).unwrap_or(255)
}

/// The bit of `sig` in a mask of signals, as the kernel writes it: signal n is bit n - 1.
fn mask_bit(sig: Signal) -> u64 {
    1_u64 << (sig as i32 - 1)
}

/// The signals that were ignored when the process started, as a mask. On Linux, `SigIgn` of
/// `/proc/self/status`; nothing is known elsewhere (see the module documentation), and so
/// nothing is reported if the file cannot be read either.
fn ignored_at_start() -> u64 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| parse_sigign(&status))
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// The `SigIgn:` line of a `/proc/<pid>/status`, a hexadecimal mask.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_sigign(status: &str) -> Option<u64> {
    let line = status.lines().find_map(|l| l.strip_prefix("SigIgn:"))?;
    u64::from_str_radix(line.trim(), 16).ok()
}

/// A short stand-in for a failed install: `seraf` must not run a command that it cannot stop
/// cleanly.
#[must_use]
pub fn install_failed(error: &io::Error) -> crate::exit::Failure {
    crate::messages::signals_unavailable(error)
}

/// Whether this process group is the foreground group of its controlling terminal, so that a
/// Ctrl-C reaches the command by itself. `false` without a controlling terminal.
#[must_use]
pub fn in_terminal_foreground() -> bool {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;
    use nix::unistd::{getpgrp, tcgetpgrp};

    let Ok(tty) = open(
        "/dev/tty",
        OFlag::O_RDONLY | OFlag::O_NOCTTY | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    tcgetpgrp(&tty).is_ok_and(|group| group == getpgrp())
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::SIGNAL_TESTS as SIGNALS;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn the_exit_code_is_128_plus_the_number() {
        assert!(exit_code(Signal::SIGINT) == 130);
        assert!(exit_code(Signal::SIGTERM) == 143);
        assert!(exit_code(Signal::SIGHUP) == 129);
        assert!(exit_code(Signal::SIGQUIT) == 131);
    }

    #[test]
    fn sigign_is_read_as_a_hex_mask() {
        let status = "Name:\tseraf\nSigQ:\t0/1\nSigPnd:\t0000000000000000\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000001001\nSigCgt:\t0000000180000000\n";
        let mask = parse_sigign(status).unwrap();
        assert!(mask == 0x1001);
        // SIGHUP is bit 0, SIGPIPE (13) is bit 12.
        assert!(mask & mask_bit(Signal::SIGHUP) != 0);
        assert!(mask & mask_bit(Signal::SIGPIPE) != 0);
        assert!(mask & mask_bit(Signal::SIGINT) == 0);
        assert!(parse_sigign("Name:\tx\n").is_none());
        assert!(parse_sigign("SigIgn:\tzz\n").is_none());
    }

    #[test]
    fn an_ignored_signal_gets_no_handler() {
        let _turn = SIGNALS.lock().unwrap();
        runtime().block_on(async {
            let ignored = mask_bit(Signal::SIGHUP) | mask_bit(Signal::SIGCHLD);
            let signals = Signals::install_except(&FORWARDED_BY_RUN, true, ignored).unwrap();
            assert!(!signals.handled().contains(&Signal::SIGHUP));
            assert!(signals.handled().contains(&Signal::SIGTERM));
            assert!(signals.handled().len() == FORWARDED_BY_RUN.len() - 1);
            // SIGCHLD is watched whatever the mask says.
            assert!(signals.child.is_some());
        });
    }

    #[test]
    fn a_signal_sent_to_ourselves_is_held_until_asked_for() {
        let _turn = SIGNALS.lock().unwrap();
        runtime().block_on(async {
            let mut signals = Signals::install_except(&[Signal::SIGUSR1], false, 0).unwrap();
            assert!(signals.pending().await.is_none());
            raise(Signal::SIGUSR1);
            // The process is still here, and the signal is waiting.
            assert!(signals.pending().await == Some(Signal::SIGUSR1));
            // It was taken.
            assert!(signals.pending().await.is_none());
        });
    }

    #[test]
    fn next_reports_the_signal() {
        let _turn = SIGNALS.lock().unwrap();
        runtime().block_on(async {
            let mut signals = Signals::install_except(&[Signal::SIGUSR2], false, 0).unwrap();
            raise(Signal::SIGUSR2);
            assert!(signals.next().await == Event::Signal(Signal::SIGUSR2));
        });
    }

    fn private_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut all: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        all.sort();
        all
    }

    // The write of `get --to-file` is synchronous. A signal that arrives in the middle of it
    // (here: just before the file is moved into place, when the temporary file is complete)
    // must not end the process, and must not leave the temporary file: the write finishes,
    // and only then does the command exit for the signal.
    #[test]
    fn a_signal_during_the_write_is_held_until_the_file_is_in_place() {
        let _turn = SIGNALS.lock().unwrap();
        let dir = private_dir();
        let target = dir.path().join("out");
        let content: Vec<u8> = (0..40_000_u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let mut err = Vec::new();
        let result = runtime().block_on(held_during(&[Signal::SIGUSR1], &mut err, |_| {
            crate::tofile::write_with(&target, &content, false, &|| {
                raise(Signal::SIGUSR1);
            })
            .map(|_| ())
        }));
        let failure = result.unwrap_err();
        assert!(failure.code == exit_code(Signal::SIGUSR1) && failure.message.is_empty());
        assert!(
            std::fs::read(&target).unwrap() == content,
            "the whole new file"
        );
        assert!(names(dir.path()) == ["out"], "no temporary file is left");
        assert!(err.is_empty());
    }

    #[test]
    fn a_failed_write_is_reported_and_then_the_signal_decides_the_exit_code() {
        let _turn = SIGNALS.lock().unwrap();
        let dir = private_dir();
        let target = dir.path().join("out");
        let mut err = Vec::new();
        // Without --force the write fails when the file appears in the meantime, as the signal
        // comes.
        let result = runtime().block_on(held_during(&[Signal::SIGUSR1], &mut err, |_| {
            crate::tofile::write_with(&target, b"new", false, &|| {
                std::fs::write(&target, b"old").unwrap();
                raise(Signal::SIGUSR1);
            })
            .map(|_| ())
        }));
        let failure = result.unwrap_err();
        assert!(failure.code == exit_code(Signal::SIGUSR1) && failure.message.is_empty());
        assert!(std::fs::read(&target).unwrap() == b"old", "the old state");
        assert!(names(dir.path()) == ["out"]);
        assert!(String::from_utf8(err).unwrap().contains("already exists"));
    }

    #[test]
    fn without_a_signal_the_result_is_the_works() {
        let _turn = SIGNALS.lock().unwrap();
        let mut err = Vec::new();
        let ok = runtime().block_on(held_during(&[Signal::SIGUSR1], &mut err, |_| Ok(())));
        assert!(ok.is_ok());
        let bad = runtime().block_on(held_during(&[Signal::SIGUSR1], &mut err, |_| {
            Err(crate::exit::Failure::new(7, "it failed: try again"))
        }));
        assert!(bad.unwrap_err().code == 7);
        assert!(
            err.is_empty(),
            "nothing is printed here, the caller prints it"
        );
    }
}
