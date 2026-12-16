//! Reading a passphrase from the controlling terminal with echo off.
//!
//! The passphrase never comes from arguments, the environment or files.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

use nix::errno::Errno;
use nix::sys::termios::{self, LocalFlags, SetArg, Termios};
use zeroize::Zeroizing;

/// The longest line accepted, in bytes (the store's own limit).
pub const MAX_PASSPHRASE_BYTES: usize = 1024;

/// Why a passphrase could not be read.
#[derive(Debug, thiserror::Error)]
pub enum TtyError {
    /// There is no controlling terminal.
    #[error("no terminal available; run this with `docker exec -it`")]
    NoTerminal,
    /// The line is longer than the limit.
    #[error("the passphrase is too long")]
    TooLong,
    /// The user pressed Ctrl-C or Ctrl-\ at the prompt.
    #[error("cancelled")]
    Cancelled,
    /// Reading or writing the terminal failed.
    #[error("terminal error: {0}")]
    Io(#[from] io::Error),
}

/// Restores the terminal settings when dropped.
struct EchoGuard {
    tty: File,
    original: Termios,
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        // Nothing useful can be done if this fails.
        let _ = termios::tcsetattr(&self.tty, SetArg::TCSAFLUSH, &self.original);
    }
}

/// Prompts on `/dev/tty` and reads one line without echo.
///
/// # Errors
///
/// [`TtyError::NoTerminal`] without a controlling terminal,
/// [`TtyError::TooLong`] past 1024 bytes, [`TtyError::Io`] otherwise.
pub fn prompt_passphrase(prompt: &str) -> Result<Zeroizing<Vec<u8>>, TtyError> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| match e.raw_os_error() {
            Some(code) if code == Errno::ENXIO as i32 || code == Errno::ENOENT as i32 => {
                TtyError::NoTerminal
            }
            _ => TtyError::Io(e),
        })?;
    let original = termios::tcgetattr(&tty).map_err(|e| match e {
        Errno::ENOTTY => TtyError::NoTerminal,
        other => TtyError::Io(other.into()),
    })?;
    let mut silent = original.clone();
    // The guard exists before echo is turned off, so every exit restores the
    // terminal. It owns a duplicate descriptor so that `tty` stays usable.
    let _guard = EchoGuard {
        tty: tty.try_clone()?,
        original,
    };
    silent.local_flags.remove(LocalFlags::ECHO);
    silent.local_flags.insert(LocalFlags::ECHONL);
    // Without ISIG, Ctrl-C and Ctrl-\ arrive as bytes instead of killing the
    // process with echo still off; `read_line_limited` turns them into a cancel.
    silent.local_flags.remove(LocalFlags::ISIG);
    termios::tcsetattr(&tty, SetArg::TCSAFLUSH, &silent).map_err(io::Error::from)?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    read_line_limited(&mut tty, MAX_PASSPHRASE_BYTES)
}

/// Reads one line of at most `max` bytes, one byte at a time.
///
/// The buffer is sized up front and never grows, so no partial copy of the
/// secret is left behind by a reallocation. Stops at LF or end of input;
/// a trailing CR is removed.
///
/// # Errors
///
/// [`TtyError::TooLong`] if the line is longer than `max`.
pub(crate) fn read_line_limited(
    mut r: impl Read,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, TtyError> {
    let mut line = Zeroizing::new(Vec::with_capacity(max + 1));
    let mut byte = Zeroizing::new([0_u8; 1]);
    loop {
        match r.read(&mut *byte) {
            Ok(0) => break,
            Ok(_) => {
                match byte[0] {
                    b'\n' => break,
                    0x03 | 0x1c => return Err(TtyError::Cancelled),
                    _ => {}
                }
                // One byte of slack for a CR that is stripped below.
                if line.len() > max {
                    return Err(TtyError::TooLong);
                }
                line.push(byte[0]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() > max {
        return Err(TtyError::TooLong);
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_at_lf_and_leaves_the_rest() {
        let mut input: &[u8] = b"hello\nrest";
        let line = read_line_limited(&mut input, 16).unwrap();
        assert_eq!(&**line, b"hello");
        assert_eq!(input, b"rest");
    }

    #[test]
    fn strips_one_trailing_cr() {
        let line = read_line_limited(&b"hello\r\n"[..], 16).unwrap();
        assert_eq!(&**line, b"hello");
    }

    #[test]
    fn end_of_input_ends_the_line() {
        let line = read_line_limited(&b"no newline"[..], 16).unwrap();
        assert_eq!(&**line, b"no newline");
        let empty = read_line_limited(&b""[..], 16).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn exactly_max_is_fine_and_one_more_is_too_long() {
        let ok = read_line_limited(&b"abcd\n"[..], 4).unwrap();
        assert_eq!(&**ok, b"abcd");
        let err = read_line_limited(&b"abcde\n"[..], 4).unwrap_err();
        assert!(matches!(err, TtyError::TooLong));
        let err = read_line_limited(&b"abcde"[..], 4).unwrap_err();
        assert!(matches!(err, TtyError::TooLong));
    }

    #[test]
    fn the_buffer_never_grows() {
        let line = read_line_limited(&b"abcd\r\n"[..], 4).unwrap();
        assert_eq!(&**line, b"abcd");
        assert_eq!(line.capacity(), 5);
        let err = read_line_limited(&b"abcde\r\n"[..], 4).unwrap_err();
        assert!(matches!(err, TtyError::TooLong));
        // Only one CR is stripped, so a second one makes the line too long.
        let line = read_line_limited(&b"abcd\r\r\n"[..], 4).unwrap_err();
        assert!(matches!(line, TtyError::TooLong));
    }

    #[test]
    fn ctrl_c_and_ctrl_backslash_cancel() {
        for input in [&b"abc\x03def\n"[..], b"\x03", b"ab\x1c", b"\x1c\n"] {
            let err = read_line_limited(input, 16).unwrap_err();
            assert!(matches!(err, TtyError::Cancelled), "{input:?}");
            assert_eq!(err.to_string(), "cancelled");
        }
    }

    #[test]
    fn retries_when_interrupted() {
        struct Flaky(u8);
        impl Read for Flaky {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(io::ErrorKind::Interrupted.into()),
                    2 => {
                        buf[0] = b'x';
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        let line = read_line_limited(Flaky(0), 8).unwrap();
        assert_eq!(&**line, b"x");
    }
}
