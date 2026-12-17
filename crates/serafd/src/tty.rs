//! Reading secrets from, and showing a recovery key on, the controlling terminal.
//!
//! Secrets never come from arguments, the environment or files, and the
//! recovery key is written only to `/dev/tty`, never to stdout or stderr.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

use nix::errno::Errno;
use nix::sys::termios::{self, LocalFlags, SetArg, SpecialCharacterIndices, Termios};
use zeroize::{Zeroize, Zeroizing};

/// The longest passphrase line accepted, in bytes (the store's own limit).
pub const MAX_PASSPHRASE_BYTES: usize = 1024;

/// Clears the screen and the scrollback of terminals that support it (xterm, VTE, tmux).
pub const CLEAR_SCREEN: &[u8] = b"\x1b[H\x1b[2J\x1b[3J";

/// Why a passphrase could not be read.
#[derive(Debug, thiserror::Error)]
pub enum TtyError {
    /// There is no controlling terminal.
    #[error("no terminal available; run this with `docker exec -it`")]
    NoTerminal,
    /// The line is longer than the limit.
    #[error("the input is too long: type a shorter one and try again")]
    TooLong,
    /// The user pressed Ctrl-C or Ctrl-\ at the prompt.
    #[error("cancelled: run the command again when you are ready")]
    Cancelled,
    /// More input followed the line, so the value is not a single line.
    #[error("the value has more than one line; use --stdin for multi-line values")]
    MultiLine,
    /// Reading or writing the terminal failed.
    #[error("terminal error: {0}: check the terminal, then run the command again")]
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

fn open_tty() -> Result<File, TtyError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| match e.raw_os_error() {
            Some(code) if code == Errno::ENXIO as i32 || code == Errno::ENOENT as i32 => {
                TtyError::NoTerminal
            }
            _ => TtyError::Io(e),
        })
}

/// Runs `f` on the terminal, opened for writing.
///
/// This is the only place a recovery key may be written: `f` gets the
/// `/dev/tty` file itself, with no buffering layer, so nothing is copied.
///
/// # Errors
///
/// [`TtyError::NoTerminal`] without a controlling terminal, [`TtyError::Io`]
/// if `f` or the terminal fails.
pub fn write_tty(f: impl FnOnce(&mut File) -> io::Result<()>) -> Result<(), TtyError> {
    let mut tty = open_tty()?;
    f(&mut tty)?;
    tty.flush()?;
    Ok(())
}

/// Prompts for a passphrase on `/dev/tty` with echo off.
///
/// # Errors
///
/// See [`prompt_secret`].
pub fn prompt_passphrase(prompt: &str) -> Result<Zeroizing<Vec<u8>>, TtyError> {
    prompt_secret(prompt, MAX_PASSPHRASE_BYTES)
}

/// Prompts on `/dev/tty` and reads one line of at most `max` bytes without echo.
///
/// # Errors
///
/// [`TtyError::NoTerminal`] without a controlling terminal,
/// [`TtyError::TooLong`] past `max` bytes, [`TtyError::Cancelled`] on Ctrl-C,
/// [`TtyError::Io`] otherwise.
pub fn prompt_secret(prompt: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, TtyError> {
    prompt_silent(prompt, max, false)
}

/// Like [`prompt_secret`], for a value that may be pasted: input that is still
/// pending once the line has ended is a second line, not a part of the value.
///
/// A pasted multi-line text would otherwise be cut to its first line without a
/// word, and its other lines would be left for the shell (or thrown away when
/// the terminal is restored). Everything pending is read and discarded, and
/// the prompt fails with [`TtyError::MultiLine`].
///
/// # Errors
///
/// As [`prompt_secret`], and [`TtyError::MultiLine`].
pub fn prompt_value(prompt: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, TtyError> {
    prompt_silent(prompt, max, true)
}

fn prompt_silent(
    prompt: &str,
    max: usize,
    reject_more_lines: bool,
) -> Result<Zeroizing<Vec<u8>>, TtyError> {
    let mut tty = open_tty()?;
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
    // Canonical mode delivers input only once a line is complete, so Ctrl-C
    // would not be seen until Enter. Non-canonical mode hands over every byte
    // as it is typed; `read_line_limited` does the little line editing needed.
    // (It also has no 4 KiB line limit, which matters for pasted values.)
    silent.local_flags.remove(LocalFlags::ICANON);
    silent.control_chars[SpecialCharacterIndices::VMIN as usize] = 1;
    silent.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
    // Without ISIG, Ctrl-C and Ctrl-\ arrive as bytes instead of killing the
    // process with echo still off; `read_line_limited` turns them into a cancel.
    silent.local_flags.remove(LocalFlags::ISIG);
    termios::tcsetattr(&tty, SetArg::TCSAFLUSH, &silent).map_err(io::Error::from)?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let mut result = read_line_limited(&mut tty, max);
    if reject_more_lines && matches!(result, Ok(_) | Err(TtyError::TooLong)) {
        // Reads now return after a tenth of a second without input, so what a
        // paste left behind is drained and the wait for more is short.
        silent.control_chars[SpecialCharacterIndices::VMIN as usize] = 0;
        silent.control_chars[SpecialCharacterIndices::VTIME as usize] = 1;
        let drained = termios::tcsetattr(&tty, SetArg::TCSANOW, &silent)
            .map_err(|e| TtyError::Io(e.into()))
            .and_then(|()| reject_pending_lines(&mut tty));
        // A too-long value stays the verdict; the drain only clears the rest of the paste.
        if let (Err(e), Ok(_)) = (drained, &result) {
            result = Err(e);
        }
    }
    // ECHONL does nothing in non-canonical mode, so end the prompt line here.
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();
    result
}

/// The most input read and discarded after a value, so a runaway paste cannot loop forever.
const MAX_DRAIN: usize = 1 << 20;

/// Reads what is pending until a read returns nothing. Line ends alone are fine
/// (the LF of a CRLF, a trailing blank line); any other byte means more than one line.
///
/// Everything is read before the verdict, so none of it is left for the shell.
pub(crate) fn reject_pending_lines(mut r: impl Read) -> Result<(), TtyError> {
    let mut chunk = Zeroizing::new([0_u8; 256]);
    let mut more = false;
    let mut total = 0_usize;
    loop {
        match r.read(&mut *chunk) {
            Ok(0) => break,
            Ok(n) => {
                more |= chunk[..n].iter().any(|b| !matches!(b, b'\n' | b'\r'));
                chunk[..n].zeroize();
                total += n;
                if total > MAX_DRAIN {
                    more = true;
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    if more {
        Err(TtyError::MultiLine)
    } else {
        Ok(())
    }
}

/// Prompts on `/dev/tty` with echo on and reads one line of at most `max` bytes
/// (for a question, not a secret).
///
/// # Errors
///
/// [`TtyError::NoTerminal`] without a controlling terminal, [`TtyError::TooLong`]
/// past `max` bytes, [`TtyError::Io`] otherwise.
pub fn prompt_line(prompt: &str, max: usize) -> Result<String, TtyError> {
    let mut tty = open_tty()?;
    // Only to learn whether this is a terminal at all.
    termios::tcgetattr(&tty).map_err(|e| match e {
        Errno::ENOTTY => TtyError::NoTerminal,
        other => TtyError::Io(other.into()),
    })?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let line = read_line_limited(&mut tty, max)?;
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// Reads one line of at most `max` bytes, one byte at a time.
///
/// The terminal is in non-canonical mode, so the line editing is done here.
/// The buffer is sized up front and never grows, so no partial copy of the
/// secret is left behind by a reallocation; erased bytes are zeroed.
///
/// - LF or CR ends the line (the terminal may or may not map CR to LF).
/// - DEL or BS removes the last character, UTF-8 continuation bytes included.
/// - Ctrl-U clears the line.
/// - Ctrl-C and Ctrl-\ cancel.
/// - Ctrl-D ends the input on an empty line and is ignored on a non-empty one.
/// - End of input ends the line.
///
/// # Errors
///
/// [`TtyError::TooLong`] if the line is longer than `max`,
/// [`TtyError::Cancelled`] on Ctrl-C or Ctrl-\.
pub(crate) fn read_line_limited(
    mut r: impl Read,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, TtyError> {
    let mut line = Zeroizing::new(Vec::with_capacity(max + 1));
    let mut byte = Zeroizing::new([0_u8; 1]);
    loop {
        match r.read(&mut *byte) {
            Ok(0) => break,
            Ok(_) => match byte[0] {
                b'\n' | b'\r' => break,
                0x03 | 0x1c => return Err(TtyError::Cancelled),
                0x04 => {
                    if line.is_empty() {
                        break;
                    }
                }
                0x15 => {
                    line.as_mut_slice().zeroize();
                    line.clear();
                }
                0x7f | 0x08 => erase_last_char(&mut line),
                other => {
                    if line.len() >= max {
                        return Err(TtyError::TooLong);
                    }
                    line.push(other);
                }
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(line)
}

/// Removes the last UTF-8 character (or stray byte), zeroing what it removes.
fn erase_last_char(line: &mut Vec<u8>) {
    while let Some(last) = line.last_mut() {
        let is_continuation = *last & 0xc0 == 0x80;
        *last = 0;
        line.pop();
        if !is_continuation {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clear_sequence_homes_and_erases_screen_and_scrollback() {
        assert_eq!(CLEAR_SCREEN, b"\x1b[H\x1b[2J\x1b[3J");
    }

    #[test]
    fn too_long_has_a_neutral_message() {
        assert!(
            TtyError::TooLong
                .to_string()
                .starts_with("the input is too long: ")
        );
    }

    #[test]
    fn stops_at_lf_and_leaves_the_rest() {
        let mut input: &[u8] = b"hello\nrest";
        let line = read_line_limited(&mut input, 16).unwrap();
        assert_eq!(&**line, b"hello");
        assert_eq!(input, b"rest");
    }

    fn read(input: &[u8], max: usize) -> Result<Zeroizing<Vec<u8>>, TtyError> {
        read_line_limited(input, max)
    }

    #[test]
    fn cr_ends_the_line_like_lf() {
        assert_eq!(&**read(b"hello\r", 16).unwrap(), b"hello");
        assert_eq!(&**read(b"hello\r\n", 16).unwrap(), b"hello");
    }

    #[test]
    fn end_of_input_ends_the_line() {
        assert_eq!(&**read(b"no newline", 16).unwrap(), b"no newline");
        assert!(read(b"", 16).unwrap().is_empty());
    }

    #[test]
    fn exactly_max_is_fine_and_one_more_is_too_long() {
        assert_eq!(&**read(b"abcd\n", 4).unwrap(), b"abcd");
        assert!(matches!(read(b"abcde\n", 4), Err(TtyError::TooLong)));
        assert!(matches!(read(b"abcde", 4), Err(TtyError::TooLong)));
    }

    #[test]
    fn the_buffer_never_grows() {
        let line = read(b"abcd\r", 4).unwrap();
        assert_eq!(&**line, b"abcd");
        assert_eq!(line.capacity(), 5);
    }

    #[test]
    fn backspace_removes_the_last_byte() {
        assert_eq!(&**read(b"abc\x7fx\n", 16).unwrap(), b"abx");
        assert_eq!(&**read(b"abc\x08\x08\n", 16).unwrap(), b"a");
        // Nothing to remove is fine.
        assert_eq!(&**read(b"\x7f\x7fab\n", 16).unwrap(), b"ab");
    }

    #[test]
    fn backspace_removes_a_whole_multibyte_character() {
        let input = "a\u{e9}\u{20ac}\u{1f600}".as_bytes();
        let mut typed = input.to_vec();
        typed.extend_from_slice(b"\x7f\x7f\n");
        assert_eq!(&**read(&typed, 32).unwrap(), "a\u{e9}".as_bytes());
    }

    #[test]
    fn backspace_frees_room_under_the_limit() {
        assert_eq!(&**read(b"abcd\x7fe\n", 4).unwrap(), b"abce");
    }

    #[test]
    fn ctrl_u_clears_the_line() {
        assert_eq!(&**read(b"abc\x15xy\n", 16).unwrap(), b"xy");
        assert!(read(b"abc\x15\n", 16).unwrap().is_empty());
    }

    #[test]
    fn ctrl_d_ends_input_only_on_an_empty_line() {
        let mut input: &[u8] = b"\x04rest";
        assert!(read_line_limited(&mut input, 16).unwrap().is_empty());
        assert_eq!(input, b"rest");
        assert_eq!(&**read(b"ab\x04c\n", 16).unwrap(), b"abc");
    }

    #[test]
    fn ctrl_c_and_ctrl_backslash_cancel() {
        for input in [&b"abc\x03def\n"[..], b"\x03", b"ab\x1c", b"\x1c\n"] {
            let err = read(input, 16).unwrap_err();
            assert!(matches!(err, TtyError::Cancelled), "{input:?}");
            assert!(err.to_string().starts_with("cancelled: "));
        }
    }

    #[test]
    fn nothing_pending_or_only_line_ends_is_one_line() {
        assert!(reject_pending_lines(&b""[..]).is_ok());
        assert!(reject_pending_lines(&b"\n"[..]).is_ok());
        assert!(reject_pending_lines(&b"\r\n\r\n\n"[..]).is_ok());
    }

    #[test]
    fn any_other_pending_byte_means_more_than_one_line() {
        for pending in [&b"second line\n"[..], b"\n\nx", b"\r\n x", b"\x04"] {
            let err = reject_pending_lines(pending).unwrap_err();
            assert!(matches!(err, TtyError::MultiLine), "{pending:?}");
        }
        assert_eq!(
            TtyError::MultiLine.to_string(),
            "the value has more than one line; use --stdin for multi-line values"
        );
    }

    #[test]
    fn a_paste_is_read_to_the_end_even_after_the_verdict() {
        struct Counting<'a>(&'a [u8], usize);
        impl Read for Counting<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.0.len().min(buf.len()).min(10);
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                self.1 += n;
                Ok(n)
            }
        }
        let paste = b"line two\nline three\nline four\nline five\n";
        let mut r = Counting(paste, 0);
        assert!(matches!(
            reject_pending_lines(&mut r),
            Err(TtyError::MultiLine)
        ));
        assert_eq!(r.1, paste.len(), "everything pending was consumed");
    }

    #[test]
    fn an_endless_paste_is_cut_off() {
        struct Endless;
        impl Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                buf.fill(b'x');
                Ok(buf.len())
            }
        }
        assert!(matches!(
            reject_pending_lines(Endless),
            Err(TtyError::MultiLine)
        ));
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
