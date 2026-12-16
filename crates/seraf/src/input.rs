//! Reading the enrollment token (ADR 0019 B5).
//!
//! The token comes from the terminal with echo off, or from standard input with
//! `--token-stdin`. It never comes from an argument or from the environment: arguments
//! show in the process list and in shell history, and the environment is inherited by
//! every child process.
//!
//! The bytes go straight from the file descriptor into one zeroizing buffer of fixed
//! size, so nothing is copied into memory that is not wiped.

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};

use nix::errno::Errno;
use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;
use nix::sys::termios::{
    LocalFlags, SetArg, SpecialCharacterIndices, Termios, tcgetattr, tcsetattr,
};
use nix::unistd::{isatty, read, write};
use seraf_pki::{EnrollmentToken, TokenError};
use zeroize::Zeroizing;

use crate::exit::Failure;
use crate::messages::{self, TokenFault};

/// Where the token comes from.
#[derive(Clone, Default)]
pub enum Input {
    /// The terminal, or standard input: the real thing.
    #[default]
    Process,
    /// These bytes, for tests. They answer both the terminal and standard input.
    Bytes(Zeroizing<Vec<u8>>),
}

impl Input {
    /// `bytes` as the token, for tests.
    #[must_use]
    pub fn bytes(bytes: &[u8]) -> Self {
        Self::Bytes(Zeroizing::new(bytes.to_vec()))
    }
}

impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process => f.write_str("Process"),
            Self::Bytes(_) => f.write_str("Bytes([REDACTED])"),
        }
    }
}

/// What was read, in a buffer that is wiped when it is dropped.
struct Raw {
    buffer: Zeroizing<Vec<u8>>,
    len: usize,
}

impl Raw {
    fn new() -> Self {
        // One byte more than the longest token, so that a longer input is noticed.
        Self {
            buffer: Zeroizing::new(vec![0_u8; EnrollmentToken::MAX_INPUT + 1]),
            len: 0,
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.buffer[..self.len]
    }

    fn is_full(&self) -> bool {
        self.len == self.buffer.len()
    }
}

/// Reads and checks the token.
///
/// # Errors
///
/// C16 for nothing on standard input, C42 without a terminal, C15 for a token that is
/// not well formed, and a failure to read.
pub fn read_token(input: &Input, from_stdin: bool) -> Result<EnrollmentToken, Failure> {
    let raw = match input {
        Input::Bytes(bytes) => {
            let mut raw = Raw::new();
            let n = bytes.len().min(raw.buffer.len());
            raw.buffer[..n].copy_from_slice(&bytes[..n]);
            raw.len = n;
            raw
        }
        // Standard input that is a terminal would echo what is typed: use the quiet path.
        Input::Process if from_stdin && !isatty(std::io::stdin()).unwrap_or(false) => read_stdin()?,
        Input::Process => read_terminal()?,
    };
    if from_stdin && raw.bytes().trim_ascii().is_empty() {
        return Err(messages::empty_stdin());
    }
    EnrollmentToken::parse(raw.bytes()).map_err(|e| messages::malformed_token(fault_of(e)))
}

const fn fault_of(error: TokenError) -> TokenFault {
    match error {
        TokenError::Prefix => TokenFault::Prefix,
        TokenError::Checksum => TokenFault::Checksum,
        TokenError::InvalidCharacter { .. } => TokenFault::Character,
        _ => TokenFault::Length,
    }
}

fn read_error(error: Errno) -> Failure {
    Failure::new(
        crate::exit::ERROR,
        format!(
            "cannot read the token: {error}: check that standard input is open, or type the token on a terminal"
        ),
    )
}

/// Everything on standard input, up to the size of the buffer.
fn read_stdin() -> Result<Raw, Failure> {
    let stdin = std::io::stdin();
    let mut raw = Raw::new();
    while !raw.is_full() {
        match read(stdin.as_fd(), &mut raw.buffer[raw.len..]) {
            Ok(0) => break,
            Ok(n) => raw.len += n,
            Err(Errno::EINTR) => {}
            Err(e) => return Err(read_error(e)),
        }
    }
    Ok(raw)
}

/// Puts the terminal back as it was.
struct EchoGuard<'a> {
    tty: BorrowedFd<'a>,
    saved: Termios,
}

impl Drop for EchoGuard<'_> {
    fn drop(&mut self) {
        // Nothing can be done if the terminal has gone away.
        let _ = tcsetattr(self.tty, SetArg::TCSAFLUSH, &self.saved);
    }
}

/// One line from `/dev/tty`, typed with echo off.
fn read_terminal() -> Result<Raw, Failure> {
    let tty = open(
        "/dev/tty",
        OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| messages::no_terminal())?;
    let saved = tcgetattr(&tty).map_err(|_| messages::no_terminal())?;
    let mut quiet = saved.clone();
    // No echo, no signals (Ctrl-C would leave echo off if it killed the process before
    // the guard ran: it is read as a key instead), and byte by byte.
    quiet
        .local_flags
        .remove(LocalFlags::ECHO | LocalFlags::ISIG | LocalFlags::ICANON);
    quiet.control_chars[SpecialCharacterIndices::VMIN as usize] = 1;
    quiet.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
    tcsetattr(&tty, SetArg::TCSAFLUSH, &quiet).map_err(|_| messages::no_terminal())?;
    let _guard = EchoGuard {
        tty: tty.as_fd(),
        saved,
    };
    // The prompt is best effort: it is only a hint.
    let _ = write(&tty, b"Enrollment token: ");
    let mut raw = Raw::new();
    let mut byte = Zeroizing::new([0_u8; 1]);
    while !raw.is_full() {
        match read(tty.as_fd(), &mut byte[..]) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' || byte[0] == b'\r' => break,
            // Ctrl-C, Ctrl-Z, Ctrl-\\ and Ctrl-D: give up. Returning (not exiting) lets the
            // guard put the terminal back.
            Ok(_) if matches!(byte[0], 0x03 | 0x04 | 0x1a | 0x1c) => {
                let _ = write(&tty, b"\n");
                return Err(messages::token_cancelled());
            }
            // Backspace and delete.
            Ok(_) if matches!(byte[0], 0x08 | 0x7f) => {
                if raw.len > 0 {
                    raw.len -= 1;
                    raw.buffer[raw.len] = 0;
                }
            }
            Ok(_) => {
                raw.buffer[raw.len] = byte[0];
                raw.len += 1;
            }
            Err(Errno::EINTR) => {}
            Err(e) => return Err(read_error(e)),
        }
    }
    let _ = write(&tty, b"\n");
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit;

    #[test]
    fn debug_never_shows_the_bytes() {
        let shown = format!("{:?}", Input::bytes(b"seraf_enr_fixture"));
        assert!(!shown.contains("fixture"));
        assert!(shown.contains("REDACTED"));
    }

    // Test 70: a token that is not well formed is C15 and exit 1, with nothing echoed.
    #[test]
    fn malformed_tokens_are_c15() {
        for (text, words) in [
            (&b"hello"[..], "does not start with seraf_enr_"),
            (b"seraf_enr_ABC", "wrong length"),
            (
                b"seraf_enr_ABCDEFGHJKMNPQRSTVWXYZ0123456789ABCDEFGHJKMNPQRSTVWXYZ01",
                "checksum mismatch",
            ),
            (b"seraf_enr_!!!!", "a character that no token has"),
        ] {
            let err = read_token(&Input::bytes(text), false).unwrap_err();
            assert!(err.code == exit::ERROR);
            assert!(
                err.message
                    .starts_with("the enrollment token is not valid (")
            );
            assert!(err.message.contains(words));
            assert!(
                !err.message.contains("ABCDEFG") && !err.message.contains("hello"),
                "the message must not repeat the input"
            );
        }
    }

    #[test]
    fn nothing_on_standard_input_is_c16() {
        for text in [&b""[..], b"  \n\t"] {
            let err = read_token(&Input::bytes(text), true).unwrap_err();
            assert!(err.code == exit::USAGE);
            assert!(err.message.starts_with("no token on standard input"));
        }
        // Typed on a terminal, an empty line is just a bad token.
        let err = read_token(&Input::bytes(b""), false).unwrap_err();
        assert!(err.code == exit::ERROR);
    }

    #[test]
    fn a_good_token_is_read() {
        let mac = seraf_pki::TokenMacKey::from_bytes(&[7_u8; 32]);
        let id = seraf_pki::IdentityId::generate().unwrap();
        let new = EnrollmentToken::generate(
            &mac,
            id,
            seraf_core::IdentityKind::Runner,
            seraf_pki::UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_800_000_000)),
            std::time::Duration::from_secs(900),
        )
        .unwrap();
        let text = new.token.to_text();
        let parsed = read_token(
            &Input::bytes(format!("  {}\n", text.expose_secret()).as_bytes()),
            true,
        )
        .unwrap();
        assert!(parsed.id() == new.token.id());
    }
}
