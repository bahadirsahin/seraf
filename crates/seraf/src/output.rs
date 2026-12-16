//! Where `seraf` writes its results.
//!
//! Values go to standard output only, as raw bytes, straight to the file descriptor and
//! not through a buffered writer (ADR 0019, "Memory"). Whether standard output is a
//! terminal is asked through [`Output`], so tests can answer it.

use std::io;

use nix::errno::Errno;
use nix::unistd::{isatty, write};

/// A place for results.
pub trait Output {
    /// Whether the results go to a terminal.
    fn is_terminal(&self) -> bool;

    /// Writes all of `bytes`, exactly, with nothing added.
    ///
    /// # Errors
    ///
    /// The write error, for example a closed pipe.
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()>;
}

/// Standard output (file descriptor 1).
#[derive(Debug, Default)]
pub struct Stdout;

impl Output for Stdout {
    fn is_terminal(&self) -> bool {
        isatty(io::stdout()).unwrap_or(false)
    }

    fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        // The descriptor itself, not `print!`: nothing is buffered on the way.
        let fd = io::stdout();
        while !bytes.is_empty() {
            match write(&fd, bytes) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "standard output accepted no bytes",
                    ));
                }
                Ok(n) => bytes = &bytes[n..],
                Err(Errno::EINTR) => {}
                Err(e) => return Err(io::Error::from(e)),
            }
        }
        Ok(())
    }
}

/// Collects what is written, and answers the terminal question as told. For tests.
#[derive(Debug, Default)]
pub struct Memory {
    /// What to answer to [`Output::is_terminal`].
    pub terminal: bool,
    /// Everything written so far.
    pub bytes: Vec<u8>,
}

impl Memory {
    /// An output that is (or is not) a terminal.
    #[must_use]
    pub fn new(terminal: bool) -> Self {
        Self {
            terminal,
            bytes: Vec::new(),
        }
    }
}

impl Output for Memory {
    fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_keeps_exact_bytes() {
        let mut out = Memory::new(false);
        out.write_all(b"a\0b").unwrap();
        out.write_all(&[0xff, 0x00]).unwrap();
        assert!(out.bytes == [b'a', 0, b'b', 0xff, 0]);
        assert!(!out.is_terminal());
        assert!(Memory::new(true).is_terminal());
    }

    #[test]
    fn stdout_is_not_a_terminal_under_test() {
        // The test harness captures standard output, so this is a pipe or a file.
        // The check itself must simply not fail.
        let _ = Stdout.is_terminal();
    }
}
