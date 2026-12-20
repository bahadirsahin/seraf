//! Failure with an exit code, and quiet handling of closed pipes.

use std::fmt;
use std::io::{self, Write};

/// Exit code of a usage error, as `scripts/image.sh` and `scripts/release-index.sh` use.
const USAGE: u8 = 2;
/// Exit code of a process that ends on a closed pipe: 128 + SIGPIPE, what bash gives.
const BROKEN_PIPE: u8 = 141;

/// A command's failure: the exit code, and the message to print (if any).
///
/// A tool that failed on its own has already said why; `Fail::silent` passes its exit code on with no
/// extra text, as `set -e` does.
#[derive(Debug, PartialEq, Eq)]
pub struct Fail {
    code: u8,
    message: Option<String>,
}

impl Fail {
    /// Exit with `code` and print `message` on stderr.
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: Some(message.into()),
        }
    }

    /// Exit with `code` and print nothing.
    #[must_use]
    pub fn silent(code: u8) -> Self {
        Self {
            code,
            message: None,
        }
    }

    /// A usage error: exit code 2.
    pub fn usage(message: impl AsRef<str>) -> Self {
        Self::new(
            USAGE,
            format!(
                "xtask: {}\nusage: cargo xtask COMMAND [ARGUMENT...]",
                message.as_ref()
            ),
        )
    }

    #[must_use]
    pub fn code(&self) -> u8 {
        self.code
    }

    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Print the message, if there is one, on stderr. A closed stderr is ignored.
    pub fn report(&self) {
        if let Some(message) = &self.message {
            let _ = writeln!(io::stderr(), "{message}");
        }
    }
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.message {
            Some(message) => f.write_str(message),
            None => write!(f, "exit code {}", self.code),
        }
    }
}

impl std::error::Error for Fail {}

impl From<io::Error> for Fail {
    /// A closed pipe (`xtask ... | head -1`) ends quietly with the code bash gives; any other I/O
    /// error says what happened.
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::BrokenPipe {
            Self::silent(BROKEN_PIPE)
        } else {
            Self::new(1, format!("xtask: {error}"))
        }
    }
}

/// Write `text` to `out` and flush it.
///
/// # Errors
/// A closed pipe gives a silent `Fail`; other errors give a message.
pub fn write_all(out: &mut impl Write, text: &str) -> Result<(), Fail> {
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// Print `line` on stderr, for a message that does not end the command. A closed stderr is ignored.
pub fn warn(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// Print `line` on stdout and flush it, so that it comes before what a program started next writes.
///
/// # Errors
/// As `write_all`.
pub fn say(line: &str) -> Result<(), Fail> {
    write_all(&mut io::stdout(), &format!("{line}\n"))
}

/// What a `$(...)` that may fail gives inside a word of a command (not in an assignment): the output
/// when it worked, else nothing. The program's own error text was already shown on stderr; an error of
/// ours (no such program) is shown here.
#[must_use]
pub fn or_empty(result: Result<String, Fail>) -> String {
    result.unwrap_or_else(|fail| {
        fail.report();
        String::new()
    })
}

/// `text` for use inside a message: printable ASCII only (anything else becomes `?`).
#[must_use]
pub fn clean(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if (b' '..=b'~').contains(&b) {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Full;
    impl Write for Full {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn closed_pipe_ends_quietly() {
        let fail = write_all(&mut Closed, "text").unwrap_err();
        assert_eq!(fail, Fail::silent(141));
        assert_eq!(fail.message(), None);
    }

    #[test]
    fn other_write_errors_have_a_message() {
        let fail = write_all(&mut Full, "text").unwrap_err();
        assert_eq!(fail.code(), 1);
        assert_eq!(fail.message(), Some("xtask: disk full"));
    }

    #[test]
    fn writes_go_through() {
        let mut out = Vec::new();
        write_all(&mut out, "a\nb\n").unwrap();
        assert_eq!(out, b"a\nb\n");
    }

    #[test]
    fn usage_is_code_2_and_names_the_problem() {
        let fail = Fail::usage("unknown command 'x'");
        assert_eq!(fail.code(), 2);
        assert!(
            fail.message()
                .unwrap()
                .starts_with("xtask: unknown command 'x'\nusage: ")
        );
    }

    #[test]
    fn clean_keeps_printable_ascii_only() {
        assert_eq!(clean("a b\n\u{e9}\x1b[0m"), "a b????[0m");
    }
}
