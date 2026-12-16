//! `seraf get NAME [--version N] [--reveal]`: one value to standard output, exactly as
//! stored.
//!
//! Nothing is added: no trailing newline, except that on a terminal a plain value gets
//! one so the prompt starts on its own line. A secured value is refused on a terminal
//! unless `--reveal` is given (C18), and never gets a newline. The value lives in a
//! zeroizing buffer and is written straight to the file descriptor.

use seraf_core::VariableName;
use seraf_proto::v1::Variable;
use zeroize::Zeroizing;

use super::{Ctx, prepare};
use crate::cli::GetArgs;
use crate::exit::Failure;
use crate::messages;
use crate::output::Output;

/// Fetches the value and writes it.
///
/// # Errors
///
/// Usage errors for a bad name or no repository, every error of connecting and asking,
/// and C18.
pub async fn run(ctx: &mut Ctx<'_>, args: &GetArgs) -> Result<(), Failure> {
    let name = VariableName::new(args.name.as_str())
        .map_err(|e| messages::invalid_variable_name(&args.name, &e))?;
    let prepared = prepare(ctx)?;
    let context = prepared.context()?;
    let session = prepared.connect(&ctx.options.retry).await?;
    let variable = session
        .get_variable(&context, name.as_str(), args.version)
        .await?;
    emit(variable, args.reveal, ctx.out)
}

/// Writes a variable's value to `out`, or refuses (C18).
///
/// # Errors
///
/// C18 for a secured value on a terminal without `reveal`; C36 if the write fails.
pub fn emit(mut variable: Variable, reveal: bool, out: &mut dyn Output) -> Result<(), Failure> {
    // Take the value out of the message, so that one zeroizing owner is left.
    let value = Zeroizing::new(std::mem::take(&mut variable.value));
    let terminal = out.is_terminal();
    if variable.secured && terminal && !reveal {
        return Err(messages::secured_to_terminal(&variable.name));
    }
    let failed = |e: &std::io::Error| messages::cannot_write_output(e);
    out.write_all(value.as_bytes()).map_err(|e| failed(&e))?;
    if terminal && !variable.secured {
        out.write_all(b"\n").map_err(|e| failed(&e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::exit;
    use crate::output::Memory;

    fn variable(value: &str, secured: bool) -> Variable {
        Variable {
            name: "CRED_1".into(),
            value: value.into(),
            secured,
            scope: seraf_proto::v1::Scope::Repository as i32,
            version: 2,
        }
    }

    // Test 63.
    #[test]
    fn the_exact_bytes_are_written() {
        for value in [
            "plain",
            "",
            "with newline\n",
            "\n\n",
            "crlf\r\n",
            "tab\tand\0nul",
            "  spaces  ",
            "ünïcödé ✓",
            "'quotes' and \"double\" and `ticks` and $VARS",
        ] {
            for secured in [false, true] {
                let mut out = Memory::new(false);
                emit(variable(value, secured), false, &mut out).unwrap();
                assert!(
                    out.bytes == value.as_bytes(),
                    "a piped value is written exactly"
                );
            }
        }
    }

    #[test]
    fn a_secured_value_is_refused_on_a_terminal() {
        let mut out = Memory::new(true);
        let err = emit(variable("hunter2-fixture", true), false, &mut out).unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("`CRED_1` is secured"));
        assert!(err.message.contains("--reveal"));
        assert!(!err.message.contains("hunter2-fixture"));
        assert!(out.bytes.is_empty(), "nothing is written when refusing");
    }

    #[test]
    fn reveal_writes_a_secured_value_to_a_terminal_without_a_newline() {
        let mut out = Memory::new(true);
        emit(variable("s3", true), true, &mut out).unwrap();
        assert!(out.bytes == b"s3");
    }

    #[test]
    fn a_plain_value_on_a_terminal_ends_with_a_newline() {
        let mut out = Memory::new(true);
        emit(variable("v", false), false, &mut out).unwrap();
        assert!(out.bytes == b"v\n");
        // Even when it is plain and --reveal is given.
        let mut out = Memory::new(true);
        emit(variable("v", false), true, &mut out).unwrap();
        assert!(out.bytes == b"v\n");
    }

    struct Broken;

    impl Output for Broken {
        fn is_terminal(&self) -> bool {
            false
        }

        fn write_all(&mut self, _: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }

    #[test]
    fn a_closed_pipe_is_an_error() {
        let err = emit(variable("v", false), false, &mut Broken).unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("cannot write to standard output"));
    }

    proptest! {
        #[test]
        fn any_value_comes_out_unchanged(value in ".{0,200}") {
            let mut out = Memory::new(false);
            emit(variable(&value, true), false, &mut out).unwrap();
            prop_assert!(out.bytes == value.as_bytes());
        }
    }
}
