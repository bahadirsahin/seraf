//! `seraf get NAME [--version N] [--reveal] [--base64] [--to-file PATH [--force]]`: one value
//! to standard output, exactly as stored, or into a file (ADR 0026).
//!
//! * **Text and Multiline** are written as stored, with nothing added, except that on a
//!   terminal a plain value gets a line break so the prompt starts on its own line. A secured
//!   value is refused on a terminal unless `--reveal` is given (C18), and never gets one.
//! * **A File** is decoded (strict canonical base64, into a zeroizing buffer) and written as
//!   bytes to a pipe. On a terminal it is always refused, even with `--reveal` (C57). With
//!   `--base64` the stored text is written instead, under the rules of text (so it may go to
//!   a terminal, and a secured one then needs `--reveal`), but only after it was decoded
//!   strictly. A stored value that is not canonical base64 is an error (C58) that shows
//!   nothing of it, with or without `--base64`.
//! * **`--to-file PATH`** writes the value (decoded for a File) to PATH with mode 0600, as
//!   [`crate::tofile`] describes, and nothing to standard output. One line on standard error
//!   says what was written: name, format, size, path and mode, never content, and no size for
//!   a secured Text value. A secured value needs no `--reveal`: a file is not a terminal.
//! * **Flags.** `--force` needs `--to-file` (C54); `--base64` and `--to-file` exclude each
//!   other (C55); `--base64` needs a File (C56); `--reveal` is accepted with `--to-file` and
//!   changes nothing there. These are checked before anything is fetched, except C56, which
//!   needs the value's format.
//! * **Formats.** A server that predates formats sends none, which is Text. A format number
//!   this build does not know is an error (C59, exit 5), whatever the destination.
//!
//! * **Interrupts.** For `--to-file`, handlers for SIGINT, SIGTERM and SIGHUP are installed just
//!   before the write, after the fetch (so that Ctrl-C while waiting for the server works as it
//!   always did), except for a signal that was ignored when `seraf` started (see
//!   [`crate::interrupt`]). A signal that arrives before the write ends the command without
//!   writing. A signal during the write is held back until the write has finished or failed, so
//!   the temporary file never stays behind and PATH has its old state or the whole new file; then
//!   the exit code is 128 plus the signal's number.
//!
//! The value lives in a zeroizing buffer and is written straight to the file descriptor.

use std::io::Write;

use seraf_core::VariableName;
use seraf_proto::v1::Variable;
use zeroize::Zeroizing;

use super::{Ctx, prepare};
use crate::cli::GetArgs;
use crate::exit::Failure;
use crate::interrupt::{self, HELD_BY_GET};
use crate::messages;
use crate::output::Output;
use crate::tofile;
use crate::value::{ValueKind, decode_file};

/// Fetches the value and writes it.
///
/// # Errors
///
/// Usage errors for a bad name, no repository or flags that do not fit together, every error
/// of connecting and asking, and C18, C56 to C59 and C61 to C67.
pub async fn run(ctx: &mut Ctx<'_>, args: &GetArgs) -> Result<(), Failure> {
    let name = VariableName::new(args.name.as_str())
        .map_err(|e| messages::invalid_variable_name(&args.name, &e))?;
    check_flags(args)?;
    let prepared = prepare(ctx, args.auth.auth)?;
    let context = prepared.context()?;
    let (session, _) = prepared.connect(ctx.options).await?;
    let variable = session
        .get_variable(&context, name.as_str(), args.version)
        .await?;
    if args.to_file.is_none() {
        return emit(variable, args, ctx.out, ctx.err);
    }
    emit_held(variable, args, ctx).await
}

/// [`emit`] for `--to-file`, with SIGINT, SIGTERM and SIGHUP held back until it is done.
async fn emit_held(variable: Variable, args: &GetArgs, ctx: &mut Ctx<'_>) -> Result<(), Failure> {
    let out = &mut *ctx.out;
    interrupt::held_during(&HELD_BY_GET, &mut *ctx.err, |err| {
        emit(variable, args, out, err)
    })
    .await
}

/// The flag combinations that make no sense, before anything is fetched.
///
/// # Errors
///
/// C54 and C55.
pub fn check_flags(args: &GetArgs) -> Result<(), Failure> {
    if args.force && args.to_file.is_none() {
        return Err(messages::force_needs_to_file());
    }
    if args.base64 && args.to_file.is_some() {
        return Err(messages::base64_with_to_file());
    }
    Ok(())
}

/// What is written: text as stored, or the decoded bytes of a file. Zeroized when dropped.
enum Content {
    Text(Zeroizing<String>),
    Bytes(Zeroizing<Vec<u8>>),
}

impl Content {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Text(text) => text.as_bytes(),
            Self::Bytes(bytes) => bytes,
        }
    }
}

/// Writes a variable's value as `args` say, or refuses.
///
/// # Errors
///
/// C18 for a secured value on a terminal without `reveal`, C36 if the write fails, and the
/// errors named on [`run`].
pub fn emit(
    mut variable: Variable,
    args: &GetArgs,
    out: &mut dyn Output,
    err: &mut dyn Write,
) -> Result<(), Failure> {
    // Take everything out of the message, so that one zeroizing owner is left.
    let value = Zeroizing::new(std::mem::take(&mut variable.value));
    let file_name = variable.file_name.take();
    let secured = variable.secured;
    let name = args.name.as_str();
    let kind = ValueKind::from_wire(variable.format);
    if let ValueKind::Unknown(number) = kind {
        return Err(messages::unknown_format(name, number));
    }
    if args.base64 && kind != ValueKind::File {
        return Err(messages::base64_needs_file(name, kind.word()));
    }
    if let Some(path) = &args.to_file {
        let content = content_of(kind, value, name)?;
        let outcome = tofile::write_file(path, content.as_bytes(), args.force)?;
        // The size of a secured Text value is never shown.
        let size = (!(secured && kind == ValueKind::Text)).then(|| content.as_bytes().len());
        let file_name = file_name.filter(|_| kind == ValueKind::File);
        // Notices that cannot be printed are not worth failing for.
        let _ = writeln!(
            err,
            "seraf: {}",
            messages::wrote_file(
                name,
                kind.word(),
                size,
                file_name.as_deref(),
                path,
                outcome.mode
            )
        );
        for warning in outcome.warnings {
            let _ = writeln!(err, "seraf: {warning}");
        }
        return Ok(());
    }

    let terminal = out.is_terminal();
    let failed = |e: &std::io::Error| messages::cannot_write_output(e);
    if kind == ValueKind::File {
        // Binary output garbles a terminal and is never useful there; --reveal does not
        // change that.
        if terminal && !args.base64 {
            return Err(messages::file_to_terminal(name));
        }
        // The stored text is checked first, so that nothing is written for a bad one, with
        // --base64 as well.
        let bytes = decode_file(&value).ok_or_else(|| messages::file_not_decodable(name))?;
        if !args.base64 {
            return out.write_all(&bytes).map_err(|e| failed(&e));
        }
    }
    if secured && terminal && !args.reveal {
        return Err(messages::secured_to_terminal(name));
    }
    out.write_all(value.as_bytes()).map_err(|e| failed(&e))?;
    if terminal && !secured {
        out.write_all(b"\n").map_err(|e| failed(&e))?;
    }
    Ok(())
}

/// The bytes to write to a file: the text as stored, or the decoded file.
fn content_of(kind: ValueKind, value: Zeroizing<String>, name: &str) -> Result<Content, Failure> {
    if kind == ValueKind::File {
        decode_file(&value)
            .map(Content::Bytes)
            .ok_or_else(|| messages::file_not_decodable(name))
    } else {
        Ok(Content::Text(value))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use proptest::prelude::*;
    use seraf_proto::v1::ValueFormat as Wire;

    use super::*;
    use crate::exit;
    use crate::output::Memory;

    // "AAECA/8=" is the bytes 0, 1, 2, 3, 255.
    const FILE_B64: &str = "AAECA/8=";
    const FILE_BYTES: [u8; 5] = [0, 1, 2, 3, 255];

    fn variable(value: &str, secured: bool) -> Variable {
        with_format(value, secured, Wire::Text as i32, None)
    }

    fn with_format(value: &str, secured: bool, format: i32, file_name: Option<&str>) -> Variable {
        Variable {
            name: "CRED_1".into(),
            value: value.into(),
            secured,
            scope: seraf_proto::v1::Scope::Repository as i32,
            version: 2,
            format,
            file_name: file_name.map(str::to_owned),
        }
    }

    fn file(secured: bool) -> Variable {
        with_format(FILE_B64, secured, Wire::File as i32, Some("release.jks"))
    }

    fn args() -> GetArgs {
        GetArgs {
            name: "CRED_1".into(),
            version: None,
            reveal: false,
            base64: false,
            to_file: None,
            force: false,
            auth: crate::cli::AuthOpt::default(),
        }
    }

    fn reveal() -> GetArgs {
        GetArgs {
            reveal: true,
            ..args()
        }
    }

    type Went = (Result<(), Failure>, Vec<u8>, String);

    /// Runs `emit`: the result, what went to standard output and to standard error.
    fn go(variable: Variable, args: &GetArgs, terminal: bool) -> Went {
        let mut out = Memory::new(terminal);
        let mut err = Vec::new();
        let result = emit(variable, args, &mut out, &mut err);
        (result, out.bytes, String::from_utf8(err).unwrap())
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
                let (result, bytes, _) = go(variable(value, secured), &args(), false);
                result.unwrap();
                assert!(
                    bytes == value.as_bytes(),
                    "a piped value is written exactly"
                );
            }
        }
    }

    #[test]
    fn a_secured_value_is_refused_on_a_terminal() {
        let (result, bytes, _) = go(variable("hunter2-fixture", true), &args(), true);
        let err = result.unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("`CRED_1` is secured"));
        assert!(err.message.contains("--reveal"));
        assert!(!err.message.contains("hunter2-fixture"));
        assert!(bytes.is_empty(), "nothing is written when refusing");
    }

    #[test]
    fn reveal_writes_a_secured_value_to_a_terminal_without_a_newline() {
        let (result, bytes, _) = go(variable("s3", true), &reveal(), true);
        result.unwrap();
        assert!(bytes == b"s3");
    }

    #[test]
    fn a_plain_value_on_a_terminal_ends_with_a_newline() {
        let (result, bytes, _) = go(variable("v", false), &args(), true);
        result.unwrap();
        assert!(bytes == b"v\n");
        // Even when it is plain and --reveal is given.
        let (result, bytes, _) = go(variable("v", false), &reveal(), true);
        result.unwrap();
        assert!(bytes == b"v\n");
    }

    #[test]
    fn a_multiline_value_is_written_as_stored() {
        let text = "-----BEGIN X-----\nline\n-----END X-----\n";
        for secured in [false, true] {
            let v = with_format(text, secured, Wire::Multiline as i32, None);
            let (result, bytes, _) = go(v, &args(), false);
            result.unwrap();
            assert!(bytes == text.as_bytes());
        }
        // On a terminal the secured rule applies as for Text.
        let v = with_format(text, true, Wire::Multiline as i32, None);
        assert!(go(v, &args(), true).0.is_err());
        let v = with_format(text, true, Wire::Multiline as i32, None);
        let (result, bytes, _) = go(v, &reveal(), true);
        result.unwrap();
        assert!(
            bytes == text.as_bytes(),
            "no newline is added to a secured value"
        );
    }

    // An older server sends no format: every value is Text.
    #[test]
    fn an_unspecified_format_is_text() {
        let v = with_format("a value", false, Wire::Unspecified as i32, None);
        let (result, bytes, _) = go(v, &args(), false);
        result.unwrap();
        assert!(bytes == b"a value");
        // Even if it looks like a file: it is not one for this server.
        let v = with_format(FILE_B64, false, Wire::Unspecified as i32, None);
        let (result, bytes, _) = go(v, &args(), false);
        result.unwrap();
        assert!(bytes == FILE_B64.as_bytes());
        let v = with_format("x", true, Wire::Unspecified as i32, None);
        assert!(go(v, &args(), true).0.is_err());
    }

    #[test]
    fn a_file_is_written_decoded_to_a_pipe_whether_secured_or_not() {
        for secured in [false, true] {
            let (result, bytes, err) = go(file(secured), &args(), false);
            result.unwrap();
            assert!(bytes == FILE_BYTES, "the decoded bytes, with nothing added");
            assert!(err.is_empty());
        }
    }

    #[test]
    fn a_file_is_always_refused_on_a_terminal_even_with_reveal() {
        for secured in [false, true] {
            for args in [args(), reveal()] {
                let (result, bytes, _) = go(file(secured), &args, true);
                let err = result.unwrap_err();
                assert!(err.code == exit::ERROR);
                assert!(
                    err.message
                        .contains("`CRED_1` is a file, and files are never written")
                );
                assert!(err.message.contains("even with --reveal"));
                assert!(err.message.contains("--to-file PATH"));
                assert!(err.message.contains("pipe it to a command"));
                assert!(!err.message.contains(FILE_B64));
                assert!(bytes.is_empty(), "nothing is written when refusing");
            }
        }
    }

    #[test]
    fn base64_writes_the_stored_text_under_the_rules_of_text() {
        let b64 = GetArgs {
            base64: true,
            ..args()
        };
        let (result, bytes, _) = go(file(false), &b64, false);
        result.unwrap();
        assert!(bytes == FILE_B64.as_bytes());
        // On a terminal a plain one gets a newline, a secured one needs --reveal.
        let (result, bytes, _) = go(file(false), &b64, true);
        result.unwrap();
        assert!(bytes == b"AAECA/8=\n");
        let (result, bytes, _) = go(file(true), &b64, true);
        assert!(result.unwrap_err().message.contains("is secured"));
        assert!(bytes.is_empty());
        let both = GetArgs {
            base64: true,
            reveal: true,
            ..args()
        };
        let (result, bytes, _) = go(file(true), &both, true);
        result.unwrap();
        assert!(bytes == FILE_B64.as_bytes());
    }

    #[test]
    fn base64_checks_the_stored_text_first_and_writes_nothing_for_a_bad_one() {
        for bad in ["not base64!", "YR==", "YQ", "YQ==\n", "", "AAECA/8= "] {
            for (terminal, reveal) in [(false, false), (true, false), (true, true)] {
                let v = with_format(bad, true, Wire::File as i32, Some("f"));
                let b64 = GetArgs {
                    base64: true,
                    reveal,
                    ..args()
                };
                let (result, bytes, err) = go(v, &b64, terminal);
                let failure = result.unwrap_err();
                assert!(failure.code == exit::ERROR);
                assert!(failure.message.contains("not valid base64"));
                assert!(bad.is_empty() || !failure.message.contains(bad));
                assert!(bytes.is_empty() && err.is_empty(), "{bad:?} was written");
            }
        }
    }

    #[test]
    fn base64_is_for_files_only() {
        let b64 = GetArgs {
            base64: true,
            ..args()
        };
        for format in [Wire::Text, Wire::Multiline, Wire::Unspecified] {
            let v = with_format("value", false, format as i32, None);
            let (result, bytes, _) = go(v, &b64, false);
            let err = result.unwrap_err();
            assert!(err.code == exit::USAGE);
            assert!(err.message.contains("--base64 is for file values"));
            assert!(err.message.contains("leave out --base64"));
            assert!(bytes.is_empty());
        }
    }

    #[test]
    fn a_stored_file_that_is_not_canonical_base64_is_an_error_that_shows_nothing() {
        for bad in ["not base64!", "YR==", "YQ", "YQ==\n", "", "AAECA/8= "] {
            let v = with_format(bad, true, Wire::File as i32, Some("f"));
            let (result, bytes, err) = go(v, &args(), false);
            let failure = result.unwrap_err();
            assert!(failure.code == exit::ERROR);
            assert!(failure.message.contains("not valid base64"));
            assert!(failure.message.contains("ask an operator"));
            assert!(bad.is_empty() || !failure.message.contains(bad));
            assert!(bytes.is_empty() && err.is_empty());
        }
    }

    #[test]
    fn an_unknown_format_is_refused_everywhere_with_the_advice_to_upgrade() {
        for terminal in [false, true] {
            let v = with_format("whatever", false, 9, None);
            let (result, bytes, _) = go(v, &args(), terminal);
            let err = result.unwrap_err();
            assert!(err.code == exit::INCOMPATIBLE);
            assert!(err.message.contains("(format 9)"));
            assert!(err.message.contains("upgrade seraf"));
            assert!(!err.message.contains("whatever"));
            assert!(bytes.is_empty());
        }
        let to_file = GetArgs {
            to_file: Some(PathBuf::from("/nonexistent-dir/never")),
            ..args()
        };
        let v = with_format("whatever", false, 9, None);
        assert!(go(v, &to_file, false).0.unwrap_err().code == exit::INCOMPATIBLE);
    }

    #[test]
    fn the_flags_that_do_not_fit_together_are_usage_errors_with_advice() {
        let force = GetArgs {
            force: true,
            ..args()
        };
        let err = check_flags(&force).unwrap_err();
        assert!(err.code == exit::USAGE && err.message.contains("add --to-file PATH"));
        let both = GetArgs {
            base64: true,
            to_file: Some(PathBuf::from("x")),
            ..args()
        };
        let err = check_flags(&both).unwrap_err();
        assert!(err.code == exit::USAGE && err.message.contains("use one of them"));
        // These fit.
        for ok in [
            args(),
            reveal(),
            GetArgs {
                to_file: Some(PathBuf::from("x")),
                force: true,
                reveal: true,
                ..args()
            },
            GetArgs {
                base64: true,
                reveal: true,
                ..args()
            },
        ] {
            check_flags(&ok).unwrap();
        }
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
        let err = emit(variable("v", false), &args(), &mut Broken, &mut Vec::new()).unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("cannot write to standard output"));
        let err = emit(file(false), &args(), &mut Broken, &mut Vec::new()).unwrap_err();
        assert!(err.message.contains("cannot write to standard output"));
    }

    mod to_file {
        use std::os::unix::fs::PermissionsExt;

        use super::*;

        fn to(path: &std::path::Path) -> GetArgs {
            GetArgs {
                to_file: Some(path.to_owned()),
                ..args()
            }
        }

        #[test]
        fn writes_text_multiline_and_file_with_a_notice_and_nothing_on_standard_output() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("out");
            let cases = [
                (
                    variable("a plain value", false),
                    b"a plain value".to_vec(),
                    "format text, 13 bytes",
                ),
                (
                    with_format("l1\nl2\n", true, Wire::Multiline as i32, None),
                    b"l1\nl2\n".to_vec(),
                    "format multiline, 6 bytes",
                ),
                (
                    file(true),
                    FILE_BYTES.to_vec(),
                    "format file, 5 bytes, file name \"release.jks\"",
                ),
            ];
            for (variable, bytes, notice) in cases {
                let (result, out, err) = go(variable, &to(&target), false);
                result.unwrap();
                assert!(out.is_empty(), "nothing goes to standard output");
                assert!(std::fs::read(&target).unwrap() == bytes);
                assert!(err.starts_with("seraf: wrote `CRED_1` to "), "{err}");
                assert!(err.contains(notice), "{err}");
                assert!(err.trim_end().ends_with("mode 0600)"));
                std::fs::remove_file(&target).unwrap();
            }
        }

        #[test]
        fn a_terminal_does_not_matter_for_to_file_and_secured_needs_no_reveal() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("out");
            let (result, out, _) = go(file(true), &to(&target), true);
            result.unwrap();
            assert!(out.is_empty());
            assert!(std::fs::read(&target).unwrap() == FILE_BYTES);
            assert!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777 == 0o600);
        }

        #[test]
        fn a_secured_text_value_is_reported_without_its_size() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("out");
            let (result, _, err) = go(variable("hunter2-fixture", true), &to(&target), false);
            result.unwrap();
            assert!(err.contains("format text"));
            assert!(
                !err.contains("bytes"),
                "no size for a secured Text value: {err}"
            );
            // (The path in the notice is random and may hold the digits, so look for the size.)
            assert!(!err.contains("hunter2-fixture") && !err.contains("15 bytes"));
            // A plain Text value shows its size.
            std::fs::remove_file(&target).unwrap();
            let (result, _, err) = go(variable("plain", false), &to(&target), false);
            result.unwrap();
            assert!(err.contains("5 bytes"));
        }

        #[test]
        fn a_file_name_from_the_server_is_escaped_and_never_the_path() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("chosen");
            let hostile = "../../evil\u{1b}[2J\u{202e}.p12";
            let v = with_format(FILE_B64, false, Wire::File as i32, Some(hostile));
            let (result, _, err) = go(v, &to(&target), false);
            result.unwrap();
            assert!(!err.contains('\u{1b}') && !err.contains('\u{202e}'));
            assert!(err.contains("evil?[2J?.p12"));
            assert!(target.is_file(), "the path came from the command line");
            let names: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert!(names == [std::ffi::OsString::from("chosen")]);
        }

        #[test]
        fn a_malformed_file_writes_nothing_and_leaves_nothing() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("out");
            let v = with_format("!!!!", false, Wire::File as i32, Some("f"));
            let (result, _, err) = go(v, &to(&target), false);
            assert!(result.unwrap_err().message.contains("not valid base64"));
            assert!(err.is_empty());
            assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
        }

        #[test]
        fn an_existing_file_needs_force_and_is_then_replaced() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("out");
            std::fs::write(&target, b"old").unwrap();
            let (result, _, err) = go(variable("new", false), &to(&target), false);
            let failure = result.unwrap_err();
            assert!(failure.message.contains("already exists"));
            assert!(failure.message.contains("--force"));
            assert!(err.is_empty());
            assert!(std::fs::read(&target).unwrap() == b"old");
            let forced = GetArgs {
                force: true,
                ..to(&target)
            };
            let (result, _, _) = go(variable("new", false), &forced, false);
            result.unwrap();
            assert!(std::fs::read(&target).unwrap() == b"new");
        }
    }

    proptest! {
        #[test]
        fn any_value_comes_out_unchanged(value in ".{0,200}") {
            let (result, bytes, _) = go(variable(&value, true), &args(), false);
            result.unwrap();
            prop_assert!(bytes == value.as_bytes());
        }

        #[test]
        fn any_file_comes_out_byte_for_byte(bytes in prop::collection::vec(any::<u8>(), 1..300)) {
            use base64ct::{Base64, Encoding};
            let stored = Base64::encode_string(&bytes);
            let v = with_format(&stored, true, Wire::File as i32, Some("f.bin"));
            let (result, out, _) = go(v, &args(), false);
            result.unwrap();
            prop_assert!(out == bytes);
        }
    }
}
