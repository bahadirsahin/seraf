//! `seraf export [--format shell|json] [--include-secured] [--only A,B] [--prefix P]`:
//! variables on standard output, for `eval` or for a program that reads JSON.
//!
//! * `shell` prints one `export NAME='value'` line a variable, with every `'` in a value
//!   written as `'\''`, so that `eval` in a POSIX shell gives back exactly the value. It
//!   refuses the names `run` refuses (C19), and a value with a NUL byte (C50).
//! * `json` prints one object, name to value. Quotes and backslashes are escaped, control
//!   characters are written as `\n`, `\r`, `\t`, `\b`, `\f` or `\u00XX`, everything else
//!   is written as it is, in UTF-8.
//!
//! The output goes to standard output only: there is no option to write a file, and there
//! is no dotenv format, because a dotenv file is a file. Secured variables are left out
//! unless `--include-secured` is given, and are never written to a terminal (C51). Values
//! are built in one zeroizing buffer, which has its final size reserved first so that it
//! is never copied to a larger one.

use zeroize::Zeroizing;

use super::select::{Fetched, Selection, fetch, is_refused};
use super::{Ctx, prepare};
use crate::cli::{ExportArgs, ExportFormat};
use crate::exit::Failure;
use crate::messages;
use crate::output::Output;

/// Fetches the variables and writes them.
///
/// # Errors
///
/// Usage errors, every error of connecting and asking, C19, C20, C50, C51 and C36.
pub async fn run(ctx: &mut Ctx<'_>, args: &ExportArgs) -> Result<(), Failure> {
    let selection = Selection::parse(&args.only, args.prefix.as_deref())?;
    // Before anything is fetched: a secured value is not even read for a terminal.
    if args.include_secured && ctx.out.is_terminal() {
        return Err(messages::export_secured_to_terminal());
    }
    let prepared = prepare(ctx)?;
    let context = prepared.context()?;
    let session = prepared.connect(&ctx.options.retry).await?;
    let fetched = fetch(&session, &context, &selection, args.include_secured).await?;
    emit(&fetched, args.format, ctx.out)
}

/// Writes `variables` in `format` to `out`.
///
/// # Errors
///
/// C51 if a secured value would go to a terminal, C19 and C50 for the shell format, and
/// C36 if the write fails.
pub fn emit(
    variables: &[Fetched],
    format: ExportFormat,
    out: &mut dyn Output,
) -> Result<(), Failure> {
    if out.is_terminal() && variables.iter().any(|v| v.secured) {
        return Err(messages::export_secured_to_terminal());
    }
    let text = match format {
        ExportFormat::Shell => render_shell(variables)?,
        ExportFormat::Json => render_json(variables),
    };
    out.write_all(text.as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))
}

/// `export NAME='value'` lines.
///
/// # Errors
///
/// C19 for a name that `run` refuses, C50 for a value with a NUL byte.
pub fn render_shell(variables: &[Fetched]) -> Result<Zeroizing<String>, Failure> {
    for variable in variables {
        if is_refused(&variable.name) {
            return Err(messages::refused_name(&variable.name));
        }
        if variable.value.contains('\0') {
            return Err(messages::value_has_nul(&variable.name));
        }
    }
    // Each `'` becomes four bytes; everything else keeps its size.
    let size = variables
        .iter()
        .map(|v| "export ='\n".len() + v.name.len() + 4 * v.value.len() + 1)
        .sum();
    let mut out = Zeroizing::new(String::with_capacity(size));
    for variable in variables {
        out.push_str("export ");
        out.push_str(&variable.name);
        out.push_str("='");
        for c in variable.value.chars() {
            if c == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(c);
            }
        }
        out.push_str("'\n");
    }
    Ok(out)
}

/// One JSON object, then a newline.
#[must_use]
pub fn render_json(variables: &[Fetched]) -> Zeroizing<String> {
    // A byte becomes at most six: `\u00XX`.
    let size = variables
        .iter()
        .map(|v| 6 + v.name.len() + 6 * v.value.len())
        .sum::<usize>()
        + 3;
    let mut out = Zeroizing::new(String::with_capacity(size));
    out.push('{');
    for (i, variable) in variables.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_string(&mut out, &variable.name);
        out.push(':');
        push_json_string(&mut out, &variable.value);
    }
    out.push_str("}\n");
    out
}

fn push_json_string(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 => {
                let b = u8::try_from(u32::from(c)).unwrap_or_default();
                out.push_str("\\u00");
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 0xf)]));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    use proptest::prelude::*;

    use super::*;
    use crate::exit;
    use crate::output::Memory;

    fn fetched(name: &str, value: &str, secured: bool) -> Fetched {
        Fetched {
            name: name.to_owned(),
            value: Zeroizing::new(value.to_owned()),
            secured,
        }
    }

    /// Runs `script` the way a user would: `eval "$(cat)"` in `/bin/sh`, then prints the
    /// variables `names`, each followed by a NUL byte.
    fn eval_in_sh(script: &str, names: &[String]) -> Vec<Vec<u8>> {
        let mut program = String::from("eval \"$(cat)\"; printf '%s\\0'");
        for name in names {
            program.push_str(" \"$");
            program.push_str(name);
            program.push('"');
        }
        let mut child = Command::new("/bin/sh")
            .args(["-c", &program])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "the shell failed on the script");
        let mut parts: Vec<Vec<u8>> = output
            .stdout
            .split(|b| *b == 0)
            .map(<[u8]>::to_vec)
            .collect();
        // The text ends with a NUL, so the last piece is empty.
        assert!(parts.pop() == Some(Vec::new()));
        parts
    }

    // Test 77: the shell format.
    #[test]
    fn shell_lines_quote_the_awkward_values() {
        let text = render_shell(&[
            fetched("A", "plain", false),
            fetched("B", "it's", false),
            fetched("C", "", false),
            fetched("D", "$HOME `id` \"x\" \\ \n end", false),
        ])
        .unwrap();
        assert!(
            *text
                == "export A='plain'\nexport B='it'\\''s'\nexport C=''\nexport D='$HOME `id` \"x\" \\ \n end'\n"
        );
    }

    #[test]
    fn the_shell_format_refuses_what_run_refuses_and_nul() {
        for name in ["PATH", "LD_PRELOAD", "SERAF_REPO", "IFS", "PROMPT_COMMAND"] {
            let Err(err) = render_shell(&[fetched(name, "x", false)]) else {
                panic!("a refused name must stop the export");
            };
            assert!(err.code == exit::ERROR);
            assert!(err.message.contains("cannot be set by seraf"));
        }
        let Err(err) = render_shell(&[fetched("A", "a\0b", false)]) else {
            panic!("a NUL byte must stop the export");
        };
        assert!(err.message.contains("holds a NUL byte"));
        // JSON can hold both.
        assert!(*render_json(&[fetched("PATH", "a\0b", false)]) == "{\"PATH\":\"a\\u0000b\"}\n");
    }

    #[test]
    fn json_escapes_as_the_design_says() {
        let text = render_json(&[
            fetched(
                "A",
                "q\" b\\ n\n r\r t\t b\u{8} f\u{c} c\u{1} d\u{7f} é ✓",
                false,
            ),
            fetched("B", "", false),
        ]);
        assert!(
            *text
                == "{\"A\":\"q\\\" b\\\\ n\\n r\\r t\\t b\\b f\\f c\\u0001 d\u{7f} é ✓\",\"B\":\"\"}\n"
        );
        assert!(*render_json(&[]) == "{}\n");
    }

    #[test]
    fn a_secured_value_is_refused_on_a_terminal_and_nothing_is_written() {
        for format in [ExportFormat::Shell, ExportFormat::Json] {
            let mut out = Memory::new(true);
            let err = emit(
                &[
                    fetched("A", "plain", false),
                    fetched("B", "hunter2-fixture", true),
                ],
                format,
                &mut out,
            )
            .unwrap_err();
            assert!(err.code == exit::ERROR);
            assert!(
                err.message
                    .contains("would write secured values to a terminal")
            );
            assert!(!err.message.contains("hunter2-fixture"));
            assert!(out.bytes.is_empty(), "nothing is written when refusing");
            // To a pipe it is written.
            let mut out = Memory::new(false);
            emit(&[fetched("B", "x", true)], format, &mut out).unwrap();
            assert!(!out.bytes.is_empty());
        }
    }

    #[test]
    fn plain_values_may_go_to_a_terminal() {
        let mut out = Memory::new(true);
        emit(&[fetched("A", "x", false)], ExportFormat::Shell, &mut out).unwrap();
        assert!(out.bytes == b"export A='x'\n");
    }

    #[test]
    fn a_closed_pipe_is_c36() {
        struct Broken;
        impl Output for Broken {
            fn is_terminal(&self) -> bool {
                false
            }
            fn write_all(&mut self, _: &[u8]) -> std::io::Result<()> {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }
        }
        let err = emit(&[fetched("A", "x", false)], ExportFormat::Json, &mut Broken).unwrap_err();
        assert!(err.message.contains("cannot write to standard output"));
    }

    /// Characters that a shell treats specially, mixed with any others (but no NUL).
    fn nasty_char() -> impl Strategy<Value = char> {
        prop_oneof![
            Just('\''),
            Just('"'),
            Just('\\'),
            Just('$'),
            Just('`'),
            Just('\n'),
            Just('\r'),
            Just('\t'),
            Just(' '),
            Just('!'),
            Just(';'),
            Just('&'),
            Just('*'),
            Just('#'),
            Just('~'),
            Just('('),
            Just('{'),
            any::<char>().prop_filter("no NUL", |c| *c != '\0'),
        ]
    }

    fn nasty_value() -> impl Strategy<Value = String> {
        prop::collection::vec(nasty_char(), 0..40).prop_map(|c| c.into_iter().collect())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        // Test 77: what `eval` gives back is the value, for any value without a NUL.
        #[test]
        fn shell_output_round_trips_through_sh_eval(
            a in nasty_value(),
            b in nasty_value(),
        ) {
            let variables = [fetched("VAR_A", &a, false), fetched("VAR_B", &b, true)];
            let text = render_shell(&variables).unwrap();
            let got = eval_in_sh(&text, &["VAR_A".to_owned(), "VAR_B".to_owned()]);
            prop_assert!(got.len() == 2, "the shell printed the wrong number of values");
            prop_assert!(got[0] == a.as_bytes(), "the first value changed");
            prop_assert!(got[1] == b.as_bytes(), "the second value changed");
        }

        // Test 77: JSON against serde_json, for any value at all.
        #[test]
        fn json_output_round_trips_through_serde_json(
            values in prop::collection::btree_map("[A-Za-z_][A-Za-z0-9_]{0,12}", any::<String>(), 0..6),
        ) {
            let variables: Vec<Fetched> = values
                .iter()
                .map(|(n, v)| fetched(n, v, false))
                .collect();
            let text = render_json(&variables);
            let parsed: BTreeMap<String, String> = serde_json::from_str(&text)
                .map_err(|_| TestCaseError::fail("the output is not valid JSON"))?;
            prop_assert!(parsed == values, "the JSON round trip changed a value");
            // One object and a newline.
            prop_assert!(text.ends_with('\n') && text.starts_with('{'), "wrong frame");
        }
    }
}
