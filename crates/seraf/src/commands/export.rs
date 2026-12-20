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
//! File variables (ADR 0026) are left out of both formats, with one line on standard error
//! that names them and the next step; naming one with `--only` is a usage error (exit 64).
//! A value of a format this build does not know is an error (exit 5): it cannot be told how to
//! be written.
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
use crate::value::ValueKind;

/// Fetches the variables and writes them.
///
/// # Errors
///
/// Usage errors, every error of connecting and asking, C19, C20, C50, C51, C36, C59 for a
/// format this build does not know and C69 for file variables named with `--only`.
pub async fn run(ctx: &mut Ctx<'_>, args: &ExportArgs) -> Result<(), Failure> {
    let selection = Selection::parse(&args.only, args.prefix.as_deref())?;
    // Before anything is fetched: a secured value is not even read for a terminal.
    if args.include_secured && ctx.out.is_terminal() {
        return Err(messages::export_secured_to_terminal());
    }
    let prepared = prepare(ctx, args.auth.auth)?;
    let context = prepared.context()?;
    let (session, _) = prepared.connect(ctx.options).await?;
    let fetched = fetch(&session, &context, &selection, args.include_secured).await?;
    // A secured file named with `--only` is not fetched without `--include-secured`, but it is
    // still a file that was named: it gets the same refusal. The names come from the listing,
    // which holds no values and never lists a withheld name.
    let hidden = if selection.names_given() && !args.include_secured {
        let unseen: Vec<&String> = selection
            .names()
            .iter()
            .filter(|n| !fetched.iter().any(|f| &f.source == *n))
            .collect();
        if unseen.is_empty() {
            Vec::new()
        } else {
            let list = session.list_names(&context).await?;
            list.infos
                .iter()
                .filter(|i| i.secured && unseen.contains(&&i.name))
                .filter(|i| ValueKind::from_wire(i.format) == ValueKind::File)
                .map(|i| i.name.clone())
                .collect()
        }
    } else {
        Vec::new()
    };
    let (kept, files) = split_files(fetched, selection.names_given(), &hidden)?;
    if !files.is_empty() {
        // A notice that cannot be printed is not worth failing for.
        let _ = writeln!(
            ctx.err,
            "seraf: {}",
            messages::export_left_out_files(&files)
        );
    }
    emit(&kept, args.format, ctx.out)
}

/// Takes the File values out of `fetched`. Returns the rest and the names (without prefix) of
/// the files that were left out; their values are wiped when dropped.
///
/// # Errors
///
/// C59 for a format this build does not know, and, if `named` (the names came from `--only`),
/// C69 for a file, which includes the secured files in `hidden` that were named but not fetched.
pub fn split_files(
    fetched: Vec<Fetched>,
    named: bool,
    hidden: &[String],
) -> Result<(Vec<Fetched>, Vec<String>), Failure> {
    let unknown = fetched.iter().find_map(|v| match v.format {
        ValueKind::Unknown(number) => Some((v.source.as_str(), number)),
        _ => None,
    });
    if let Some((name, number)) = unknown {
        return Err(messages::unknown_format(name, number));
    }
    let (files, kept): (Vec<Fetched>, Vec<Fetched>) = fetched
        .into_iter()
        .partition(|v| v.format == ValueKind::File);
    let left_out: Vec<String> = files.iter().map(|f| f.source.clone()).collect();
    if named && (!left_out.is_empty() || !hidden.is_empty()) {
        let mut all: Vec<String> = left_out.iter().chain(hidden).cloned().collect();
        all.sort();
        all.dedup();
        return Err(messages::export_only_names_files(&all));
    }
    Ok((kept, left_out))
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
            format: ValueKind::Text,
            source: name.to_owned(),
            file_name: None,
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

    fn of_kind(name: &str, value: &str, secured: bool, format: ValueKind) -> Fetched {
        Fetched {
            format,
            ..fetched(name, value, secured)
        }
    }

    fn mixed() -> Vec<Fetched> {
        vec![
            of_kind("A_TEXT", "t", false, ValueKind::Text),
            of_kind("B_KEYSTORE", "AAECA/8=", true, ValueKind::File),
            of_kind("C_MULTI", "l1\nl2\n", false, ValueKind::Multiline),
            of_kind("D_CERT", "AAECA/8=", false, ValueKind::File),
        ]
    }

    #[test]
    fn file_values_are_left_out_of_both_formats_and_named_in_one_notice() {
        let (kept, files) = split_files(mixed(), false, &[]).unwrap();
        assert!(files == ["B_KEYSTORE", "D_CERT"]);
        assert!(
            kept.iter()
                .map(|v| v.name.as_str())
                .eq(["A_TEXT", "C_MULTI"])
        );
        let shell = render_shell(&kept).unwrap();
        let json = render_json(&kept);
        for text in [shell.as_str(), json.as_str()] {
            assert!(!text.contains("KEYSTORE") && !text.contains("D_CERT"));
            assert!(!text.contains("AAECA"), "a file's content was exported");
        }
        assert!(*shell == "export A_TEXT='t'\nexport C_MULTI='l1\nl2\n'\n");
        assert!(*json == "{\"A_TEXT\":\"t\",\"C_MULTI\":\"l1\\nl2\\n\"}\n");
        let notice = messages::export_left_out_files(&files);
        assert!(notice.contains("`B_KEYSTORE`, `D_CERT`"));
        assert!(notice.contains("export writes no files"));
        assert!(notice.contains("`seraf get NAME --to-file PATH`"));
        assert!(notice.contains("`seraf run`"));
        assert!(!notice.contains("AAECA"));
    }

    #[test]
    fn a_secured_file_does_not_make_the_rest_a_terminal_refusal() {
        // The file is gone before the terminal check: only plain values are left.
        let (kept, _) = split_files(mixed(), false, &[]).unwrap();
        let mut out = Memory::new(true);
        emit(&kept, ExportFormat::Shell, &mut out).unwrap();
        assert!(!out.bytes.is_empty());
    }

    #[test]
    fn naming_a_file_with_only_is_a_usage_error_with_the_same_advice() {
        let Err(err) = split_files(mixed(), true, &[]) else {
            panic!("a named file must stop the export");
        };
        assert!(err.code == exit::USAGE);
        assert!(err.message.contains("`B_KEYSTORE`, `D_CERT`"));
        assert!(err.message.contains("`seraf get NAME --to-file PATH`"));
        assert!(err.message.contains("`seraf run`"));
        assert!(!err.message.contains("AAECA"));
        // A secured file that was named but not fetched counts too.
        let Err(err) = split_files(Vec::new(), true, &["Z_HIDDEN".to_owned()]) else {
            panic!("a named hidden file must stop the export");
        };
        assert!(err.code == exit::USAGE && err.message.contains("`Z_HIDDEN`"));
        // Not named: nothing to refuse.
        assert!(split_files(Vec::new(), false, &["Z_HIDDEN".to_owned()]).is_ok());
        // Without a file, naming is fine.
        let only_text = vec![of_kind("A", "t", false, ValueKind::Text)];
        assert!(split_files(only_text, true, &[]).unwrap().1.is_empty());
    }

    #[test]
    fn an_unspecified_format_from_an_old_server_is_text_and_is_exported() {
        // `fetch` maps the wire number: unspecified is Text, so nothing is left out.
        let kind = ValueKind::from_wire(0);
        let (kept, files) =
            split_files(vec![of_kind("A", "AAECA/8=", false, kind)], false, &[]).unwrap();
        assert!(files.is_empty() && kept.len() == 1);
    }

    #[test]
    fn an_unknown_format_stops_the_export_with_exit_5() {
        let unknown = vec![
            of_kind("A", "t", false, ValueKind::Text),
            of_kind("B", "x", false, ValueKind::from_wire(9)),
        ];
        let Err(err) = split_files(unknown, false, &[]) else {
            panic!("an unknown format must stop the export");
        };
        assert!(err.code == exit::INCOMPATIBLE);
        assert!(err.message.contains("`B`") && err.message.contains("upgrade seraf"));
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
