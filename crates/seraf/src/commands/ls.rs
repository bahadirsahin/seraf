//! `seraf ls [--json]`: names, scopes, versions and the secured flag. It never fetches
//! values.
//!
//! The table has the columns NAME, SECURED, SCOPE, VERSION and UPDATED (UTC). With
//! `--json` the output is one array of objects with the keys `name`, `secured`, `scope`
//! (`global`, `repository` or `environment`), `version` and `updated_at` (Unix seconds).

use std::fmt::Write as _;

use seraf_core::format_utc;
use seraf_proto::v1::{Scope, VariableInfo};

use super::{Ctx, prepare};
use crate::cli::LsArgs;
use crate::exit::Failure;
use crate::messages::{self, clean};

/// Asks for the names and prints them.
///
/// # Errors
///
/// No repository, every error of connecting and asking, and a failed write.
pub async fn run(ctx: &mut Ctx<'_>, args: &LsArgs) -> Result<(), Failure> {
    let prepared = prepare(ctx)?;
    let context = prepared.context()?;
    let session = prepared.connect(&ctx.options.retry).await?;
    let mut infos = session.list_names(&context).await?;
    infos.sort_by(|a, b| a.name.cmp(&b.name));
    let text = if args.json {
        render_json(&infos)
    } else {
        render_table(&infos)
    };
    ctx.out
        .write_all(text.as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))
}

/// The scope as the word `ls` prints.
#[must_use]
pub fn scope_word(scope: i32) -> &'static str {
    match Scope::try_from(scope) {
        Ok(Scope::Global) => "global",
        Ok(Scope::Repository) => "repository",
        Ok(Scope::Environment) => "environment",
        _ => "unknown",
    }
}

/// The table, with a header line, columns padded to the widest cell, one row a variable.
#[must_use]
pub fn render_table(infos: &[VariableInfo]) -> String {
    let rows: Vec<[String; 5]> = infos
        .iter()
        .map(|i| {
            [
                // Names come from the server: show them safely.
                clean(&i.name, 128),
                if i.secured { "yes" } else { "no" }.to_owned(),
                scope_word(i.scope).to_owned(),
                i.version.to_string(),
                format_utc(i.updated_at),
            ]
        })
        .collect();
    let header = ["NAME", "SECURED", "SCOPE", "VERSION", "UPDATED (UTC)"];
    let mut widths = header.map(str::len);
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    let mut line = |cells: [&str; 5]| {
        let mut text = String::new();
        for (i, (cell, w)) in cells.iter().zip(widths).enumerate() {
            if i + 1 == cells.len() {
                text.push_str(cell);
            } else {
                let _ = write!(text, "{cell:<w$}  ");
            }
        }
        out.push_str(text.trim_end());
        out.push('\n');
    };
    line(header);
    for row in &rows {
        line([&row[0], &row[1], &row[2], &row[3], &row[4]]);
    }
    out
}

/// `s` as a JSON string with quotes: `"` and `\` escaped, control characters as `\n`,
/// `\r`, `\t`, `\b`, `\f` or `\u00XX`, everything else raw UTF-8.
#[must_use]
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The JSON array, one object a line.
#[must_use]
pub fn render_json(infos: &[VariableInfo]) -> String {
    if infos.is_empty() {
        return "[]\n".to_owned();
    }
    let items: Vec<String> = infos
        .iter()
        .map(|i| {
            format!(
                "{{\"name\":{},\"secured\":{},\"scope\":{},\"version\":{},\"updated_at\":{}}}",
                json_string(&i.name),
                i.secured,
                json_string(scope_word(i.scope)),
                i.version,
                i.updated_at
            )
        })
        .collect();
    format!("[\n{}\n]\n", items.join(",\n"))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn info(
        name: &str,
        secured: bool,
        scope: Scope,
        version: u32,
        updated_at: i64,
    ) -> VariableInfo {
        VariableInfo {
            name: name.into(),
            secured,
            scope: scope as i32,
            version,
            updated_at,
        }
    }

    fn sample() -> Vec<VariableInfo> {
        vec![
            info("API_URL", false, Scope::Global, 1, 1_800_000_000),
            info("CRED_1", true, Scope::Environment, 12, 1_800_003_600),
            info("DB", false, Scope::Repository, 3, 0),
        ]
    }

    // Test 64.
    #[test]
    fn the_table() {
        let text = render_table(&sample());
        let expected = "\
NAME     SECURED  SCOPE        VERSION  UPDATED (UTC)
API_URL  no       global       1        2027-01-15 08:00
CRED_1   yes      environment  12       2027-01-15 09:00
DB       no       repository   3        1970-01-01 00:00
";
        assert!(text == expected, "the table does not match its fixture");
        // Empty: the header alone.
        assert!(render_table(&[]) == "NAME  SECURED  SCOPE  VERSION  UPDATED (UTC)\n");
    }

    #[test]
    fn the_json() {
        let text = render_json(&sample());
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let list = parsed.as_array().unwrap();
        assert!(list.len() == 3);
        assert!(list[1]["name"] == "CRED_1");
        assert!(list[1]["secured"] == true);
        assert!(list[1]["scope"] == "environment");
        assert!(list[1]["version"] == 12);
        assert!(list[1]["updated_at"] == 1_800_003_600_i64);
        assert!(list[0]["secured"] == false);
        assert!(render_json(&[]) == "[]\n");
        assert!(serde_json::from_str::<serde_json::Value>("[]\n").is_ok());
    }

    #[test]
    fn unknown_scopes_are_named_unknown() {
        assert!(scope_word(99) == "unknown");
        assert!(scope_word(Scope::Unspecified as i32) == "unknown");
    }

    #[test]
    fn names_from_the_server_cannot_break_the_table() {
        let text = render_table(&[info("A\u{1b}[2J\nB", false, Scope::Global, 1, 0)]);
        assert!(!text.contains('\u{1b}'));
        assert!(text.lines().count() == 2);
    }

    #[test]
    fn json_escaping_follows_the_rules() {
        assert!(json_string("a\"b\\c") == r#""a\"b\\c""#);
        assert!(json_string("\n\r\t\u{8}\u{c}") == r#""\n\r\t\b\f""#);
        assert!(
            json_string("\u{0}\u{1f}\u{7f}\u{85}\u{9f}")
                == "\"\\u0000\\u001f\\u007f\\u0085\\u009f\""
        );
        assert!(json_string("\u{a0}") == "\"\u{a0}\"");
        assert!(json_string("é✓😀") == "\"é✓😀\"");
        assert!(json_string("/") == "\"/\"");
    }

    proptest! {
        // JSON round trip against serde_json.
        #[test]
        fn json_strings_round_trip(s in ".{0,100}") {
            let back: String = serde_json::from_str(&json_string(&s)).unwrap();
            prop_assert!(back == s);
        }
    }
}
