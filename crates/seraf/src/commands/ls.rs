//! `seraf ls [--json] [--expiring [--within DAYS]]`: names, scopes, versions, the secured
//! flag, the format and the expiry. It never fetches values.
//!
//! The table has the columns NAME, SECURED, FORMAT, SCOPE, VERSION, UPDATED (UTC) and EXPIRES
//! (UTC) (`-` for none). FORMAT is `text`, `multiline` or `file`; a server that predates formats
//! sends none, which is `text`, and a format number this build does not know is `unknown`.
//! With `--json` the output is one array of objects with the keys `name`, `secured`, `format`,
//! `scope` (`global`, `repository` or `environment`), `version`, `updated_at` and `expires_at`
//! (Unix seconds, or `null`).
//!
//! `--expiring` keeps the variables that expire within `--within` days (default 30), soonest
//! first. The server lists only variables it still serves, so none of them has expired
//! (ADR 0024).

use std::fmt::Write as _;

use seraf_core::format_utc;
use seraf_proto::v1::{Scope, VariableInfo};

use super::{Ctx, prepare};
use crate::cli::LsArgs;
use crate::client::NameList;
use crate::exit::Failure;
use crate::messages::{self, clean};
use crate::value::ValueKind;

/// Asks for the names and prints them.
///
/// # Errors
///
/// No repository, every error of connecting and asking, and a failed write.
pub async fn run(ctx: &mut Ctx<'_>, args: &LsArgs) -> Result<(), Failure> {
    let prepared = prepare(ctx, args.auth.auth)?;
    let context = prepared.context()?;
    let (session, _) = prepared.connect(ctx.options).await?;
    let list = session.list_names(&context).await?;
    let infos = if args.expiring {
        let now = i64::try_from(ctx.options.now().as_secs()).unwrap_or(i64::MAX);
        expiring_of(list, now, args.within.unwrap_or(DEFAULT_WITHIN_DAYS))?
    } else {
        let mut infos = list.infos;
        infos.sort_by(|a, b| a.name.cmp(&b.name));
        infos
    };
    let text = if args.json {
        render_json(&infos)
    } else {
        render_table(&infos)
    };
    ctx.out
        .write_all(text.as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))
}

/// The window of `--expiring` when `--within` is not given.
pub const DEFAULT_WITHIN_DAYS: u32 = 30;

/// `--expiring`: the list narrowed to the window.
///
/// # Errors
///
/// A server that does not report expiry (exit 5): its rows carry no expiry, which must not be
/// read as "nothing expires".
pub fn expiring_of(list: NameList, now: i64, days: u32) -> Result<Vec<VariableInfo>, Failure> {
    if !list.reports_expiry {
        return Err(messages::server_reports_no_expiry());
    }
    Ok(expiring(list.infos, now, days))
}

/// The variables that expire at most `days` days after `now`, soonest first (ties by name).
#[must_use]
pub fn expiring(infos: Vec<VariableInfo>, now: i64, days: u32) -> Vec<VariableInfo> {
    let limit = now.saturating_add(i64::from(days) * 86_400);
    let mut kept: Vec<VariableInfo> = infos
        .into_iter()
        .filter(|i| i.expires_at.is_some_and(|at| at <= limit))
        .collect();
    kept.sort_by(|a, b| {
        a.expires_at
            .cmp(&b.expires_at)
            .then_with(|| a.name.cmp(&b.name))
    });
    kept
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

/// The format as the word `ls` prints.
#[must_use]
pub fn format_word(format: i32) -> &'static str {
    ValueKind::from_wire(format).word()
}

/// The table, with a header line, columns padded to the widest cell, one row a variable.
#[must_use]
pub fn render_table(infos: &[VariableInfo]) -> String {
    let rows: Vec<[String; 7]> = infos
        .iter()
        .map(|i| {
            [
                // Names come from the server: show them safely.
                clean(&i.name, 128),
                if i.secured { "yes" } else { "no" }.to_owned(),
                format_word(i.format).to_owned(),
                scope_word(i.scope).to_owned(),
                i.version.to_string(),
                format_utc(i.updated_at),
                i.expires_at.map_or_else(|| "-".to_owned(), format_utc),
            ]
        })
        .collect();
    let header = [
        "NAME",
        "SECURED",
        "FORMAT",
        "SCOPE",
        "VERSION",
        "UPDATED (UTC)",
        "EXPIRES (UTC)",
    ];
    let mut widths = header.map(str::len);
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    let mut line = |cells: [&str; 7]| {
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
        line([
            &row[0], &row[1], &row[2], &row[3], &row[4], &row[5], &row[6],
        ]);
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
                "{{\"name\":{},\"secured\":{},\"format\":{},\"scope\":{},\"version\":{},\"updated_at\":{},\"expires_at\":{}}}",
                json_string(&i.name),
                i.secured,
                json_string(format_word(i.format)),
                json_string(scope_word(i.scope)),
                i.version,
                i.updated_at,
                i.expires_at
                    .map_or_else(|| "null".to_owned(), |at| at.to_string())
            )
        })
        .collect();
    format!("[\n{}\n]\n", items.join(",\n"))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use seraf_proto::v1::ValueFormat;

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
            expires_at: None,
            format: seraf_proto::v1::ValueFormat::Text as i32,
        }
    }

    fn formatted(mut i: VariableInfo, format: i32) -> VariableInfo {
        i.format = format;
        i
    }

    fn expires(mut i: VariableInfo, at: i64) -> VariableInfo {
        i.expires_at = Some(at);
        i
    }

    fn sample() -> Vec<VariableInfo> {
        vec![
            // An old server sends no format: Text.
            formatted(
                info("API_URL", false, Scope::Global, 1, 1_800_000_000),
                ValueFormat::Unspecified as i32,
            ),
            expires(
                formatted(
                    info("CRED_1", true, Scope::Environment, 12, 1_800_003_600),
                    ValueFormat::Multiline as i32,
                ),
                1_802_592_000,
            ),
            formatted(
                info("DB", false, Scope::Repository, 3, 0),
                ValueFormat::File as i32,
            ),
        ]
    }

    // Test 64.
    #[test]
    fn the_table() {
        let text = render_table(&sample());
        let expected = "\
NAME     SECURED  FORMAT     SCOPE        VERSION  UPDATED (UTC)     EXPIRES (UTC)
API_URL  no       text       global       1        2027-01-15 08:00  -
CRED_1   yes      multiline  environment  12       2027-01-15 09:00  2027-02-14 08:00
DB       no       file       repository   3        1970-01-01 00:00  -
";
        assert!(text == expected, "the table does not match its fixture");
        // Empty: the header alone.
        assert!(
            render_table(&[])
                == "NAME  SECURED  FORMAT  SCOPE  VERSION  UPDATED (UTC)  EXPIRES (UTC)\n"
        );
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
        assert!(list[0]["format"] == "text");
        assert!(list[1]["format"] == "multiline");
        assert!(list[2]["format"] == "file");
        assert!(list[1]["expires_at"] == 1_802_592_000_i64);
        assert!(list[0]["expires_at"].is_null() && list[2]["expires_at"].is_null());
        assert!(render_json(&[]) == "[]\n");
        assert!(serde_json::from_str::<serde_json::Value>("[]\n").is_ok());
    }

    #[test]
    fn expiring_keeps_the_window_soonest_first() {
        let now = 1_000_000;
        let day = 86_400;
        let infos = vec![
            info("NO_EXPIRY", false, Scope::Global, 1, 0),
            expires(info("LATER", false, Scope::Global, 1, 0), now + 31 * day),
            expires(info("B_SAME", false, Scope::Global, 1, 0), now + 5 * day),
            expires(info("A_SAME", false, Scope::Global, 1, 0), now + 5 * day),
            expires(info("EDGE", false, Scope::Global, 1, 0), now + 30 * day),
            expires(info("SOON", true, Scope::Global, 1, 0), now + day),
        ];
        let names = |v: &[VariableInfo]| v.iter().map(|i| i.name.clone()).collect::<Vec<_>>();
        let kept = expiring(infos.clone(), now, 30);
        assert!(names(&kept) == ["SOON", "A_SAME", "B_SAME", "EDGE"]);
        assert!(names(&expiring(infos.clone(), now, 1)) == ["SOON"]);
        assert!(names(&expiring(infos.clone(), now, 365)).len() == 5);
        assert!(expiring(vec![info("X", false, Scope::Global, 1, 0)], now, 365).is_empty());
    }

    #[test]
    fn a_server_that_does_not_report_expiry_fails_with_exit_5_and_the_upgrade() {
        let list = NameList {
            infos: vec![info("A", false, Scope::Global, 1, 0)],
            reports_expiry: false,
        };
        let failure = expiring_of(list, 0, 30).unwrap_err();
        assert!(failure.code == 5);
        assert!(failure.message.contains("upgrade serafd to 0.3.0 or later"));
        assert!(failure.message.contains("serafd var ls --expiring"));
        let list = NameList {
            infos: vec![],
            reports_expiry: true,
        };
        assert!(expiring_of(list, 0, 30).unwrap().is_empty());
    }

    #[test]
    fn an_unknown_format_number_from_a_newer_server_is_listed_as_unknown() {
        let infos = [formatted(info("A", false, Scope::Global, 1, 0), 42)];
        assert!(
            render_table(&infos)
                .lines()
                .nth(1)
                .unwrap()
                .contains("unknown")
        );
        let parsed: serde_json::Value = serde_json::from_str(&render_json(&infos)).unwrap();
        assert!(parsed[0]["format"] == "unknown");
        assert!(format_word(0) == "text" && format_word(1) == "text");
        assert!(format_word(2) == "multiline" && format_word(3) == "file");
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
