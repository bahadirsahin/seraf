//! Safe display of claim values.

use std::fmt::Write as _;

/// Most characters of a claim value that [`sanitize_claim`] keeps.
pub const MAX_DISPLAY_CHARS: usize = 256;

/// Text appended when a value was cut. It starts with a backslash, so no value can end with it
/// by itself.
pub const CUT_MARK: &str = "\\[cut]";

/// Returns `value` in a form in which nothing is hidden: printable ASCII only.
///
/// Every other character, and the backslash, is written as a `\u{..}` escape (lower-case hex,
/// no padding). So control characters, invisible characters and letters that look like others
/// cannot make a value look like a different one. At most [`MAX_DISPLAY_CHARS`] characters are
/// kept; a longer value ends with [`CUT_MARK`]. A backslash in the output always comes from
/// here, never from the value.
///
/// For display only: never compare the result with anything. Matching uses the value itself.
///
/// This is not an escape for a format: a page still needs HTML escaping, and a log line needs
/// quotes or a field of its own, because `<`, quotes, spaces and `=` are kept.
#[must_use]
pub fn sanitize_claim(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    for c in chars.by_ref().take(MAX_DISPLAY_CHARS) {
        if matches!(c, ' '..='~') && c != '\\' {
            out.push(c);
        } else {
            // Writing to a String cannot fail.
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        }
    }
    if chars.next().is_some() {
        out.push_str(CUT_MARK);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(sanitize_claim("refs/heads/main"), "refs/heads/main");
        assert_eq!(sanitize_claim(""), "");
        let printable: String = (' '..='~').filter(|c| *c != '\\').collect();
        assert_eq!(sanitize_claim(&printable), printable);
    }

    #[test]
    fn everything_else_is_escaped() {
        let mut cases: Vec<char> = ('\u{0}'..='\u{1f}').collect();
        // DEL and C1 controls, backslash, soft hyphen, bidirectional controls, zero-width and
        // other invisible characters, separators, a variation selector, tag characters.
        cases.extend('\u{7f}'..='\u{a0}');
        cases.extend([
            '\\',
            '\u{ad}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2060}',
            '\u{2063}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0041}',
        ]);
        // A letter with an accent, a Cyrillic letter that looks like "a", and an emoji.
        cases.extend(['\u{e9}', '\u{430}', '\u{1f600}']);
        for c in cases {
            assert_eq!(
                sanitize_claim(&format!("a{c}b")),
                format!("a\\u{{{:x}}}b", u32::from(c))
            );
        }
    }

    #[test]
    fn escapes_are_unambiguous() {
        // A value that looks like an escape is itself escaped.
        assert_eq!(sanitize_claim("\\u{41}"), "\\u{5c}u{41}");
        assert_eq!(sanitize_claim("\u{202e}\\"), "\\u{202e}\\u{5c}");
    }

    #[test]
    fn a_value_cannot_imitate_the_cut_mark() {
        assert_eq!(sanitize_claim("main\\[cut]"), "main\\u{5c}[cut]");
    }

    #[test]
    fn caps_the_length() {
        let exact = "x".repeat(MAX_DISPLAY_CHARS);
        assert_eq!(sanitize_claim(&exact), exact);
        let over = "x".repeat(MAX_DISPLAY_CHARS + 1);
        assert_eq!(sanitize_claim(&over), format!("{exact}{CUT_MARK}"));
        // Characters, not bytes.
        let wide = "\u{e9}".repeat(MAX_DISPLAY_CHARS + 5);
        assert_eq!(
            sanitize_claim(&wide),
            format!("{}{CUT_MARK}", "\\u{e9}".repeat(MAX_DISPLAY_CHARS))
        );
        // Escapes count as one character each before the cut.
        let ctl = "\u{1}".repeat(MAX_DISPLAY_CHARS + 1);
        assert_eq!(
            sanitize_claim(&ctl),
            format!("{}{CUT_MARK}", "\\u{1}".repeat(MAX_DISPLAY_CHARS))
        );
    }
}
