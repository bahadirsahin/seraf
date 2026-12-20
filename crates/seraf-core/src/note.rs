//! The note of a variable: optional, up to 500 characters, readable by every signed-in user and
//! never sent to a runner (ADR 0028).
//!
//! One implementation of the rules, used by the store, the admin UI handler and `serafd var note`.
//! The browser repeats the counting only to show a counter; the server decides. The expected
//! results of both are in `seraf-web/tests/ui/fixtures/note-checks.json`.
//!
//! A note is not a secret, but nothing here puts its text into an error or a `Debug` output.
//! Errors carry a length, or a code point and a line number. The rules are applied to new
//! notes only: a stored note is never checked again, so they can be tightened later.

use std::fmt::{self, Write as _};

use crate::value_format::is_hidden_char;

/// The longest note, in Unicode code points of the stored text.
pub const MAX_NOTE_CHARS: usize = 500;

/// Why a note is not accepted. The facts are all there is: the text of the note is never in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteError {
    /// More than [`MAX_NOTE_CHARS`] code points.
    TooLong {
        /// The number of code points of the stored text.
        chars: usize,
    },
    /// A control or hidden character, or a joiner, variation selector or tag character outside
    /// a valid emoji.
    Hidden {
        /// The character.
        ch: char,
        /// Its line, counted from 1, in the text as entered (after a leading byte order mark
        /// and CRLF were handled), so that it is the line the person sees.
        line: usize,
    },
}

impl NoteError {
    /// `U+200B`: a character as the messages name it.
    #[must_use]
    pub fn code_point(ch: char) -> String {
        format!("U+{:04X}", u32::from(ch))
    }
}

impl fmt::Display for NoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { .. } => write!(
                f,
                "the note is too long: use at most {MAX_NOTE_CHARS} characters"
            ),
            Self::Hidden { ch, line } => write!(
                f,
                "the note contains a hidden character ({}, line {line}): type that line again, then run the command again",
                Self::code_point(*ch)
            ),
        }
    }
}

impl std::error::Error for NoteError {}

/// A note that follows the rules, in the form it is stored: no leading byte order mark, LF
/// line breaks, no space, tab or line break at either end, and not empty.
#[derive(Clone, PartialEq, Eq)]
pub struct Note(String);

impl fmt::Debug for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Note(..)")
    }
}

impl Note {
    /// Applies the rules to a note as entered. `None` means no note: nothing is left once the
    /// text is normalized.
    ///
    /// The steps: remove one leading U+FEFF; turn CRLF and a lone CR into LF; remove spaces,
    /// tabs and LF (only these) at both ends; count code points. Refused are a control
    /// character other than LF and tab, a character of the hidden list for file names (so
    /// U+200C and U+200D too), U+FE0E, and U+200D, U+FE0F or a tag character outside a valid
    /// emoji sequence (UTS #51: a keycap, an element with U+FE0F or a skin tone, elements
    /// joined by U+200D, or one of the flags of England, Scotland and Wales). The length is
    /// checked first.
    ///
    /// # Errors
    ///
    /// [`NoteError::TooLong`] or [`NoteError::Hidden`].
    pub fn new(raw: &str) -> Result<Option<Self>, NoteError> {
        let text = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        let blank = |c: char| matches!(c, ' ' | '\t' | '\n');
        let kept = text.trim_matches(blank);
        let chars = kept.chars().count();
        if chars > MAX_NOTE_CHARS {
            return Err(NoteError::TooLong { chars });
        }
        // What trimming removed is blank and so never refused. The line is counted from the
        // start of the entered text, which is what the person sees.
        let skipped = &text[..text.len() - text.trim_start_matches(blank).len()];
        let mut line = 1 + skipped.matches('\n').count();
        let all: Vec<char> = kept.chars().collect();
        let mut at = 0;
        while let Some(rest) = all.get(at..).filter(|r| !r.is_empty()) {
            let (used, allowed) = unit(rest);
            if !allowed {
                return Err(NoteError::Hidden { ch: rest[0], line });
            }
            line += rest[..used].iter().filter(|c| **c == '\n').count();
            at += used;
        }
        Ok((!kept.is_empty()).then(|| Self(kept.to_owned())))
    }

    /// The stored text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The number of code points, as the limit counts them.
    #[must_use]
    pub fn chars(&self) -> usize {
        self.0.chars().count()
    }
}

/// A note read back from the store. The rules are not applied again, so it cannot be written
/// back: only a [`Note`], which comes from [`Note::new`], can be set.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredNote(String);

impl fmt::Debug for StoredNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredNote(..)")
    }
}

impl StoredNote {
    /// The text as stored.
    #[must_use]
    pub fn new(text: String) -> Self {
        Self(text)
    }

    /// The stored text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The number of code points, as the limit counts them.
    #[must_use]
    pub fn chars(&self) -> usize {
        self.0.chars().count()
    }

    /// The text made safe to print on a terminal: see [`escape_for_terminal`].
    #[must_use]
    pub fn for_terminal(&self) -> String {
        escape_for_terminal(&self.0)
    }
}

/// A stored note made safe to print on a terminal: LF, tab and the joiners of valid emoji stay;
/// every other character the rules refuse is written as `\u{200B}`.
#[must_use]
pub fn escape_for_terminal(stored: &str) -> String {
    let all: Vec<char> = stored.chars().collect();
    let mut out = String::with_capacity(stored.len());
    let mut at = 0;
    while let Some(rest) = all.get(at..).filter(|r| !r.is_empty()) {
        let (used, allowed) = unit(rest);
        if allowed {
            out.extend(&rest[..used]);
        } else {
            let _ = write!(out, "\\u{{{:04X}}}", u32::from(rest[0]));
        }
        at += used;
    }
    out
}

const ZWJ: char = '\u{200D}';
const VS16: char = '\u{FE0F}';
const VS15: char = '\u{FE0E}';
const KEYCAP: char = '\u{20E3}';
const BLACK_FLAG: char = '\u{1F3F4}';
const CANCEL_TAG: char = '\u{E007F}';
/// The tag letters of the subdivision flags of England, Scotland and Wales. Any other tag
/// character is refused, because tags can carry hidden text.
const FLAG_TAGS: [&str; 3] = ["gbeng", "gbsct", "gbwls"];

/// The first unit of `rest`, which is not empty: how many characters it takes, and whether
/// they are allowed. A refused character is a unit of one.
fn unit(rest: &[char]) -> (usize, bool) {
    let first = rest[0];
    if matches!(first, '0'..='9' | '#' | '*') {
        // A keycap is the base, U+FE0F and U+20E3; without them it is an ordinary character.
        let keycap = rest.get(1) == Some(&VS16) && rest.get(2) == Some(&KEYCAP);
        return (if keycap { 3 } else { 1 }, true);
    }
    if first == BLACK_FLAG
        && let Some(tags) = flag_tags(&rest[1..])
    {
        return (1 + tags, true);
    }
    if is_extended_pictographic(first) {
        // An element, then any number of (U+200D, element).
        let mut used = element_len(rest);
        while rest.get(used) == Some(&ZWJ)
            && rest
                .get(used + 1)
                .is_some_and(|c| is_extended_pictographic(*c))
        {
            used += 1 + element_len(&rest[used + 1..]);
        }
        return (used, true);
    }
    let refused = (first.is_control() && !matches!(first, '\n' | '\t'))
        || is_hidden_char(first)
        || matches!(first, ZWJ | VS16 | VS15);
    (1, !refused)
}

/// An `Extended_Pictographic` character with its optional U+FE0F or skin tone.
fn element_len(rest: &[char]) -> usize {
    match rest.get(1) {
        Some(&VS16 | '\u{1F3FB}'..='\u{1F3FF}') => 2,
        _ => 1,
    }
}

/// The length of the tag letters and the cancel tag after a black flag, if they spell one of
/// the three flags.
fn flag_tags(rest: &[char]) -> Option<usize> {
    FLAG_TAGS.iter().find_map(|letters| {
        let n = letters.len();
        let spelled = letters
            .chars()
            .zip(rest)
            .all(|(l, c)| u32::from(*c) == 0xE0000 + u32::from(l));
        (spelled && rest.get(n) == Some(&CANCEL_TAG)).then_some(n + 1)
    })
}

fn is_extended_pictographic(c: char) -> bool {
    let c = u32::from(c);
    EXTENDED_PICTOGRAPHIC
        .binary_search_by(|&(lo, hi)| {
            if hi < c {
                std::cmp::Ordering::Less
            } else if lo > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// The ranges of the Unicode property `Extended_Pictographic` (Unicode 17), sorted.
///
/// Made with Node, whose `u` flag knows the property: for every code point from 0 to 0x10FFFF
/// except the surrogates, test `/\p{Extended_Pictographic}/u` against `String.fromCodePoint(cp)`
/// and join the neighbours that match. Regenerate it the same way for a newer Unicode
/// (`process.versions.unicode` says which one Node has); do not edit it by hand.
const EXTENDED_PICTOGRAPHIC: [(u32, u32); 156] = [
    (0x00A9, 0x00A9),
    (0x00AE, 0x00AE),
    (0x203C, 0x203C),
    (0x2049, 0x2049),
    (0x2122, 0x2122),
    (0x2139, 0x2139),
    (0x2194, 0x2199),
    (0x21A9, 0x21AA),
    (0x231A, 0x231B),
    (0x2328, 0x2328),
    (0x23CF, 0x23CF),
    (0x23E9, 0x23F3),
    (0x23F8, 0x23FA),
    (0x24C2, 0x24C2),
    (0x25AA, 0x25AB),
    (0x25B6, 0x25B6),
    (0x25C0, 0x25C0),
    (0x25FB, 0x25FE),
    (0x2600, 0x2604),
    (0x260E, 0x260E),
    (0x2611, 0x2611),
    (0x2614, 0x2615),
    (0x2618, 0x2618),
    (0x261D, 0x261D),
    (0x2620, 0x2620),
    (0x2622, 0x2623),
    (0x2626, 0x2626),
    (0x262A, 0x262A),
    (0x262E, 0x262F),
    (0x2638, 0x263A),
    (0x2640, 0x2640),
    (0x2642, 0x2642),
    (0x2648, 0x2653),
    (0x265F, 0x2660),
    (0x2663, 0x2663),
    (0x2665, 0x2666),
    (0x2668, 0x2668),
    (0x267B, 0x267B),
    (0x267E, 0x267F),
    (0x2692, 0x2697),
    (0x2699, 0x2699),
    (0x269B, 0x269C),
    (0x26A0, 0x26A1),
    (0x26A7, 0x26A7),
    (0x26AA, 0x26AB),
    (0x26B0, 0x26B1),
    (0x26BD, 0x26BE),
    (0x26C4, 0x26C5),
    (0x26C8, 0x26C8),
    (0x26CE, 0x26CF),
    (0x26D1, 0x26D1),
    (0x26D3, 0x26D4),
    (0x26E9, 0x26EA),
    (0x26F0, 0x26F5),
    (0x26F7, 0x26FA),
    (0x26FD, 0x26FD),
    (0x2702, 0x2702),
    (0x2705, 0x2705),
    (0x2708, 0x270D),
    (0x270F, 0x270F),
    (0x2712, 0x2712),
    (0x2714, 0x2714),
    (0x2716, 0x2716),
    (0x271D, 0x271D),
    (0x2721, 0x2721),
    (0x2728, 0x2728),
    (0x2733, 0x2734),
    (0x2744, 0x2744),
    (0x2747, 0x2747),
    (0x274C, 0x274C),
    (0x274E, 0x274E),
    (0x2753, 0x2755),
    (0x2757, 0x2757),
    (0x2763, 0x2764),
    (0x2795, 0x2797),
    (0x27A1, 0x27A1),
    (0x27B0, 0x27B0),
    (0x27BF, 0x27BF),
    (0x2934, 0x2935),
    (0x2B05, 0x2B07),
    (0x2B1B, 0x2B1C),
    (0x2B50, 0x2B50),
    (0x2B55, 0x2B55),
    (0x3030, 0x3030),
    (0x303D, 0x303D),
    (0x3297, 0x3297),
    (0x3299, 0x3299),
    (0x1F004, 0x1F004),
    (0x1F02C, 0x1F02F),
    (0x1F094, 0x1F09F),
    (0x1F0AF, 0x1F0B0),
    (0x1F0C0, 0x1F0C0),
    (0x1F0CF, 0x1F0D0),
    (0x1F0F6, 0x1F0FF),
    (0x1F170, 0x1F171),
    (0x1F17E, 0x1F17F),
    (0x1F18E, 0x1F18E),
    (0x1F191, 0x1F19A),
    (0x1F1AE, 0x1F1E5),
    (0x1F201, 0x1F20F),
    (0x1F21A, 0x1F21A),
    (0x1F22F, 0x1F22F),
    (0x1F232, 0x1F23A),
    (0x1F23C, 0x1F23F),
    (0x1F249, 0x1F25F),
    (0x1F266, 0x1F321),
    (0x1F324, 0x1F393),
    (0x1F396, 0x1F397),
    (0x1F399, 0x1F39B),
    (0x1F39E, 0x1F3F0),
    (0x1F3F3, 0x1F3F5),
    (0x1F3F7, 0x1F3FA),
    (0x1F400, 0x1F4FD),
    (0x1F4FF, 0x1F53D),
    (0x1F549, 0x1F54E),
    (0x1F550, 0x1F567),
    (0x1F56F, 0x1F570),
    (0x1F573, 0x1F57A),
    (0x1F587, 0x1F587),
    (0x1F58A, 0x1F58D),
    (0x1F590, 0x1F590),
    (0x1F595, 0x1F596),
    (0x1F5A4, 0x1F5A5),
    (0x1F5A8, 0x1F5A8),
    (0x1F5B1, 0x1F5B2),
    (0x1F5BC, 0x1F5BC),
    (0x1F5C2, 0x1F5C4),
    (0x1F5D1, 0x1F5D3),
    (0x1F5DC, 0x1F5DE),
    (0x1F5E1, 0x1F5E1),
    (0x1F5E3, 0x1F5E3),
    (0x1F5E8, 0x1F5E8),
    (0x1F5EF, 0x1F5EF),
    (0x1F5F3, 0x1F5F3),
    (0x1F5FA, 0x1F64F),
    (0x1F680, 0x1F6C5),
    (0x1F6CB, 0x1F6D2),
    (0x1F6D5, 0x1F6E5),
    (0x1F6E9, 0x1F6E9),
    (0x1F6EB, 0x1F6F0),
    (0x1F6F3, 0x1F6FF),
    (0x1F7DA, 0x1F7FF),
    (0x1F80C, 0x1F80F),
    (0x1F848, 0x1F84F),
    (0x1F85A, 0x1F85F),
    (0x1F888, 0x1F88F),
    (0x1F8AE, 0x1F8AF),
    (0x1F8BC, 0x1F8BF),
    (0x1F8C2, 0x1F8CF),
    (0x1F8D9, 0x1F8FF),
    (0x1F90C, 0x1F93A),
    (0x1F93C, 0x1F945),
    (0x1F947, 0x1F9FF),
    (0x1FA58, 0x1FA5F),
    (0x1FA6E, 0x1FAFF),
    (0x1FC00, 0x1FFFD),
];

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_sorted_and_has_no_overlap() {
        for pair in EXTENDED_PICTOGRAPHIC.windows(2) {
            assert!(pair[0].1 < pair[1].0, "{pair:?}");
        }
        assert!(EXTENDED_PICTOGRAPHIC.iter().all(|(lo, hi)| lo <= hi));
    }

    #[test]
    fn the_table_knows_a_few_characters() {
        for c in ['\u{A9}', '\u{26A0}', '\u{1F600}', '\u{1F4BB}', '\u{1F3F4}'] {
            assert!(is_extended_pictographic(c), "{c:?}");
        }
        for c in ['a', '5', '\u{15F}', '\u{1F3FB}', '\u{1F1E6}', '\u{200D}'] {
            assert!(!is_extended_pictographic(c), "{c:?}");
        }
    }

    #[test]
    fn errors_name_facts_and_never_the_text() {
        let long = NoteError::TooLong { chars: 501 }.to_string();
        assert!(long.contains("use at most 500 characters"), "{long}");
        let hidden = NoteError::Hidden {
            ch: '\u{200B}',
            line: 2,
        }
        .to_string();
        assert!(hidden.contains("(U+200B, line 2)"), "{hidden}");
        let note = Note::new("marker text").unwrap().unwrap();
        assert!(!format!("{note:?}").contains("marker"));
    }

    #[test]
    fn a_stored_note_keeps_its_text_but_is_not_a_note_and_never_shows_it() {
        let stored = StoredNote::new("marker \u{202E}\u{200B} \u{15F}".into());
        assert_eq!(stored.as_str(), "marker \u{202E}\u{200B} \u{15F}");
        assert_eq!(stored.chars(), 11);
        assert_eq!(stored.for_terminal(), "marker \\u{202E}\\u{200B} \u{15F}");
        assert_eq!(format!("{stored:?}"), "StoredNote(..)");
        // Text the rules refuse is a stored note all the same: only `Note::new` makes a `Note`.
        assert!(Note::new(stored.as_str()).is_err());
    }

    #[test]
    fn the_terminal_form_escapes_what_is_refused_and_keeps_emoji() {
        let text = "a\tb\nc\u{1b}[31m \u{202E} \u{200B} \u{1F468}\u{200D}\u{1F4BB} \u{26A0}\u{FE0F} \u{FE0E}";
        assert_eq!(
            escape_for_terminal(text),
            "a\tb\nc\\u{001B}[31m \\u{202E} \\u{200B} \u{1F468}\u{200D}\u{1F4BB} \u{26A0}\u{FE0F} \\u{FE0E}"
        );
        assert_eq!(escape_for_terminal("\u{85}\u{0}x"), "\\u{0085}\\u{0000}x");
        // A joiner outside an emoji is escaped even after text that has valid ones.
        assert_eq!(escape_for_terminal("a\u{200D}"), "a\\u{200D}");
        // Stored text that the rules would refuse is still printed safely.
        assert_eq!(escape_for_terminal("\r"), "\\u{000D}");
    }

    /// The cases of `note-checks.json`, which the browser test reads too.
    #[test]
    fn the_shared_fixture_agrees() {
        let text = include_str!("../../seraf-web/tests/ui/fixtures/note-checks.json");
        let doc: serde_json::Value = serde_json::from_str(text).unwrap();
        let cases = doc["cases"].as_array().unwrap();
        assert!(cases.len() > 60, "{}", cases.len());
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let got = Note::new(case["text"].as_str().unwrap());
            match case["result"].as_str().unwrap() {
                "ok" => {
                    let note = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                    assert_eq!(
                        note.as_ref().map_or("", Note::as_str),
                        case["stored"].as_str().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        note.as_ref().map_or(0, Note::chars),
                        usize::try_from(case["chars"].as_u64().unwrap()).unwrap(),
                        "{name}"
                    );
                }
                "too-long" => assert_eq!(
                    got.unwrap_err(),
                    NoteError::TooLong {
                        chars: usize::try_from(case["chars"].as_u64().unwrap()).unwrap()
                    },
                    "{name}"
                ),
                "hidden" => {
                    let err = got.unwrap_err();
                    let NoteError::Hidden { ch, line } = err else {
                        panic!("{name}: {err:?}")
                    };
                    assert_eq!(
                        NoteError::code_point(ch),
                        case["char"].as_str().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        line,
                        usize::try_from(case["line"].as_u64().unwrap()).unwrap(),
                        "{name}"
                    );
                }
                other => panic!("{name}: unknown result {other}"),
            }
        }
    }
}
