//! Characters that change how a text is shown or hide parts of it.

/// Whether `c` is a format character (Unicode general category Cf, Unicode 16.0) or a line or
/// paragraph separator: the marks that reorder, join, hide or tag text without showing
/// anything of their own. Texts from outside write these as escapes. One list, so that the
/// store and the daemon cannot disagree about it. U+2065, which is reserved, is escaped too.
#[must_use]
pub fn is_hidden_mark(c: char) -> bool {
    matches!(c,
        '\u{00ad}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061c}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}'
        | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_characters_and_separators_are_marks_and_letters_are_not() {
        for c in [
            '\u{ad}',
            '\u{180e}',
            '\u{206a}',
            '\u{206f}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{e007f}',
            '\u{202e}',
            '\u{2029}',
            '\u{feff}',
        ] {
            assert!(is_hidden_mark(c), "{c:?}");
        }
        for c in ['a', ' ', '\u{ae}', '\u{e0000}', '\u{e0080}', '\u{fffc}'] {
            assert!(!is_hidden_mark(c), "{c:?}");
        }
    }
}
