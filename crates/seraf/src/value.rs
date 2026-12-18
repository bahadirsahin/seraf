//! The format of a value as the server reports it, and the decoding of File values
//! (ADR 0026).
//!
//! A File value travels as its stored base64 text. The client decodes it strictly, into a
//! zeroizing buffer: canonical standard base64 with padding, no whitespace, at least one byte.
//! Anything else is an error that shows no content.

use base64ct::{Base64, Encoding};
use seraf_proto::v1::ValueFormat as Wire;
use zeroize::Zeroizing;

/// What a value is, as far as this build knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueKind {
    /// Tokens, URLs and flags. A server that predates formats sends `UNSPECIFIED`, which is
    /// Text: that is what such servers hold.
    Text,
    /// Text with line breaks.
    Multiline,
    /// A binary file, delivered as base64 text and decoded here.
    File,
    /// A format number from a newer server. Nothing is delivered for it.
    Unknown(i32),
}

impl ValueKind {
    /// The kind for the number in an answer.
    #[must_use]
    pub fn from_wire(number: i32) -> Self {
        match Wire::try_from(number) {
            Ok(Wire::Unspecified | Wire::Text) => Self::Text,
            Ok(Wire::Multiline) => Self::Multiline,
            Ok(Wire::File) => Self::File,
            Err(_) => Self::Unknown(number),
        }
    }

    /// The word `ls` and the notices use: `text`, `multiline`, `file` or `unknown`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Multiline => "multiline",
            Self::File => "file",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Decodes the stored base64 text of a File value.
///
/// `None` if it is not canonical padded standard base64, or decodes to nothing. Nothing about
/// the input is reported.
#[must_use]
pub fn decode_file(stored: &str) -> Option<Zeroizing<Vec<u8>>> {
    if stored.is_empty() || !stored.len().is_multiple_of(4) || !stored.is_ascii() {
        return None;
    }
    let mut buffer = Zeroizing::new(vec![0_u8; stored.len() / 4 * 3]);
    let len = Base64::decode(stored.as_bytes(), &mut buffer).ok()?.len();
    if len == 0 {
        return None;
    }
    buffer.truncate(len);
    Some(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_map_to_kinds_and_unspecified_is_text() {
        assert!(ValueKind::from_wire(0) == ValueKind::Text);
        assert!(ValueKind::from_wire(1) == ValueKind::Text);
        assert!(ValueKind::from_wire(2) == ValueKind::Multiline);
        assert!(ValueKind::from_wire(3) == ValueKind::File);
        assert!(ValueKind::from_wire(4) == ValueKind::Unknown(4));
        assert!(ValueKind::from_wire(-1) == ValueKind::Unknown(-1));
        assert!(ValueKind::Unknown(9).word() == "unknown");
        assert!(ValueKind::File.word() == "file" && ValueKind::Multiline.word() == "multiline");
    }

    #[test]
    fn canonical_base64_decodes_exactly() {
        assert!(*decode_file("AAECA/8=").unwrap() == [0, 1, 2, 3, 255]);
        assert!(*decode_file("YQ==").unwrap() == *b"a");
        assert!(*decode_file("YWI=").unwrap() == *b"ab");
        assert!(*decode_file("YWJj").unwrap() == *b"abc");
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            "",
            "====",
            "YQ=",
            "YQ",
            "YQ==\n",
            "YQ== ",
            " YQ==",
            "Y Q==",
            "YR==", // non-zero trailing bits: not canonical
            "YWJ=", // the same
            "YQ==YQ==",
            "-_-_", // URL-safe alphabet
            "YWJj\u{e9}",
            "A",
        ] {
            assert!(decode_file(bad).is_none(), "a malformed value was accepted");
        }
    }

    #[test]
    fn a_large_file_round_trips() {
        let bytes: Vec<u8> = (0..49_152_u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let text = Base64::encode_string(&bytes);
        assert!(*decode_file(&text).unwrap() == bytes);
    }
}
