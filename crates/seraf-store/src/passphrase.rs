//! Unseal passphrases: normalization and validation.

use std::fmt;

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// A validated, NFC-normalized passphrase. Zeroized on drop; never printed.
pub struct Passphrase(Zeroizing<String>);

/// Why a passphrase was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PassphraseError {
    /// The passphrase is empty.
    #[error("the passphrase is empty: type a passphrase and try again")]
    Empty,
    /// The passphrase is not valid UTF-8.
    #[error("the passphrase is not valid UTF-8: type it again on a terminal set to UTF-8")]
    InvalidUtf8,
    /// The passphrase contains a control character.
    #[error(
        "the passphrase contains a control character: leave out tabs and escape keys and try again"
    )]
    ControlCharacter,
    /// The passphrase is longer than [`Passphrase::MAX_BYTES`].
    #[error("the passphrase is too long: use at most 1024 bytes and try again")]
    TooLong,
    /// A new passphrase is shorter than the minimum.
    #[error("the passphrase must be at least {min} characters: choose a longer one and try again")]
    TooShort {
        /// Minimum number of characters.
        min: usize,
    },
}

impl Passphrase {
    /// Maximum length in bytes (after normalization).
    pub const MAX_BYTES: usize = 1024;
    /// Minimum length in characters for a new passphrase.
    pub const MIN_NEW_CHARS: usize = 16;

    /// Validates and normalizes raw passphrase bytes.
    ///
    /// The bytes must be UTF-8. They are normalized to Unicode NFC so the same
    /// text typed on different systems gives the same key.
    ///
    /// # Errors
    ///
    /// Returns a [`PassphraseError`] if the input is empty, longer than
    /// [`Self::MAX_BYTES`], not UTF-8, or contains a control character.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, PassphraseError> {
        if raw.len() > Self::MAX_BYTES {
            return Err(PassphraseError::TooLong);
        }
        let text = std::str::from_utf8(raw).map_err(|_| PassphraseError::InvalidUtf8)?;
        if text.is_empty() {
            return Err(PassphraseError::Empty);
        }
        // NFC output is at most three times as long as the input in UTF-8, so the
        // buffer never reallocates and leaves no copies behind.
        let mut normalized = Zeroizing::new(String::with_capacity(raw.len().saturating_mul(3)));
        normalized.extend(text.nfc());
        if normalized.len() > Self::MAX_BYTES {
            return Err(PassphraseError::TooLong);
        }
        if normalized.is_empty() {
            return Err(PassphraseError::Empty);
        }
        if normalized.chars().any(char::is_control) {
            return Err(PassphraseError::ControlCharacter);
        }
        Ok(Self(normalized))
    }

    /// Checks the extra rules for a *new* passphrase (minimum length).
    ///
    /// # Errors
    ///
    /// Returns [`PassphraseError::TooShort`] if it has fewer than
    /// [`Self::MIN_NEW_CHARS`] characters.
    pub fn check_new(&self) -> Result<(), PassphraseError> {
        if self.0.chars().count() < Self::MIN_NEW_CHARS {
            return Err(PassphraseError::TooShort {
                min: Self::MIN_NEW_CHARS,
            });
        }
        Ok(())
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase([REDACTED])")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn nfd_and_nfc_normalize_to_the_same_bytes() {
        let nfd = "s\u{327}ifre parola uzun"; // s + combining cedilla
        let nfc = "\u{15f}ifre parola uzun"; // precomposed s-cedilla
        assert_ne!(nfd.as_bytes(), nfc.as_bytes());
        let a = Passphrase::from_bytes(nfd.as_bytes()).unwrap();
        let b = Passphrase::from_bytes(nfc.as_bytes()).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_eq!(a.as_bytes(), nfc.as_bytes());
    }

    #[test]
    fn rejects_control_characters() {
        for bad in ["a\tb", "a\u{7f}b", "a\u{85}b", "a\nb", "a\0b"] {
            assert_eq!(
                Passphrase::from_bytes(bad.as_bytes()).unwrap_err(),
                PassphraseError::ControlCharacter,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_empty_oversized_and_invalid_utf8() {
        assert_eq!(
            Passphrase::from_bytes(b"").unwrap_err(),
            PassphraseError::Empty
        );
        let max = vec![b'a'; Passphrase::MAX_BYTES];
        assert!(Passphrase::from_bytes(&max).is_ok());
        let over = vec![b'a'; Passphrase::MAX_BYTES + 1];
        assert_eq!(
            Passphrase::from_bytes(&over).unwrap_err(),
            PassphraseError::TooLong
        );
        assert_eq!(
            Passphrase::from_bytes(&[0xff, 0xfe, b'a']).unwrap_err(),
            PassphraseError::InvalidUtf8
        );
    }

    #[test]
    fn normalization_can_not_push_past_the_limit_unnoticed() {
        // U+0344 expands under NFC; 1024 bytes of it must still be bounded.
        let raw = "\u{344}".repeat(Passphrase::MAX_BYTES / 2);
        assert_eq!(raw.len(), Passphrase::MAX_BYTES);
        assert_eq!(
            Passphrase::from_bytes(raw.as_bytes()).unwrap_err(),
            PassphraseError::TooLong
        );
    }

    #[test]
    fn check_new_counts_characters_not_bytes() {
        let short = Passphrase::from_bytes("a".repeat(15).as_bytes()).unwrap();
        assert_eq!(
            short.check_new().unwrap_err(),
            PassphraseError::TooShort { min: 16 }
        );
        let exact = Passphrase::from_bytes("a".repeat(16).as_bytes()).unwrap();
        assert!(exact.check_new().is_ok());
        // 16 two-byte characters (32 bytes) pass; 8 of them (16 bytes) do not.
        let wide = Passphrase::from_bytes("\u{15f}".repeat(16).as_bytes()).unwrap();
        assert!(wide.check_new().is_ok());
        let narrow = Passphrase::from_bytes("\u{15f}".repeat(8).as_bytes()).unwrap();
        assert!(narrow.check_new().is_err());
    }

    #[test]
    fn debug_is_redacted() {
        let p = Passphrase::from_bytes(b"correct horse battery").unwrap();
        let shown = format!("{p:?}");
        assert!(!shown.contains("correct"));
        assert!(shown.contains("REDACTED"));
    }
}
