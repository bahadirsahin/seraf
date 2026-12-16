//! The recovery key: generation, the written form (Crockford base32) and its checksum.
//!
//! See ADR 0016. The key is 32 random bytes. Its written form is 56 symbols
//! in 14 groups of four: the 32 key bytes followed by a 3-byte checksum.

use std::fmt;

use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::StoreError;
use crate::kdf::{blake2b_prf, derive_recovery_kek};

const KEY_LEN: usize = 32;
const CHECKSUM_LEN: usize = 3;
const PAYLOAD_LEN: usize = KEY_LEN + CHECKSUM_LEN;
const SYMBOLS: usize = 56;
const TEXT_LEN: usize = SYMBOLS + SYMBOLS / 4 - 1;
const TEXT_LABEL: &[u8] = b"seraf/recovery-text";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A recovery key. Zeroized on drop; never printed, cloned or displayed.
pub struct RecoveryKey {
    key: SecretBox<[u8; KEY_LEN]>,
    id: RecoveryKeyId,
}

/// The written form of a recovery key: 56 symbols in 14 groups of four.
///
/// Zeroized on drop. The buffer is sized up front and never reallocates.
pub struct RecoveryKeyText(Zeroizing<String>);

/// Short identifier of a recovery key: the first 4 bytes of its stored check
/// value. It reveals nothing about the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryKeyId([u8; 4]);

/// Why the written form of a recovery key was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryKeyError {
    /// Nothing was typed.
    #[error("the recovery key is empty: type the key from the sheet you saved")]
    Empty,
    /// The input is longer than [`RecoveryKey::MAX_INPUT`].
    #[error("the recovery key is too long: type only the 14 groups of 4 characters from the sheet")]
    TooLong,
    /// A character that is not part of the alphabet.
    #[error(
        "the recovery key has an invalid character in group {group}: check that group against the sheet and try again"
    )]
    InvalidCharacter {
        /// 1-based group number.
        group: usize,
    },
    /// Not exactly 56 symbols.
    #[error(
        "the recovery key has {found} characters; it needs 56 (14 groups of 4): check the sheet and try again"
    )]
    WrongLength {
        /// Number of symbols found.
        found: usize,
    },
    /// The checksum does not match: a typo.
    #[error(
        "the recovery key has a typo (its checksum does not match): check it against the sheet and try again"
    )]
    Checksum,
    /// The key could not be processed (cannot happen in practice).
    #[error(
        "the recovery key could not be processed: try again; if it keeps failing, restart serafd and check the host"
    )]
    Internal,
}

impl RecoveryKey {
    /// Number of symbols in the written form.
    pub const SYMBOLS: usize = SYMBOLS;
    /// Longest input accepted by [`Self::parse`], separators included.
    pub const MAX_INPUT: usize = 256;

    /// Generates a new key from the operating system's random number generator.
    ///
    /// # Errors
    ///
    /// [`StoreError::Random`] if the system cannot provide random bytes.
    pub fn generate() -> Result<Self, StoreError> {
        let mut result = Ok(());
        let key = SecretBox::init_with_mut(|k: &mut [u8; KEY_LEN]| {
            result = getrandom::fill(k).map_err(|_| StoreError::Random);
        });
        result?;
        Self::from_secret(key)
    }

    fn from_secret(key: SecretBox<[u8; KEY_LEN]>) -> Result<Self, StoreError> {
        let kek = derive_recovery_kek(key.expose_secret())?;
        let check = kek.check_value();
        let mut id = [0_u8; 4];
        id.copy_from_slice(&check[..4]);
        Ok(Self {
            key,
            id: RecoveryKeyId(id),
        })
    }

    /// Parses the written form.
    ///
    /// Accepts lower case, ignores hyphens and spaces, and reads `I` and `L`
    /// as `1` and `O` as `0`. The checksum is verified.
    ///
    /// # Errors
    ///
    /// A [`RecoveryKeyError`] describing what is wrong with the input.
    pub fn parse(input: &[u8]) -> Result<Self, RecoveryKeyError> {
        if input.len() > Self::MAX_INPUT {
            return Err(RecoveryKeyError::TooLong);
        }
        let mut values = Zeroizing::new([0_u8; SYMBOLS]);
        let mut count = 0_usize;
        for &byte in input {
            if byte == b'-' || byte == b' ' {
                continue;
            }
            let value = symbol_value(byte).ok_or(RecoveryKeyError::InvalidCharacter {
                group: count / 4 + 1,
            })?;
            if let Some(slot) = values.get_mut(count) {
                *slot = value;
            }
            count += 1;
        }
        if count == 0 {
            return Err(RecoveryKeyError::Empty);
        }
        if count != SYMBOLS {
            return Err(RecoveryKeyError::WrongLength { found: count });
        }

        let mut payload = Zeroizing::new([0_u8; PAYLOAD_LEN]);
        for (symbols, bytes) in values
            .as_slice()
            .as_chunks::<8>()
            .0
            .iter()
            .zip(payload.as_mut_slice().as_chunks_mut::<5>().0.iter_mut())
        {
            let mut acc = 0_u64;
            for &v in symbols {
                acc = (acc << 5) | u64::from(v);
            }
            bytes.copy_from_slice(&acc.to_be_bytes()[3..]);
            acc.zeroize();
        }

        let mut key = SecretBox::new(Box::new([0_u8; KEY_LEN]));
        key.expose_secret_mut().copy_from_slice(&payload[..KEY_LEN]);
        let expected =
            text_checksum(key.expose_secret()).map_err(|_| RecoveryKeyError::Internal)?;
        if !bool::from(expected.ct_eq(&payload[KEY_LEN..])) {
            return Err(RecoveryKeyError::Checksum);
        }
        Self::from_secret(key).map_err(|_| RecoveryKeyError::Internal)
    }

    /// The written form: 14 groups of four symbols, separated by hyphens.
    #[must_use]
    pub fn to_text(&self) -> RecoveryKeyText {
        let mut payload = Zeroizing::new([0_u8; PAYLOAD_LEN]);
        payload[..KEY_LEN].copy_from_slice(self.key.expose_secret());
        // The checksum cannot fail for a 32-byte key; if it somehow did, the
        // text would carry a zero checksum and fail to parse, never a wrong key.
        if let Ok(sum) = text_checksum(self.key.expose_secret()) {
            payload[KEY_LEN..].copy_from_slice(&sum);
        }

        let mut text = Zeroizing::new(String::with_capacity(TEXT_LEN));
        let mut emitted = 0_usize;
        for bytes in payload.as_slice().as_chunks::<5>().0 {
            let mut acc = 0_u64;
            for &b in bytes {
                acc = (acc << 8) | u64::from(b);
            }
            for shift in (0..8).rev() {
                if emitted > 0 && emitted.is_multiple_of(4) {
                    text.push('-');
                }
                let index = usize::try_from((acc >> (shift * 5)) & 0x1f).unwrap_or(0);
                text.push(char::from(ALPHABET[index]));
                emitted += 1;
            }
            acc.zeroize();
        }
        RecoveryKeyText(text)
    }

    /// The key's identifier.
    #[must_use]
    pub const fn id(&self) -> RecoveryKeyId {
        self.id
    }

    /// Constant-time comparison of the key bytes.
    #[must_use]
    pub fn same_key(&self, other: &Self) -> bool {
        bool::from(self.key.expose_secret().ct_eq(other.key.expose_secret()))
    }

    pub(crate) fn bytes(&self) -> &[u8; KEY_LEN] {
        self.key.expose_secret()
    }

    /// Builds a key from fixed bytes, for known-answer tests only.
    #[cfg(test)]
    pub(crate) fn from_bytes_for_tests(bytes: [u8; KEY_LEN]) -> Self {
        let mut key = SecretBox::new(Box::new([0_u8; KEY_LEN]));
        key.expose_secret_mut().copy_from_slice(&bytes);
        Self::from_secret(key).unwrap_or_else(|_| unreachable!("a 32-byte key always derives"))
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey([REDACTED])")
    }
}

impl RecoveryKeyText {
    /// The text. The only way to read the key's written form.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RecoveryKeyText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKeyText([REDACTED])")
    }
}

impl RecoveryKeyId {
    /// Wraps the 4 identifier bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 4]) -> Self {
        Self(bytes)
    }

    /// The 4 identifier bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 4] {
        self.0
    }
}

impl fmt::Display for RecoveryKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// The first 3 bytes of the keyed `BLAKE2b` PRF under the `seraf/recovery-text` label.
pub(crate) fn text_checksum(key: &[u8; KEY_LEN]) -> Result<[u8; CHECKSUM_LEN], StoreError> {
    let mut out = Zeroizing::new([0_u8; 64]);
    blake2b_prf(key, TEXT_LABEL, &mut out)?;
    let mut sum = [0_u8; CHECKSUM_LEN];
    sum.copy_from_slice(&out[..CHECKSUM_LEN]);
    Ok(sum)
}

/// Value of a symbol, accepting the usual confusable letters and either case.
const fn symbol_value(byte: u8) -> Option<u8> {
    Some(match byte {
        b'0' | b'O' | b'o' => 0,
        b'1' | b'I' | b'i' | b'L' | b'l' => 1,
        b'2'..=b'9' => byte - b'0',
        b'A' | b'a' => 10,
        b'B' | b'b' => 11,
        b'C' | b'c' => 12,
        b'D' | b'd' => 13,
        b'E' | b'e' => 14,
        b'F' | b'f' => 15,
        b'G' | b'g' => 16,
        b'H' | b'h' => 17,
        b'J' | b'j' => 18,
        b'K' | b'k' => 19,
        b'M' | b'm' => 20,
        b'N' | b'n' => 21,
        b'P' | b'p' => 22,
        b'Q' | b'q' => 23,
        b'R' | b'r' => 24,
        b'S' | b's' => 25,
        b'T' | b't' => 26,
        b'V' | b'v' => 27,
        b'W' | b'w' => 28,
        b'X' | b'x' => 29,
        b'Y' | b'y' => 30,
        b'Z' | b'z' => 31,
        _ => return None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::kdf::derive_recovery_kek;

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        bytes.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
    }

    /// Bytes 0x00..=0x1f, the fixed key of the known-answer tests.
    fn kat_key() -> RecoveryKey {
        let mut bytes = [0_u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        RecoveryKey::from_bytes_for_tests(bytes)
    }

    // Known-answer values for the key 00 01 02 ... 1f. Cross-checked with two
    // independent BLAKE2b implementations:
    //   python3 -c "import hashlib; print(hashlib.blake2b(b'\x13seraf/recovery-text\x01', \
    //     key=bytes(range(32)), digest_size=64).hexdigest()[:6])"
    //   printf '\x13seraf/recovery-text\x01' > m.bin && openssl mac \
    //     -macopt hexkey:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
    //     -macopt size:64 -in m.bin BLAKE2BMAC
    // (and the same with b'\x12seraf/recovery-kek\x01' for the KEK and check value).
    const KAT_TEXT: &str = "000G-40R4-0M30-E209-185G-R38E-1W81-24GK-2GAH-C5RR-34D1-P70X-3RFK-W64W";
    const KAT_CHECKSUM: &str = "3e189c";
    const KAT_ID: &str = "18f658b3";
    const KAT_KEK: &str = "7e2969a98babecce95fc14f89fdbd05df01434e8ae9a8c2adf7ca77c0e82c9b6";
    const KAT_CHECK_VALUE: &str =
        "18f658b3ef7688746e47502663fd9a1fa3700ff66e8b16604aafc34afaee1aab";

    #[test]
    fn text_known_answer() {
        let key = kat_key();
        assert_eq!(key.to_text().expose_secret(), KAT_TEXT);
        assert_eq!(key.id().to_string(), KAT_ID);
        assert_eq!(hex(&text_checksum(key.bytes()).unwrap()), KAT_CHECKSUM);
        let parsed = RecoveryKey::parse(KAT_TEXT.as_bytes()).unwrap();
        assert!(parsed.same_key(&key));
    }

    #[test]
    fn kdf_known_answer() {
        let kek = derive_recovery_kek(kat_key().bytes()).unwrap();
        assert_eq!(hex(kek.key()), KAT_KEK);
        assert_eq!(hex(&kek.check_value()), KAT_CHECK_VALUE);
    }

    #[test]
    fn confusable_letters_case_and_separators_parse_to_the_same_key() {
        let key = kat_key();
        let lower = KAT_TEXT.to_ascii_lowercase();
        let compact: String = KAT_TEXT.chars().filter(|c| *c != '-').collect();
        let spaced = KAT_TEXT.replace('-', "  ");
        let padded = format!("  {KAT_TEXT} ");
        // 0 -> O/o, 1 -> I/i/L/l.
        let looks = KAT_TEXT.replace('0', "O").replace('1', "l");
        let looks_upper = KAT_TEXT.replace('0', "o").replace('1', "I");
        let looks_i = KAT_TEXT.replace('1', "i").replace('0', "O");
        let looks_l = KAT_TEXT.replace('1', "L");
        for text in [
            lower,
            compact,
            spaced,
            padded,
            looks,
            looks_upper,
            looks_i,
            looks_l,
        ] {
            let parsed = RecoveryKey::parse(text.as_bytes()).unwrap();
            assert!(parsed.same_key(&key), "{text}");
        }
    }

    #[test]
    fn every_single_substitution_is_a_checksum_error() {
        let plain: Vec<u8> = KAT_TEXT.bytes().filter(|b| *b != b'-').collect();
        assert_eq!(plain.len(), 56);
        for i in 0..plain.len() {
            for &sym in ALPHABET {
                if sym == plain[i] {
                    continue;
                }
                let mut bad = plain.clone();
                bad[i] = sym;
                assert_eq!(
                    RecoveryKey::parse(&bad).unwrap_err(),
                    RecoveryKeyError::Checksum,
                    "position {i}"
                );
            }
        }
    }

    #[test]
    fn every_adjacent_transposition_is_a_checksum_error() {
        let plain: Vec<u8> = KAT_TEXT.bytes().filter(|b| *b != b'-').collect();
        for i in 0..plain.len() - 1 {
            if plain[i] == plain[i + 1] {
                continue;
            }
            let mut bad = plain.clone();
            bad.swap(i, i + 1);
            assert_eq!(
                RecoveryKey::parse(&bad).unwrap_err(),
                RecoveryKeyError::Checksum,
                "position {i}"
            );
        }
    }

    #[test]
    fn length_errors() {
        let dropped_group = &KAT_TEXT[..KAT_TEXT.len() - 5];
        assert_eq!(
            RecoveryKey::parse(dropped_group.as_bytes()).unwrap_err(),
            RecoveryKeyError::WrongLength { found: 52 }
        );
        let extra = format!("{KAT_TEXT}7");
        assert_eq!(
            RecoveryKey::parse(extra.as_bytes()).unwrap_err(),
            RecoveryKeyError::WrongLength { found: 57 }
        );
        assert_eq!(
            RecoveryKey::parse(b"").unwrap_err(),
            RecoveryKeyError::Empty
        );
        assert_eq!(
            RecoveryKey::parse(b" - - ").unwrap_err(),
            RecoveryKeyError::Empty
        );
        assert_eq!(
            RecoveryKey::parse(&[b'0'; 257]).unwrap_err(),
            RecoveryKeyError::TooLong
        );
        // 256 bytes is within the limit, so it is a length error, not TooLong.
        assert_eq!(
            RecoveryKey::parse(&[b'0'; 256]).unwrap_err(),
            RecoveryKeyError::WrongLength { found: 256 }
        );
    }

    #[test]
    fn invalid_characters_name_their_group() {
        let with = |idx: usize, replacement: &[u8]| {
            let mut bytes: Vec<u8> = KAT_TEXT.bytes().collect();
            bytes.splice(idx..=idx, replacement.iter().copied());
            bytes
        };
        // Index 0 is in group 1; index 5 is the first symbol of group 2.
        assert_eq!(
            RecoveryKey::parse(&with(0, b"U")).unwrap_err(),
            RecoveryKeyError::InvalidCharacter { group: 1 }
        );
        assert_eq!(
            RecoveryKey::parse(&with(5, b"*")).unwrap_err(),
            RecoveryKeyError::InvalidCharacter { group: 2 }
        );
        assert_eq!(
            RecoveryKey::parse(&with(68, b"\t")).unwrap_err(),
            RecoveryKeyError::InvalidCharacter { group: 14 }
        );
        assert_eq!(
            RecoveryKey::parse(&with(10, "ş".as_bytes())).unwrap_err(),
            RecoveryKeyError::InvalidCharacter { group: 3 }
        );
        assert_eq!(
            RecoveryKey::parse(b"u").unwrap_err(),
            RecoveryKeyError::InvalidCharacter { group: 1 }
        );
    }

    proptest! {
        #[test]
        fn random_keys_roundtrip(bytes in any::<[u8; 32]>()) {
            let key = RecoveryKey::from_bytes_for_tests(bytes);
            let text = key.to_text();
            let s = text.expose_secret();
            prop_assert_eq!(s.len(), 69);
            let ok = s.split('-').count() == 14
                && s.split('-').all(|g| {
                    g.len() == 4 && g.bytes().all(|b| ALPHABET.contains(&b))
                });
            prop_assert!(ok);
            let back = RecoveryKey::parse(s.as_bytes()).unwrap();
            prop_assert!(back.same_key(&key));
            prop_assert_eq!(back.id(), key.id());
        }

        #[test]
        fn parse_never_panics(input in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = RecoveryKey::parse(&input);
        }
    }

    #[test]
    fn generated_keys_are_distinct() {
        let a = RecoveryKey::generate().unwrap();
        let b = RecoveryKey::generate().unwrap();
        assert!(!a.same_key(&b));
        assert!(a.same_key(&a));
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn output_is_redacted_and_sized() {
        let key = RecoveryKey::generate().unwrap();
        assert_eq!(format!("{key:?}"), "RecoveryKey([REDACTED])");
        let text = key.to_text();
        assert_eq!(format!("{text:?}"), "RecoveryKeyText([REDACTED])");
        assert_eq!(text.expose_secret().len(), 69);
        assert_eq!(text.0.capacity(), 69);
        let id = key.id().to_string();
        assert_eq!(id.len(), 8);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(RecoveryKeyId::from_bytes(key.id().to_bytes()), key.id());
        assert!(!format!("{key:?}{text:?}").contains(text.expose_secret()));
    }
}
