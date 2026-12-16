//! Enrollment tokens (ADR 0018): generation, the written form, and the MAC check.
//!
//! Text: `seraf_enr_` plus 56 Crockford base32 symbols. Payload, 35 bytes:
//! `id (10) | secret (20) | checksum (5)`. The checksum is the first 5 bytes of
//! `BLAKE2b-512(lp8("seraf/enrollment-token-text") | 0x01 | id | secret)` and only
//! catches typos. The server stores a verifier, never the secret:
//! `BLAKE2b-512` keyed with the token MAC key over
//! `lp8("seraf/enrollment-token") | 0x01 | id | secret | identity | kind | expires_at`,
//! truncated to 32 bytes. `lp8` is a one-byte length followed by the label.

use std::fmt;
use std::time::Duration;

use blake2::digest::array::Array;
use blake2::digest::typenum::U64;
use blake2::digest::{FixedOutput, KeyInit, Update};
use blake2::{Blake2b512, Blake2bMac512, Digest};
use rustls_pki_types::UnixTime;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::base32::{decode_values, encode_into, symbol_value};
use crate::identity::{IdentityId, IdentityKind};
use crate::time::add;

const PREFIX: &str = "seraf_enr_";
const ID_LEN: usize = 10;
const SECRET_LEN: usize = 20;
const CHECKSUM_LEN: usize = 5;
const PAYLOAD_LEN: usize = ID_LEN + SECRET_LEN + CHECKSUM_LEN;
const SYMBOLS: usize = 56;
const TEXT_LABEL: &[u8] = b"seraf/enrollment-token-text";
const VERIFIER_LABEL: &[u8] = b"seraf/enrollment-token";
const _: () = assert!(TEXT_LABEL.len() <= 255 && VERIFIER_LABEL.len() <= 255);
/// The `lp8` length bytes of the labels.
#[allow(clippy::cast_possible_truncation)] // checked just above
const TEXT_LABEL_LEN: u8 = TEXT_LABEL.len() as u8;
#[allow(clippy::cast_possible_truncation)] // checked just above
const VERIFIER_LABEL_LEN: u8 = VERIFIER_LABEL.len() as u8;

/// Why a token was rejected, either when read or when checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// Nothing was given.
    #[error("enrollment token is empty: paste the whole `seraf_enr_...` token")]
    Empty,
    /// More than [`EnrollmentToken::MAX_INPUT`] bytes.
    #[error("enrollment token is too long: paste only the `seraf_enr_...` token")]
    TooLong,
    /// The text does not start with `seraf_enr_`.
    #[error(
        "enrollment token does not start with `seraf_enr_`: paste the whole `seraf_enr_...` token"
    )]
    Prefix,
    /// A character outside the alphabet.
    #[error(
        "enrollment token has an invalid character at position {position}: check it was copied exactly, without separators"
    )]
    InvalidCharacter {
        /// 0-based byte position in the trimmed input.
        position: usize,
    },
    /// Not exactly 56 symbols.
    #[error(
        "enrollment token has the wrong length ({found} symbols, 56 needed): paste the whole `seraf_enr_...` token"
    )]
    WrongLength {
        /// Number of symbols found.
        found: usize,
    },
    /// The checksum does not match: a typo.
    #[error(
        "enrollment token has a typo (its checksum does not match): check it was copied exactly"
    )]
    Checksum,
    /// The lifetime is outside 1 minute to 24 hours.
    #[error(
        "enrollment token lifetime must be between 1 minute and 24 hours: choose a lifetime in that range"
    )]
    TtlOutOfRange,
    /// The system random number generator failed.
    #[error(
        "the system could not provide random bytes: check that the operating system random source (/dev/urandom) is available, then retry"
    )]
    Random,
    /// The secret does not match the stored verifier.
    #[error(
        "enrollment token is not valid: check it was copied whole, or create a new one with `serafd token create NAME`"
    )]
    WrongSecret,
    /// The token was already used.
    #[error(
        "enrollment token expired or already used: create a new one with `serafd token create NAME`"
    )]
    AlreadyUsed,
    /// The token has expired.
    #[error(
        "enrollment token expired or already used: create a new one with `serafd token create NAME`"
    )]
    Expired,
}

/// The public identifier of a token: the database key, safe to log and audit.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenId([u8; ID_LEN]);

impl TokenId {
    /// Wraps the 10 id bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The 10 id bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; ID_LEN] {
        self.0
    }
}

impl fmt::Display for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenId({self})")
    }
}

/// The key that MACs token verifiers: bytes 0..32 of the store's
/// `blake2b_prf(master key, "seraf/enrollment-token-key")`.
pub struct TokenMacKey(SecretBox<[u8; 32]>);

impl TokenMacKey {
    /// Wraps the 32 key bytes.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut key = SecretBox::new(Box::new([0_u8; 32]));
        key.expose_secret_mut().copy_from_slice(bytes);
        Self(key)
    }
}

impl fmt::Debug for TokenMacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenMacKey([REDACTED])")
    }
}

/// What a token is bound to; changing any field changes the verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenBinding {
    /// The identity the token enrolls.
    pub identity: IdentityId,
    /// Its kind.
    pub kind: IdentityKind,
    /// When the token stops working.
    pub expires_at: UnixTime,
}

/// The MAC stored in place of the secret.
#[derive(Clone, Copy)]
pub struct TokenVerifier([u8; 32]);

impl TokenVerifier {
    /// Wraps stored bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes to store.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl PartialEq for TokenVerifier {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for TokenVerifier {}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenVerifier(..)")
    }
}

/// An enrollment token. Zeroized on drop; never cloned, displayed or printed.
pub struct EnrollmentToken {
    id: TokenId,
    secret: SecretBox<[u8; SECRET_LEN]>,
}

/// The written form of a token. Zeroized on drop.
pub struct EnrollmentTokenText(Zeroizing<String>);

impl EnrollmentTokenText {
    /// The text. The only way to read the token's written form.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for EnrollmentTokenText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnrollmentTokenText([REDACTED])")
    }
}

impl fmt::Debug for EnrollmentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnrollmentToken({}, [REDACTED])", self.id)
    }
}

/// A freshly generated token with what the server must store.
#[derive(Debug)]
pub struct NewToken {
    /// The token, to hand to the operator once.
    pub token: EnrollmentToken,
    /// The verifier to store.
    pub verifier: TokenVerifier,
    /// The binding to store.
    pub binding: TokenBinding,
}

/// A token row as read back from the store.
#[derive(Clone, Copy, Debug)]
pub struct StoredToken {
    /// The stored verifier.
    pub verifier: TokenVerifier,
    /// The stored binding.
    pub binding: TokenBinding,
    /// When the token was used, if it was.
    pub used_at: Option<UnixTime>,
}

impl TokenError {
    /// The one text the server sends a client for every failed token check, so a
    /// guesser learns nothing. The exact reason belongs in the audit log only.
    #[must_use]
    pub const fn client_message(&self) -> &'static str {
        "enrollment token is not valid, expired or already used: ask an administrator for a new one (`serafd token create NAME`)"
    }
}

impl EnrollmentToken {
    /// Default lifetime: 15 minutes.
    pub const DEFAULT_TTL: Duration = Duration::from_secs(15 * 60);
    /// Shortest allowed lifetime: 1 minute.
    pub const MIN_TTL: Duration = Duration::from_secs(60);
    /// Longest allowed lifetime: 24 hours.
    pub const MAX_TTL: Duration = Duration::from_secs(24 * 3600);
    /// Longest input accepted by [`Self::parse`].
    pub const MAX_INPUT: usize = 256;

    /// Generates a token bound to `identity`, valid for `ttl` from `now`.
    ///
    /// # Errors
    ///
    /// [`TokenError::TtlOutOfRange`] or [`TokenError::Random`].
    pub fn generate(
        key: &TokenMacKey,
        identity: IdentityId,
        kind: IdentityKind,
        now: UnixTime,
        ttl: Duration,
    ) -> Result<NewToken, TokenError> {
        let mut random = Zeroizing::new([0_u8; ID_LEN + SECRET_LEN]);
        getrandom::fill(&mut random[..]).map_err(|_| TokenError::Random)?;
        Self::generate_with(key, identity, kind, now, ttl, &random)
    }

    /// [`Self::generate`] with fixed randomness, for known-answer tests.
    pub(crate) fn generate_with(
        key: &TokenMacKey,
        identity: IdentityId,
        kind: IdentityKind,
        now: UnixTime,
        ttl: Duration,
        random: &[u8; ID_LEN + SECRET_LEN],
    ) -> Result<NewToken, TokenError> {
        if !(Self::MIN_TTL..=Self::MAX_TTL).contains(&ttl) {
            return Err(TokenError::TtlOutOfRange);
        }
        let mut id = [0_u8; ID_LEN];
        id.copy_from_slice(&random[..ID_LEN]);
        let mut secret = SecretBox::new(Box::new([0_u8; SECRET_LEN]));
        secret
            .expose_secret_mut()
            .copy_from_slice(&random[ID_LEN..]);
        let token = Self {
            id: TokenId(id),
            secret,
        };
        let binding = TokenBinding {
            identity,
            kind,
            expires_at: add(now, ttl),
        };
        let verifier = token.verifier(key, &binding);
        Ok(NewToken {
            token,
            verifier,
            binding,
        })
    }

    /// Reads the written form: trims surrounding whitespace, takes upper or lower case
    /// symbols, reads `I`/`L` as `1` and `O` as `0`, and checks the checksum.
    ///
    /// # Errors
    ///
    /// A [`TokenError`] naming what is wrong.
    pub fn parse(input: &[u8]) -> Result<Self, TokenError> {
        if input.len() > Self::MAX_INPUT {
            return Err(TokenError::TooLong);
        }
        let input = input.trim_ascii();
        if input.is_empty() {
            return Err(TokenError::Empty);
        }
        let body = input
            .strip_prefix(PREFIX.as_bytes())
            .ok_or(TokenError::Prefix)?;
        let mut values = Zeroizing::new([0_u8; SYMBOLS]);
        for (i, &byte) in body.iter().enumerate() {
            let value = symbol_value(byte).ok_or(TokenError::InvalidCharacter {
                position: PREFIX.len() + i,
            })?;
            if let Some(slot) = values.get_mut(i) {
                *slot = value;
            }
        }
        if body.len() != SYMBOLS {
            return Err(TokenError::WrongLength { found: body.len() });
        }
        let mut payload = Zeroizing::new([0_u8; PAYLOAD_LEN]);
        decode_values(&values[..], &mut payload[..]);

        let expected = text_checksum(&payload[..ID_LEN], &payload[ID_LEN..ID_LEN + SECRET_LEN]);
        if !bool::from(expected.ct_eq(&payload[ID_LEN + SECRET_LEN..])) {
            return Err(TokenError::Checksum);
        }
        let mut id = [0_u8; ID_LEN];
        id.copy_from_slice(&payload[..ID_LEN]);
        let mut secret = SecretBox::new(Box::new([0_u8; SECRET_LEN]));
        secret
            .expose_secret_mut()
            .copy_from_slice(&payload[ID_LEN..ID_LEN + SECRET_LEN]);
        Ok(Self {
            id: TokenId(id),
            secret,
        })
    }

    /// The token's public id.
    #[must_use]
    pub const fn id(&self) -> TokenId {
        self.id
    }

    /// The written form: `seraf_enr_` and 56 symbols, 66 characters.
    #[must_use]
    pub fn to_text(&self) -> EnrollmentTokenText {
        let mut payload = Zeroizing::new([0_u8; PAYLOAD_LEN]);
        payload[..ID_LEN].copy_from_slice(&self.id.0);
        payload[ID_LEN..ID_LEN + SECRET_LEN].copy_from_slice(self.secret.expose_secret());
        let sum = text_checksum(&payload[..ID_LEN], &payload[ID_LEN..ID_LEN + SECRET_LEN]);
        payload[ID_LEN + SECRET_LEN..].copy_from_slice(&sum);
        let mut text = Zeroizing::new(String::with_capacity(PREFIX.len() + SYMBOLS));
        text.push_str(PREFIX);
        encode_into(&payload[..], &mut text);
        EnrollmentTokenText(text)
    }

    /// Checks this token against its stored row.
    ///
    /// The order is fixed: the verifier first (constant time), then use, then expiry,
    /// so a wrong secret never reveals that a token exists, was used or expired.
    ///
    /// # Errors
    ///
    /// [`TokenError::WrongSecret`], [`TokenError::AlreadyUsed`] or [`TokenError::Expired`].
    /// Callers should show clients one generic error and audit the exact reason.
    pub fn check(
        &self,
        key: &TokenMacKey,
        stored: &StoredToken,
        now: UnixTime,
    ) -> Result<(), TokenError> {
        let expected = self.verifier(key, &stored.binding);
        if expected != stored.verifier {
            return Err(TokenError::WrongSecret);
        }
        if stored.used_at.is_some() {
            return Err(TokenError::AlreadyUsed);
        }
        if now >= stored.binding.expires_at {
            return Err(TokenError::Expired);
        }
        Ok(())
    }

    fn verifier(&self, key: &TokenMacKey, binding: &TokenBinding) -> TokenVerifier {
        let mut out = Zeroizing::new([0_u8; 64]);
        // A 32-byte key is always a valid BLAKE2b key; on the impossible failure the
        // all-zero output matches no stored verifier.
        if let Ok(mut mac) = Blake2bMac512::new_from_slice(key.0.expose_secret()) {
            mac.update(&[VERIFIER_LABEL_LEN]);
            mac.update(VERIFIER_LABEL);
            mac.update(&[0x01]);
            mac.update(&self.id.0);
            mac.update(self.secret.expose_secret());
            mac.update(&binding.identity.to_bytes());
            mac.update(&[binding.kind.code()]);
            mac.update(&binding.expires_at.as_secs().to_be_bytes());
            let array: &mut Array<u8, U64> = (&mut *out).into();
            mac.finalize_into(array);
        }
        let mut v = [0_u8; 32];
        v.copy_from_slice(&out[..32]);
        out.zeroize();
        TokenVerifier(v)
    }
}

fn text_checksum(id: &[u8], secret: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut h = Blake2b512::new();
    Digest::update(&mut h, [TEXT_LABEL_LEN]);
    Digest::update(&mut h, TEXT_LABEL);
    Digest::update(&mut h, [0x01_u8]);
    Digest::update(&mut h, id);
    Digest::update(&mut h, secret);
    let out = h.finalize();
    let mut sum = [0_u8; CHECKSUM_LEN];
    sum.copy_from_slice(&out[..CHECKSUM_LEN]);
    sum
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn t(s: u64) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(s))
    }

    fn key() -> TokenMacKey {
        TokenMacKey::from_bytes(&[7; 32])
    }

    fn identity() -> IdentityId {
        "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d".parse().unwrap()
    }

    fn fixed_random() -> [u8; 30] {
        let mut r = [0_u8; 30];
        for (i, b) in r.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        r
    }

    fn fixed() -> NewToken {
        EnrollmentToken::generate_with(
            &key(),
            identity(),
            IdentityKind::Runner,
            t(1_800_000_000),
            EnrollmentToken::DEFAULT_TTL,
            &fixed_random(),
        )
        .unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        bytes.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
    }

    fn stored(n: &NewToken) -> StoredToken {
        StoredToken {
            verifier: n.verifier,
            binding: n.binding,
            used_at: None,
        }
    }

    // Known-answer values for random bytes 00..1d, key 0x07 * 32, identity
    // 0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d, kind runner, expires_at 1800000900.
    // Cross-checked with Python's hashlib.blake2b:
    //   checksum: blake2b(b'\x1bseraf/enrollment-token-text\x01' + id + secret)[:5]
    //   verifier: blake2b(b'\x16seraf/enrollment-token\x01' + id + secret + identity
    //             + b'\x01' + expires_at.to_bytes(8,'big'), key=b'\x07'*32)[:32]
    const KAT_TEXT: &str = "seraf_enr_000G40R40M30E209185GR38E1W8124GK2GAHC5RR34D1P70XZFNQ5MC3";
    const KAT_CHECKSUM: &str = "fbeb72d183";
    const KAT_VERIFIER: &str = "92a44927e59a73fdbc98867a8eec800de1bc43fb12528e5886c5b90fa1200bad";

    #[test]
    fn known_answers() {
        let n = fixed();
        let text = n.token.to_text();
        assert_eq!(text.expose_secret(), KAT_TEXT);
        assert_eq!(hex(&n.verifier.to_bytes()), KAT_VERIFIER);
        let sum = text_checksum(&fixed_random()[..10], &fixed_random()[10..]);
        assert_eq!(hex(&sum), KAT_CHECKSUM);
        assert_eq!(n.binding.expires_at, t(1_800_000_900));
    }

    #[test]
    fn round_trip_and_shape() {
        let n = EnrollmentToken::generate(
            &key(),
            identity(),
            IdentityKind::Personal,
            t(1_800_000_000),
            EnrollmentToken::DEFAULT_TTL,
        )
        .unwrap();
        let text = n.token.to_text();
        let s = text.expose_secret();
        assert_eq!(s.len(), 66);
        assert!(s.starts_with("seraf_enr_"));
        assert!(
            s[10..]
                .bytes()
                .all(|b| crate::base32::ALPHABET.contains(&b))
        );
        let parsed = EnrollmentToken::parse(s.as_bytes()).unwrap();
        assert_eq!(parsed.id(), n.token.id());
        assert_eq!(parsed.check(&key(), &stored(&n), t(1_800_000_001)), Ok(()));
    }

    #[test]
    fn parse_accepts_whitespace_case_and_confusables() {
        let n = fixed();
        let s = n.token.to_text().expose_secret().to_owned();
        let upper_body = format!("seraf_enr_{}", s[10..].to_lowercase());
        let confusable = format!("seraf_enr_{}", s[10..].replace('0', "O").replace('1', "l"));
        let cases = [
            format!("{s}\n"),
            format!("  {s}\r\n"),
            upper_body,
            confusable,
        ];
        for (i, text) in cases.iter().enumerate() {
            let p = EnrollmentToken::parse(text.as_bytes()).unwrap();
            // Name the case by index: a failing test must not print a token.
            assert_eq!(p.id(), n.token.id(), "case {i}");
        }
    }

    #[test]
    fn parse_rejections() {
        let s = fixed().token.to_text().expose_secret().to_owned();
        let body = &s[10..];
        let cases: Vec<(Vec<u8>, TokenError)> = vec![
            (vec![], TokenError::Empty),
            (b"  \n".to_vec(), TokenError::Empty),
            (vec![b'a'; 257], TokenError::TooLong),
            (s.to_uppercase().into_bytes(), TokenError::Prefix),
            (format!("Seraf_enr_{body}").into_bytes(), TokenError::Prefix),
            (body.as_bytes().to_vec(), TokenError::Prefix),
            (format!("seraf_enr-{body}").into_bytes(), TokenError::Prefix),
            (
                format!("seraf_enr_{}", &body[..55]).into_bytes(),
                TokenError::WrongLength { found: 55 },
            ),
            (
                format!("seraf_enr_{body}0").into_bytes(),
                TokenError::WrongLength { found: 57 },
            ),
            (
                format!("seraf_enr_{}-{}", &body[..4], &body[4..]).into_bytes(),
                TokenError::InvalidCharacter { position: 14 },
            ),
            (
                format!("seraf_enr_U{}", &body[1..]).into_bytes(),
                TokenError::InvalidCharacter { position: 10 },
            ),
            (
                format!("seraf_enr_{} {}", &body[..4], &body[4..]).into_bytes(),
                TokenError::InvalidCharacter { position: 14 },
            ),
        ];
        for (i, (input, want)) in cases.iter().enumerate() {
            // Name the case by index: a failing test must not print a token.
            assert_eq!(
                EnrollmentToken::parse(input).unwrap_err(),
                *want,
                "case {i}"
            );
        }
    }

    #[test]
    fn any_single_symbol_change_is_a_checksum_error() {
        let s = fixed().token.to_text().expose_secret().to_owned();
        for i in 10..s.len() {
            for &sym in crate::base32::ALPHABET {
                if sym == s.as_bytes()[i] {
                    continue;
                }
                let mut bad = s.clone().into_bytes();
                bad[i] = sym;
                assert_eq!(
                    EnrollmentToken::parse(&bad).unwrap_err(),
                    TokenError::Checksum,
                    "position {i}"
                );
            }
        }
    }

    #[test]
    fn ttl_bounds() {
        let gen_ttl = |secs| {
            EnrollmentToken::generate(
                &key(),
                identity(),
                IdentityKind::Runner,
                t(0),
                Duration::from_secs(secs),
            )
        };
        assert_eq!(gen_ttl(0).unwrap_err(), TokenError::TtlOutOfRange);
        assert_eq!(gen_ttl(59).unwrap_err(), TokenError::TtlOutOfRange);
        assert!(gen_ttl(60).is_ok());
        assert!(gen_ttl(24 * 3600).is_ok());
        assert_eq!(
            gen_ttl(24 * 3600 + 1).unwrap_err(),
            TokenError::TtlOutOfRange
        );
        assert_eq!(gen_ttl(25 * 3600).unwrap_err(), TokenError::TtlOutOfRange);
    }

    #[test]
    fn check_order_and_binding() {
        let n = fixed();
        let ok = stored(&n);
        let before = t(1_800_000_899);
        let at = t(1_800_000_900);
        assert_eq!(n.token.check(&key(), &ok, before), Ok(()));
        assert_eq!(n.token.check(&key(), &ok, at), Err(TokenError::Expired));
        let used = StoredToken {
            used_at: Some(t(1_800_000_100)),
            ..ok
        };
        assert_eq!(
            n.token.check(&key(), &used, before),
            Err(TokenError::AlreadyUsed)
        );
        assert_eq!(
            n.token.check(&key(), &used, at),
            Err(TokenError::AlreadyUsed)
        );

        // A wrong secret wins over used and expired.
        let other = EnrollmentToken::generate_with(
            &key(),
            identity(),
            IdentityKind::Runner,
            t(1_800_000_000),
            EnrollmentToken::DEFAULT_TTL,
            &[9; 30],
        )
        .unwrap();
        assert_eq!(
            other.token.check(&key(), &used, at),
            Err(TokenError::WrongSecret)
        );

        // Rebinding any field, or another MAC key, is a wrong secret.
        let other_id: IdentityId = "1b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d".parse().unwrap();
        let rebound = [
            TokenBinding {
                identity: other_id,
                ..ok.binding
            },
            TokenBinding {
                kind: IdentityKind::Personal,
                ..ok.binding
            },
            TokenBinding {
                expires_at: t(1_800_009_000),
                ..ok.binding
            },
        ];
        for binding in rebound {
            let s = StoredToken { binding, ..ok };
            assert_eq!(
                n.token.check(&key(), &s, before),
                Err(TokenError::WrongSecret)
            );
        }
        let other_key = TokenMacKey::from_bytes(&[8; 32]);
        assert_eq!(
            n.token.check(&other_key, &ok, before),
            Err(TokenError::WrongSecret)
        );
    }

    #[test]
    fn every_error_names_the_next_step() {
        let all = [
            TokenError::Empty,
            TokenError::TooLong,
            TokenError::Prefix,
            TokenError::InvalidCharacter { position: 12 },
            TokenError::WrongLength { found: 55 },
            TokenError::Checksum,
            TokenError::TtlOutOfRange,
            TokenError::Random,
            TokenError::WrongSecret,
            TokenError::AlreadyUsed,
            TokenError::Expired,
        ];
        for e in all {
            let text = e.to_string();
            let (what, next) = text.split_once(": ").unwrap();
            assert!(!what.is_empty() && !next.trim().is_empty(), "{text}");
            let client = e.client_message();
            assert!(client.split_once(": ").is_some_and(|(_, n)| !n.is_empty()));
            assert_eq!(client, all[0].client_message());
        }
    }

    /// Every text a person can see names only commands that exist: `serafd token create`
    /// (the one command that makes a token), or the written form of a token.
    #[test]
    fn messages_name_only_commands_that_exist() {
        const COMMANDS: [&str; 1] = ["serafd token create"];
        const NOT_COMMANDS: [&str; 1] = ["seraf_enr_"];
        let all = [
            TokenError::Empty,
            TokenError::TooLong,
            TokenError::Prefix,
            TokenError::InvalidCharacter { position: 12 },
            TokenError::WrongLength { found: 55 },
            TokenError::Checksum,
            TokenError::TtlOutOfRange,
            TokenError::Random,
            TokenError::WrongSecret,
            TokenError::AlreadyUsed,
            TokenError::Expired,
        ];
        let mut texts: Vec<String> = all.iter().map(ToString::to_string).collect();
        texts.push(all[0].client_message().to_owned());
        for text in &texts {
            assert!(
                !text.contains("serafd runner"),
                "a command that does not exist"
            );
            for (i, span) in text.split('`').enumerate() {
                // Odd pieces are the ones between backticks.
                if i % 2 == 1 {
                    assert!(
                        COMMANDS.iter().any(|c| span.starts_with(c))
                            || NOT_COMMANDS.iter().any(|c| span.starts_with(c)),
                        "a message names a command that does not exist: {span}"
                    );
                }
            }
        }
    }

    #[test]
    fn debug_is_redacted() {
        let n = fixed();
        let text = n.token.to_text();
        let dbg = format!("{:?} {:?} {:?} {:?}", n, text, key(), n.verifier);
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains(text.expose_secret()));
        assert!(!dbg.contains(&hex(&n.verifier.to_bytes())));
        assert!(!dbg.contains(&hex(&fixed_random()[10..])));
    }

    proptest! {
        #[test]
        fn parse_never_panics(input in proptest::collection::vec(any::<u8>(), 0..400)) {
            let _ = EnrollmentToken::parse(&input);
        }

        #[test]
        fn parse_never_panics_on_token_like_text(body in "[0-9A-Za-z_-]{0,80}") {
            let _ = EnrollmentToken::parse(format!("seraf_enr_{body}").as_bytes());
        }

        #[test]
        fn text_round_trips(random in proptest::array::uniform30(any::<u8>())) {
            let n = EnrollmentToken::generate_with(
                &key(), identity(), IdentityKind::Runner, t(5),
                EnrollmentToken::DEFAULT_TTL, &random,
            ).unwrap();
            let text = n.token.to_text();
            let parsed = EnrollmentToken::parse(text.expose_secret().as_bytes()).unwrap();
            prop_assert_eq!(parsed.id(), n.token.id());
            prop_assert_eq!(parsed.check(&key(), &stored(&n), t(6)), Ok(()));
            let again = parsed.to_text();
            prop_assert_eq!(again.expose_secret(), text.expose_secret());
        }
    }
}
