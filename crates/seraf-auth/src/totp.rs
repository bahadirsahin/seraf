//! RFC 6238 TOTP (`HMAC-SHA-1`, 6 digits, 30 s) on `RustCrypto` `hmac` and `sha1`.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::consts::{TOTP_DIGITS, TOTP_PERIOD, TOTP_SECRET_LEN, TOTP_SKEW};
use crate::rand::{self, RandomError};

/// A 160-bit TOTP key. Zeroized on drop; never printed.
#[derive(Clone)]
pub struct TotpSecret(Zeroizing<[u8; TOTP_SECRET_LEN]>);

impl TotpSecret {
    /// A new random key.
    pub fn generate() -> Result<Self, RandomError> {
        Ok(Self(Zeroizing::new(*rand::bytes::<TOTP_SECRET_LEN>()?)))
    }

    /// Wraps existing key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; TOTP_SECRET_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Copies a key from a slice straight into the zeroized buffer.
    /// Returns `None` unless the slice is exactly the key length.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != TOTP_SECRET_LEN {
            return None;
        }
        let mut buf = Zeroizing::new([0u8; TOTP_SECRET_LEN]);
        buf.copy_from_slice(bytes);
        Some(Self(buf))
    }

    /// The key bytes, for storage and display.
    #[must_use]
    pub fn expose(&self) -> &[u8; TOTP_SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSecret(..)")
    }
}

/// HOTP (RFC 4226) with the given number of digits (at most 9).
#[must_use]
pub fn hotp(secret: &TotpSecret, counter: u64, digits: u32) -> u32 {
    // HMAC accepts keys of any length, so this cannot fail.
    let Ok(mut mac) = <Hmac<Sha1> as KeyInit>::new_from_slice(secret.expose()) else {
        return 0;
    };
    mac.update(&counter.to_be_bytes());
    let tag = mac.finalize().into_bytes();
    let offset = usize::from(tag[tag.len() - 1] & 0x0f);
    let bin = (u32::from(tag[offset] & 0x7f) << 24)
        | (u32::from(tag[offset + 1]) << 16)
        | (u32::from(tag[offset + 2]) << 8)
        | u32::from(tag[offset + 3]);
    bin % 10_u32.pow(digits.min(9))
}

/// The time step containing `now`.
#[must_use]
pub fn step(now: i64) -> u64 {
    u64::try_from(now.max(0) / TOTP_PERIOD).unwrap_or(0)
}

/// Checks a code against the steps `t-1`, `t` and `t+1`. Returns the matched step.
///
/// Spaces are stripped, then exactly 6 ASCII digits are required. All candidates
/// are computed and compared in constant time. The caller must still record the
/// step and refuse one that is not newer than the last accepted.
#[must_use]
pub fn verify(secret: &TotpSecret, code: &str, now: i64) -> Option<u64> {
    let digits: Vec<u8> = code.bytes().filter(|b| *b != b' ').collect();
    if digits.len() != TOTP_DIGITS as usize || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let given = digits
        .iter()
        .fold(0_u32, |acc, d| acc * 10 + u32::from(d - b'0'));
    let t = step(now);
    let mut matched = None;
    for s in t.saturating_sub(TOTP_SKEW)..=t.saturating_add(TOTP_SKEW) {
        let candidate = hotp(secret, s, TOTP_DIGITS);
        if bool::from(candidate.ct_eq(&given)) {
            matched = Some(s);
        }
    }
    matched
}

/// The code for the step containing `now` (for tests and tooling).
#[cfg(any(test, feature = "test-util"))]
#[must_use]
pub fn current_code(secret: &TotpSecret, now: i64) -> String {
    format!("{:06}", hotp(secret, step(now), TOTP_DIGITS))
}

/// RFC 4648 base32 without padding.
#[must_use]
pub fn base32_rfc4648(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits = 0_u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

fn percent_encode(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The `otpauth://` URI for an authenticator app.
#[must_use]
pub fn otpauth_uri(issuer: &str, username: &str, secret: &TotpSecret) -> String {
    let issuer = percent_encode(issuer);
    format!(
        "otpauth://totp/{issuer}:{}?secret={}&issuer={issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}",
        percent_encode(username),
        base32_rfc4648(secret.expose()),
    )
}

/// What the setup page shows.
#[derive(Clone)]
pub struct TotpEnrollment {
    /// The key in base32, in groups of four. Zeroized on drop.
    pub key_grouped: Zeroizing<String>,
    /// The `otpauth://` URI (for a QR code). Zeroized on drop.
    pub uri: Zeroizing<String>,
}

impl fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpEnrollment(..)")
    }
}

impl TotpEnrollment {
    pub(crate) fn new(issuer: &str, username: &str, secret: &TotpSecret) -> Self {
        let b32 = Zeroizing::new(base32_rfc4648(secret.expose()));
        let key_grouped = b32
            .as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        Self {
            key_grouped: Zeroizing::new(key_grouped),
            uri: Zeroizing::new(otpauth_uri(issuer, username, secret)),
        }
    }
}
