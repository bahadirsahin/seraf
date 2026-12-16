//! Recovery codes: ten codes of 16 Crockford base32 characters (80 bits).

use std::fmt;

use blake2::Blake2b;
use blake2::digest::Digest;
use blake2::digest::typenum::U32;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::consts::{LABEL_RECOVERY, RECOVERY_CODE_CHARS, RECOVERY_CODE_COUNT};
use crate::crockford;
use crate::rand::{self, RandomError};
use crate::types::UserId;

/// A set of freshly generated codes. Shown once; never cloned or logged.
pub struct RecoveryCodes(Vec<Zeroizing<String>>);

impl RecoveryCodes {
    /// Number of codes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The codes in display form `XXXX-XXXX-XXXX-XXXX`.
    pub fn iter(&self) -> impl Iterator<Item = RecoveryCode<'_>> {
        self.0.iter().map(|c| RecoveryCode(c))
    }
}

impl fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodes(..)")
    }
}

/// One code, displayed as `XXXX-XXXX-XXXX-XXXX`.
pub struct RecoveryCode<'a>(&'a str);

impl fmt::Display for RecoveryCode<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crockford::group(self.0))
    }
}

/// `BLAKE2b-256(lp8(label) | 0x01 | user id (u64) | the 16 characters)`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecoveryCodeHash(pub [u8; 32]);

impl RecoveryCodeHash {
    /// Constant-time equality.
    #[must_use]
    pub fn ct_matches(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for RecoveryCodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodeHash(..)")
    }
}

/// Hashes a canonical code for a user.
#[must_use]
pub fn hash(user: UserId, canonical: &str) -> RecoveryCodeHash {
    let mut h = Blake2b::<U32>::new();
    // The label is a short constant, so its length fits in a byte.
    h.update([u8::try_from(LABEL_RECOVERY.len()).unwrap_or(0)]);
    h.update(LABEL_RECOVERY);
    h.update([0x01]);
    h.update(u64::try_from(user.0).unwrap_or(0).to_be_bytes());
    h.update(canonical.as_bytes());
    RecoveryCodeHash(h.finalize().into())
}

/// Generates ten distinct codes and their hashes for `user`.
pub fn generate(
    user: UserId,
) -> Result<(RecoveryCodes, [RecoveryCodeHash; RECOVERY_CODE_COUNT]), RandomError> {
    let mut codes: Vec<Zeroizing<String>> = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes = [RecoveryCodeHash([0; 32]); RECOVERY_CODE_COUNT];
    while codes.len() < RECOVERY_CODE_COUNT {
        let raw = rand::bytes::<10>()?;
        let code = Zeroizing::new(crockford::encode(&*raw));
        debug_assert_eq!(code.len(), RECOVERY_CODE_CHARS);
        if codes.iter().any(|c| **c == *code) {
            continue;
        }
        hashes[codes.len()] = hash(user, &code);
        codes.push(code);
    }
    Ok((RecoveryCodes(codes), hashes))
}

/// Parses typed input into the canonical 16 characters.
pub(crate) fn canonicalize(input: &str) -> Option<Zeroizing<String>> {
    crockford::canonicalize(input, RECOVERY_CODE_CHARS)
}
