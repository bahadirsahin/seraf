//! Recovery codes: ten codes of 16 Crockford base32 characters (80 bits).

use std::fmt;

use blake2::Blake2bMac;
use blake2::digest::typenum::U32;
use blake2::digest::{FixedOutput, KeyInit, Update};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::consts::{RECOVERY_CODE_CHARS, RECOVERY_CODE_COUNT};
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

    /// The canonical 16-character forms, for the store to hash when it saves them.
    pub fn canonical(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|c| c.as_str())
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

/// A stored recovery-code hash: keyed `BLAKE2b-256(key, 0x01 | user id (8 bytes, big-endian) | the 16
/// characters)`. The store derives the key from its master key, so a hash made without
/// that key does not match.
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

/// Keyed hash of a canonical code for a user. Stores call this with their subkey
/// (info `consts::LABEL_RECOVERY`); the layout lives here only.
#[must_use]
pub fn keyed_hash(key: &[u8; 32], user: UserId, canonical: &str) -> RecoveryCodeHash {
    // A 32-byte key is always a valid BLAKE2b key.
    let mut mac = Blake2bMac::<U32>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("a 32-byte key is valid"));
    mac.update(&[0x01]);
    mac.update(&user.0.to_be_bytes());
    mac.update(canonical.as_bytes());
    RecoveryCodeHash(mac.finalize_fixed().into())
}

/// Generates ten distinct codes. The store hashes them when it saves them.
pub fn generate() -> Result<RecoveryCodes, RandomError> {
    let mut codes: Vec<Zeroizing<String>> = Vec::with_capacity(RECOVERY_CODE_COUNT);
    while codes.len() < RECOVERY_CODE_COUNT {
        let raw = rand::bytes::<10>()?;
        let code = Zeroizing::new(crockford::encode(&*raw));
        debug_assert_eq!(code.len(), RECOVERY_CODE_CHARS);
        if codes.iter().any(|c| **c == *code) {
            continue;
        }
        codes.push(code);
    }
    Ok(RecoveryCodes(codes))
}

/// Parses typed input into the canonical 16 characters.
pub(crate) fn canonicalize(input: &str) -> Option<Zeroizing<String>> {
    crockford::canonicalize(input, RECOVERY_CODE_CHARS)
}
