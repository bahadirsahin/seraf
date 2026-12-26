//! Password hashing (Argon2id), PHC strings and the password policy.

use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64ct::{Base64Unpadded, Encoding as _};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::consts::{MAX_WAITING_HASHES, PASSWORD_MAX_BYTES, PASSWORD_MIN_CHARS};
use crate::crockford;
use crate::rand::{self, RandomError};
use crate::turn::Turn;
use crate::types::Username;

const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;
const SALT_RANGE: std::ops::RangeInclusive<usize> = 16..=64;
/// Bounds for stored hashes in production: m from 19 MiB to 64 MiB, t from 2 to 8.
const M_RANGE: std::ops::RangeInclusive<u32> = 19_456..=65_536;
const T_RANGE: std::ops::RangeInclusive<u32> = 2..=8;
/// Wider bounds that the test parameters need (`test` and `test-util` builds only).
const M_RANGE_TEST: std::ops::RangeInclusive<u32> = 8..=262_144;
const T_RANGE_TEST: std::ops::RangeInclusive<u32> = 1..=16;
const P_RANGE: std::ops::RangeInclusive<u32> = 1..=4;

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl PasswordParams {
    /// 64 MiB, 3 passes, 1 lane (RFC 9106's second recommendation with p = 1).
    pub const RECOMMENDED: Self = Self {
        m_kib: 65_536,
        t: 3,
        p: 1,
    };

    /// Very weak parameters that make tests fast. Never use outside tests.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub const fn insecure_for_tests() -> Self {
        Self {
            m_kib: 8,
            t: 1,
            p: 1,
        }
    }

    /// Parameters with explicit costs, for tests that need two settings.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub const fn custom_for_tests(m_kib: u32, t: u32, p: u32) -> Self {
        Self { m_kib, t, p }
    }

    /// Memory cost in KiB.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.m_kib
    }

    /// Number of passes.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.t
    }

    /// Number of lanes.
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        self.p
    }

    fn to_argon2(self) -> Result<Params, HashError> {
        Params::new(self.m_kib, self.t, self.p, Some(HASH_LEN)).map_err(|_| HashError::Invalid)
    }
}

/// Why hashing or verifying did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HashError {
    /// Too many hashes are already waiting.
    #[error("too many password hashes are waiting")]
    Busy,
    /// The stored hash or the parameters are not valid.
    #[error("invalid password hash")]
    Invalid,
    /// Memory for the hash could not be allocated.
    #[error("not enough memory for a password hash")]
    Memory,
    /// Randomness failed.
    #[error(transparent)]
    Random(#[from] RandomError),
}

/// A password hash as a PHC string: `$argon2id$v=19$m=..,t=..,p=..$<salt>$<hash>`.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash(Zeroizing<String>);

struct Parsed {
    params: PasswordParams,
    salt: Vec<u8>,
    hash: [u8; HASH_LEN],
}

fn parse_num(s: &str, key: &str) -> Option<u32> {
    let v = s.strip_prefix(key)?.strip_prefix('=')?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

impl PasswordHash {
    /// Parses and bounds-checks a stored PHC string.
    pub fn parse(s: &str) -> Result<Self, HashError> {
        Self::parsed(s)?;
        Ok(Self(Zeroizing::new(s.to_owned())))
    }

    /// The PHC string, for storage.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the production bounds accept this hash (used by tests of those bounds).
    #[cfg(test)]
    pub(crate) fn accepted_in_production(s: &str) -> bool {
        Self::parsed_with(s, true).is_ok()
    }

    /// The cost parameters stored in the hash.
    pub fn params(&self) -> Result<PasswordParams, HashError> {
        Ok(Self::parsed(&self.0)?.params)
    }

    fn parsed(s: &str) -> Result<Parsed, HashError> {
        Self::parsed_with(s, !cfg!(any(test, feature = "test-util")))
    }

    fn parsed_with(s: &str, strict: bool) -> Result<Parsed, HashError> {
        let parts: Vec<&str> = s.split('$').collect();
        let [empty, alg, ver, params, salt, hash] = parts.as_slice() else {
            return Err(HashError::Invalid);
        };
        if !empty.is_empty() || *alg != "argon2id" || *ver != "v=19" {
            return Err(HashError::Invalid);
        }
        let fields: Vec<&str> = params.split(',').collect();
        let [m, t, p] = fields.as_slice() else {
            return Err(HashError::Invalid);
        };
        let (m, t, p) = (
            parse_num(m, "m").ok_or(HashError::Invalid)?,
            parse_num(t, "t").ok_or(HashError::Invalid)?,
            parse_num(p, "p").ok_or(HashError::Invalid)?,
        );
        let (m_range, t_range) = if strict {
            (&M_RANGE, &T_RANGE)
        } else {
            (&M_RANGE_TEST, &T_RANGE_TEST)
        };
        if !m_range.contains(&m) || !t_range.contains(&t) || !P_RANGE.contains(&p) || m < 8 * p {
            return Err(HashError::Invalid);
        }
        let salt = Base64Unpadded::decode_vec(salt).map_err(|_| HashError::Invalid)?;
        if !SALT_RANGE.contains(&salt.len()) {
            return Err(HashError::Invalid);
        }
        let hash: [u8; HASH_LEN] = Base64Unpadded::decode_vec(hash)
            .map_err(|_| HashError::Invalid)?
            .try_into()
            .map_err(|_| HashError::Invalid)?;
        let params = PasswordParams { m_kib: m, t, p };
        params.to_argon2()?;
        Ok(Parsed { params, salt, hash })
    }

    fn encode(params: PasswordParams, salt: &[u8], hash: &[u8; HASH_LEN]) -> Self {
        Self(Zeroizing::new(format!(
            "$argon2id$v=19$m={},t={},p={}${}${}",
            params.m_kib,
            params.t,
            params.p,
            Base64Unpadded::encode_string(salt),
            Base64Unpadded::encode_string(hash),
        )))
    }
}

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordHash(..)")
    }
}

/// Runs Argon2id with the working memory allocated here and zeroized afterwards.
fn compute(
    params: PasswordParams,
    password: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; HASH_LEN]>, HashError> {
    let argon_params = params.to_argon2()?;
    let block_count = argon_params.block_count();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| HashError::Memory)?;
    blocks.resize(block_count, Block::new());
    let mut out = Zeroizing::new([0_u8; HASH_LEN]);
    argon2
        .hash_password_into_with_memory(password, salt, &mut *out, blocks.as_mut_slice())
        .map_err(|_| HashError::Invalid)?;
    Ok(out)
}

/// Hashes and verifies passwords: one at a time, with a bounded queue. Each run also takes the
/// [`Turn`] for large memory, which the store's key derivations share.
pub struct Hasher {
    params: PasswordParams,
    gate: Mutex<()>,
    turn: Arc<Turn>,
    queued: AtomicUsize,
    runs: AtomicU64,
    dummy: PasswordHash,
}

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hasher")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl Hasher {
    /// Creates a hasher and its dummy hash (used for unknown users).
    pub fn new(params: PasswordParams) -> Result<Self, HashError> {
        Self::new_sharing(params, Arc::default())
    }

    /// Like [`Self::new`], with the turn for large memory that others share.
    pub fn new_sharing(params: PasswordParams, turn: Arc<Turn>) -> Result<Self, HashError> {
        params.to_argon2()?;
        let mut hasher = Self {
            params,
            gate: Mutex::new(()),
            turn,
            queued: AtomicUsize::new(0),
            runs: AtomicU64::new(0),
            dummy: PasswordHash(Zeroizing::new(String::new())),
        };
        let random = rand::bytes::<16>()?;
        hasher.dummy = hasher.hash(&crockford::encode(&*random))?;
        hasher.runs.store(0, Ordering::SeqCst);
        Ok(hasher)
    }

    #[cfg(test)]
    pub(crate) fn gate_for_test(&self) -> std::sync::MutexGuard<'_, ()> {
        self.gate.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn set_queued_for_test(&self, n: usize) {
        self.queued.store(n, Ordering::SeqCst);
    }

    /// The parameters used for new hashes.
    #[must_use]
    pub const fn params(&self) -> PasswordParams {
        self.params
    }

    /// How many hashes have run (for tests that check the dummy path).
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn runs(&self) -> u64 {
        self.runs.load(Ordering::SeqCst)
    }

    fn with_gate<T>(&self, f: impl FnOnce() -> T) -> Result<T, HashError> {
        let guard = match self.gate.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => {
                if self.queued.fetch_add(1, Ordering::SeqCst) >= MAX_WAITING_HASHES {
                    self.queued.fetch_sub(1, Ordering::SeqCst);
                    return Err(HashError::Busy);
                }
                let g = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
                self.queued.fetch_sub(1, Ordering::SeqCst);
                g
            }
        };
        // Only the one that holds the gate waits for the turn, so the limit on waiters is the
        // same with and without the store.
        let turn = self.turn.check();
        self.runs.fetch_add(1, Ordering::SeqCst);
        let out = f();
        drop(turn);
        drop(guard);
        Ok(out)
    }

    /// Hashes a password with a fresh random salt.
    pub fn hash(&self, password: &str) -> Result<PasswordHash, HashError> {
        let salt = rand::bytes::<SALT_LEN>()?;
        let out = self.with_gate(|| compute(self.params, password.as_bytes(), &*salt))??;
        Ok(PasswordHash::encode(self.params, &*salt, &out))
    }

    /// Verifies a password in constant time against the hash's own parameters.
    pub fn verify(&self, password: &str, hash: &PasswordHash) -> Result<bool, HashError> {
        let parsed = PasswordHash::parsed(&hash.0)?;
        let out =
            self.with_gate(|| compute(parsed.params, password.as_bytes(), &parsed.salt))??;
        Ok(bool::from(out.ct_eq(&parsed.hash)))
    }

    /// Spends the same work as a real verification and always fails.
    pub fn verify_dummy(&self, password: &str) -> Result<(), HashError> {
        self.verify(password, &self.dummy).map(|_| ())
    }

    /// Whether the hash was made with other parameters than the current ones.
    #[must_use]
    pub fn needs_rehash(&self, hash: &PasswordHash) -> bool {
        !hash.params().is_ok_and(|p| p == self.params)
    }
}

/// Why a password was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PasswordPolicyError {
    /// Empty.
    #[error("the password is empty")]
    Empty,
    /// Longer than the maximum after normalization.
    #[error("the password is too long")]
    TooLong,
    /// Contains a control character.
    #[error("the password contains a control character")]
    ControlCharacter,
    /// Shorter than the minimum.
    #[error("the password must be at least {min} characters")]
    TooShort {
        /// Minimum number of characters.
        min: usize,
    },
    /// Equal to the username.
    #[error("the password must not be the username")]
    SameAsUsername,
    /// Equal to the temporary password.
    #[error("the password must not be the temporary password")]
    SameAsTemporary,
    /// Equal to the current password.
    #[error("the new password must differ from the current one")]
    SameAsCurrent,
    /// The two entries differ.
    #[error("the two passwords do not match")]
    Mismatch,
}

/// Normalizes to NFC and rejects control characters, empty and over-long input.
pub fn normalize_password(raw: &str) -> Result<Zeroizing<String>, PasswordPolicyError> {
    if raw.len() > PASSWORD_MAX_BYTES {
        return Err(PasswordPolicyError::TooLong);
    }
    if raw.is_empty() {
        return Err(PasswordPolicyError::Empty);
    }
    // NFC output is at most three times as long as the input, so no reallocation leaves copies.
    let mut out = Zeroizing::new(String::with_capacity(raw.len().saturating_mul(3)));
    out.extend(raw.nfc());
    if out.len() > PASSWORD_MAX_BYTES {
        return Err(PasswordPolicyError::TooLong);
    }
    if out.chars().any(char::is_control) {
        return Err(PasswordPolicyError::ControlCharacter);
    }
    Ok(out)
}

/// Extra rules for a new, already normalized password.
pub fn check_new_password(new: &str, username: &Username) -> Result<(), PasswordPolicyError> {
    if new.chars().count() < PASSWORD_MIN_CHARS {
        return Err(PasswordPolicyError::TooShort {
            min: PASSWORD_MIN_CHARS,
        });
    }
    if new.eq_ignore_ascii_case(username.as_str()) {
        return Err(PasswordPolicyError::SameAsUsername);
    }
    Ok(())
}
