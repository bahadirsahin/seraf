//! Argon2id key derivation: passphrase to key-encryption key (KEK) and check value.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use blake2::Blake2bMac512;
use blake2::digest::array::Array;
use blake2::digest::typenum::U64;
use blake2::digest::{FixedOutput, KeyInit, Update};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::StoreError;
use crate::passphrase::Passphrase;

/// Stored identifier of Argon2id version 0x13.
pub(crate) const KDF_ARGON2ID_V19: u8 = 1;

/// Length of the salt Seraf generates.
pub(crate) const SALT_LEN: usize = 16;
/// Accepted salt lengths when reading a keystore.
pub(crate) const SALT_LEN_RANGE: std::ops::RangeInclusive<usize> = 16..=64;
/// Length of the stored passphrase check value.
pub(crate) const CHECK_LEN: usize = 32;

const MAX_M_KIB: i64 = 4 * 1024 * 1024; // 4 GiB
const MAX_T: i64 = 64;
const MAX_P: i64 = 16;

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl KdfParams {
    /// Parameters for new keystores: 128 MiB, 3 passes, 1 lane.
    pub const RECOMMENDED: Self = Self {
        m_kib: 131_072,
        t: 3,
        p: 1,
    };

    /// Very weak parameters that make tests fast. Never use outside tests.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub const fn insecure_for_tests() -> Self {
        Self {
            m_kib: 64,
            t: 1,
            p: 1,
        }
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

    /// Validates values read from the database against sanity bounds.
    pub(crate) fn from_stored(alg: i64, m: i64, t: i64, p: i64) -> Result<Self, StoreError> {
        if alg != i64::from(KDF_ARGON2ID_V19) {
            return Err(StoreError::KeystoreCorrupt);
        }
        if !(1..=MAX_P).contains(&p) || !(1..=MAX_T).contains(&t) {
            return Err(StoreError::KeystoreCorrupt);
        }
        // Argon2 needs at least 8 blocks per lane.
        if !(8 * p..=MAX_M_KIB).contains(&m) {
            return Err(StoreError::KeystoreCorrupt);
        }
        let conv = |v: i64| u32::try_from(v).map_err(|_| StoreError::KeystoreCorrupt);
        let params = Self {
            m_kib: conv(m)?,
            t: conv(t)?,
            p: conv(p)?,
        };
        // Reject anything the Argon2 implementation itself would refuse.
        params.to_argon2()?;
        Ok(params)
    }

    fn to_argon2(self) -> Result<Params, StoreError> {
        Params::new(self.m_kib, self.t, self.p, Some(64)).map_err(|_| StoreError::KeystoreCorrupt)
    }
}

/// The key-encryption key and the passphrase check value, both from one Argon2 run.
pub(crate) struct Kek {
    /// `[0]` is the AES-256 key, `[1]` is the check value stored in the database.
    parts: SecretBox<[[u8; 32]; 2]>,
}

impl Kek {
    /// The AES-256 key that wraps the master key.
    pub(crate) fn key(&self) -> &[u8; 32] {
        &self.parts.expose_secret()[0]
    }

    /// The check value to store.
    pub(crate) fn check_value(&self) -> [u8; CHECK_LEN] {
        self.parts.expose_secret()[1]
    }

    /// Compares the stored check value in constant time.
    pub(crate) fn matches(&self, stored: &[u8]) -> bool {
        stored.len() == CHECK_LEN && bool::from(self.parts.expose_secret()[1].ct_eq(stored))
    }
}

/// Derives the KEK and check value with Argon2id.
///
/// The Argon2 working memory is allocated here and zeroized afterwards: the
/// crate's own allocation frees it without clearing it.
pub(crate) fn derive_kek(
    passphrase: &Passphrase,
    salt: &[u8],
    params: KdfParams,
) -> Result<Kek, StoreError> {
    let argon2_params = params.to_argon2()?;
    let block_count = argon2_params.block_count();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);

    let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| StoreError::KdfMemory)?;
    blocks.resize(block_count, Block::new());

    let mut parts = SecretBox::new(Box::new([[0_u8; 32]; 2]));
    argon2
        .hash_password_into_with_memory(
            passphrase.as_bytes(),
            salt,
            parts.expose_secret_mut().as_flattened_mut(),
            blocks.as_mut_slice(),
        )
        .map_err(|_| StoreError::KeystoreCorrupt)?;
    Ok(Kek { parts })
}

const RECOVERY_KEK_LABEL: &[u8] = b"seraf/recovery-kek";

/// Keyed BLAKE2b-512 as a PRF: `BLAKE2b-512(key, lp8(label) | 0x01)`.
///
/// `out` receives the 64 output bytes directly, so no un-zeroized copy is left.
pub(crate) fn blake2b_prf(
    key: &[u8; 32],
    label: &[u8],
    out: &mut [u8; 64],
) -> Result<(), StoreError> {
    let label_len = u8::try_from(label.len()).map_err(|_| StoreError::Integrity)?;
    let mut mac = Blake2bMac512::new_from_slice(key).map_err(|_| StoreError::Integrity)?;
    mac.update(&[label_len]);
    mac.update(label);
    mac.update(&[0x01]);
    let out: &mut Array<u8, U64> = out.into();
    mac.finalize_into(out);
    Ok(())
}

/// Derives the recovery KEK and check value from the recovery key (ADR 0016).
pub(crate) fn derive_recovery_kek(key: &[u8; 32]) -> Result<Kek, StoreError> {
    let mut parts = SecretBox::new(Box::new([[0_u8; 32]; 2]));
    let out: &mut [u8; 64] = parts
        .expose_secret_mut()
        .as_flattened_mut()
        .try_into()
        .map_err(|_| StoreError::Integrity)?;
    blake2b_prf(key, RECOVERY_KEK_LABEL, out)?;
    Ok(Kek { parts })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        bytes.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
    }

    #[test]
    fn recommended_parameters_are_pinned() {
        let p = KdfParams::RECOMMENDED;
        assert_eq!(
            (p.memory_kib(), p.iterations(), p.parallelism()),
            (131_072, 3, 1)
        );
    }

    // Known-answer test. Cross-checked with OpenSSL's KDF (independent implementation):
    //   openssl kdf -keylen 64 -kdfopt pass:password -kdfopt salt:seraf-test-salt! \
    //     -kdfopt iter:1 -kdfopt memcost:64 -kdfopt lanes:1 -binary ARGON2ID | xxd -p -c 64
    // or with the reference CLI:
    //   printf %s password | argon2 seraf-test-salt! -id -t 1 -k 64 -p 1 -l 64 -r
    const KAT_HEX: &str = "cbaf1ff6d597e38097a1a096d8799c13b7780a922d311f0be3c60b552e884f311135f56cec338fe0453cdc307a8c8e70c20f09d463ae0680cfafd5438babfbdc";

    #[test]
    fn argon2id_known_answer() {
        let pass = Passphrase::from_bytes(b"password").unwrap();
        let kek = derive_kek(&pass, b"seraf-test-salt!", KdfParams::insecure_for_tests()).unwrap();
        let mut all = kek.key().to_vec();
        all.extend_from_slice(&kek.check_value());
        assert_eq!(hex(&all), KAT_HEX);
    }

    #[test]
    fn different_salt_gives_different_keys() {
        let pass = Passphrase::from_bytes(b"password").unwrap();
        let salt: [u8; 16] = crate::crypto::random().unwrap();
        let mut other_salt = salt;
        other_salt[15] ^= 1;
        let a = derive_kek(&pass, &salt, KdfParams::insecure_for_tests()).unwrap();
        let b = derive_kek(&pass, &other_salt, KdfParams::insecure_for_tests()).unwrap();
        assert_ne!(a.key(), b.key());
        assert!(!a.matches(&b.check_value()));
        assert!(a.matches(&a.check_value()));
        assert!(!a.matches(&a.check_value()[..31]));
    }

    #[test]
    fn stored_parameters_are_bounds_checked() {
        assert_eq!(
            KdfParams::from_stored(1, 131_072, 3, 1).unwrap(),
            KdfParams::RECOMMENDED
        );
        for (alg, m, t, p) in [
            (2, 64, 1, 1),
            (0, 64, 1, 1),
            (1, 7, 1, 1),
            (1, 15, 1, 2),
            (1, 4 * 1024 * 1024 + 1, 1, 1),
            (1, 1 << 40, 1, 1),
            (1, -1, 1, 1),
            (1, 64, 0, 1),
            (1, 64, 65, 1),
            (1, 64, 1, 0),
            (1, 64, 1, 17),
        ] {
            assert!(
                matches!(
                    KdfParams::from_stored(alg, m, t, p),
                    Err(StoreError::KeystoreCorrupt)
                ),
                "{alg} {m} {t} {p}"
            );
        }
        assert!(KdfParams::from_stored(1, 4 * 1024 * 1024, 64, 16).is_ok());
    }

    /// Timing of the recommended parameters. Run with
    /// `cargo test -p seraf-store --release -- --ignored kdf_timing --nocapture`.
    #[test]
    #[ignore = "slow: runs Argon2 with the recommended 128 MiB parameters"]
    fn kdf_timing_recommended() {
        let pass = Passphrase::from_bytes(b"password").unwrap();
        let start = std::time::Instant::now();
        let salt: [u8; 16] = crate::crypto::random().unwrap();
        derive_kek(&pass, &salt, KdfParams::RECOMMENDED).unwrap();
        let took = start.elapsed();
        println!("recommended Argon2id parameters took {took:?}");
        assert!(took.as_secs() < 10);
    }
}
