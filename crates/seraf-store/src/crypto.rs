//! Key wrapping and value encryption, byte-for-byte as ADR 0015 specifies.
//!
//! Wrapped master key, version 1 (61 bytes):
//! `0x01 | nonce (12) | ciphertext (32) | tag (16)`.
//!
//! Encrypted value, version 1 (93 + n bytes):
//! `0x01 | master_key_id (u32) | key_nonce (12) | wrapped data key (32) | key_tag (16)
//! | value_nonce (12) | ciphertext (n) | value_tag (16)`.

use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use seraf_core::MAX_VALUE_LEN;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::aad::{FORMAT_V1, data_key_aad, master_key_aad, recovery_wrap_aad, value_aad};
use crate::error::StoreError;
use crate::kdf::{KdfParams, Kek};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Size of a wrapped master key.
pub(crate) const WRAPPED_MASTER_KEY_LEN: usize = 1 + NONCE_LEN + KEY_LEN + TAG_LEN;
/// Bytes an encrypted value adds to the plaintext length.
pub(crate) const VALUE_OVERHEAD: usize =
    1 + 4 + NONCE_LEN + KEY_LEN + TAG_LEN + NONCE_LEN + TAG_LEN;

/// Fills a fresh array with random bytes from the operating system.
pub(crate) fn random<const N: usize>() -> Result<[u8; N], StoreError> {
    let mut out = [0_u8; N];
    getrandom::fill(&mut out).map_err(|_| StoreError::Random)?;
    Ok(out)
}

fn random_key() -> Result<SecretBox<[u8; KEY_LEN]>, StoreError> {
    let mut result = Ok(());
    let key = SecretBox::init_with_mut(|k: &mut [u8; KEY_LEN]| {
        result = getrandom::fill(k).map_err(|_| StoreError::Random);
    });
    result.map(|()| key)
}

/// The master key: 32 random bytes with a numeric id. Zeroized on drop.
pub(crate) struct MasterKey {
    id: u32,
    key: SecretBox<[u8; KEY_LEN]>,
}

impl MasterKey {
    /// Creates a new random master key.
    pub(crate) fn generate(id: u32) -> Result<Self, StoreError> {
        Ok(Self {
            id,
            key: random_key()?,
        })
    }

    pub(crate) const fn id(&self) -> u32 {
        self.id
    }

    /// Derives a 32-byte key for `label` from the master key (ADR 0016's PRF):
    /// bytes 0 to 31 of `BLAKE2b-512(key = master key, lp8(label) | 0x01)`.
    pub(crate) fn derive_key(&self, label: &[u8]) -> Result<SecretBox<[u8; KEY_LEN]>, StoreError> {
        let mut out = Zeroizing::new([0_u8; 64]);
        crate::kdf::blake2b_prf(self.key.expose_secret(), label, &mut out)?;
        let mut key = SecretBox::new(Box::new([0_u8; KEY_LEN]));
        key.expose_secret_mut()
            .copy_from_slice(out.first_chunk::<KEY_LEN>().ok_or(StoreError::Integrity)?);
        Ok(key)
    }

    /// A master key with known bytes, for known-answer tests.
    #[cfg(any(test, fuzzing))]
    pub(crate) fn from_bytes_for_tests(id: u32, bytes: [u8; KEY_LEN]) -> Self {
        Self {
            id,
            key: SecretBox::new(Box::new(bytes)),
        }
    }

    /// Constant-time comparison of the key bytes (not the id).
    pub(crate) fn same_key(&self, other: &Self) -> bool {
        bool::from(self.key.expose_secret().ct_eq(other.key.expose_secret()))
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey")
            .field("id", &self.id)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

fn encrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], StoreError> {
    let cipher = Aes256Gcm::new(key.into());
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), aad, InOutBuf::from(buf))
        .map_err(|_| StoreError::Integrity)?;
    Ok(tag.into())
}

fn decrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), StoreError> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt_inout_detached(nonce.into(), aad, InOutBuf::from(buf), tag.into())
        .map_err(|_| StoreError::Integrity)
}

/// Wraps the master key under the KEK. Produces the 61-byte version 1 blob.
pub(crate) fn wrap_master_key(
    kek: &Kek,
    mk: &MasterKey,
    params: KdfParams,
    salt: &[u8],
) -> Result<Vec<u8>, StoreError> {
    wrap_master_key_with(kek, mk, params, salt, &random()?)
}

fn wrap_master_key_with(
    kek: &Kek,
    mk: &MasterKey,
    params: KdfParams,
    salt: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, StoreError> {
    let aad = master_key_aad(mk.id, params, salt)?;
    wrap_key_v1(kek.key(), mk, &aad, nonce)
}

/// Unwraps a master key. Any failure to authenticate is [`StoreError::Integrity`].
pub(crate) fn unwrap_master_key(
    kek: &Kek,
    master_key_id: u32,
    params: KdfParams,
    salt: &[u8],
    blob: &[u8],
) -> Result<MasterKey, StoreError> {
    let aad = master_key_aad(master_key_id, params, salt)?;
    unwrap_key_v1(kek.key(), master_key_id, &aad, blob)
}

/// Wraps the master key under the recovery KEK (ADR 0016): the same 61-byte
/// layout as the passphrase wrap, with its own AAD label.
pub(crate) fn wrap_master_key_for_recovery(
    rkek: &Kek,
    mk: &MasterKey,
) -> Result<Vec<u8>, StoreError> {
    wrap_master_key_for_recovery_with(rkek, mk, &random()?)
}

fn wrap_master_key_for_recovery_with(
    rkek: &Kek,
    mk: &MasterKey,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, StoreError> {
    let aad = recovery_wrap_aad(mk.id)?;
    wrap_key_v1(rkek.key(), mk, &aad, nonce)
}

/// Unwraps the recovery wrap. Failures are as for [`unwrap_master_key`].
pub(crate) fn unwrap_master_key_for_recovery(
    rkek: &Kek,
    master_key_id: u32,
    blob: &[u8],
) -> Result<MasterKey, StoreError> {
    let aad = recovery_wrap_aad(master_key_id)?;
    unwrap_key_v1(rkek.key(), master_key_id, &aad, blob)
}

/// `0x01 | nonce (12) | ciphertext (32) | tag (16)`.
fn wrap_key_v1(
    kek: &[u8; KEY_LEN],
    mk: &MasterKey,
    aad: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, StoreError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(WRAPPED_MASTER_KEY_LEN));
    buf.push(FORMAT_V1);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(mk.key.expose_secret());
    let tag = encrypt_in_place(kek, nonce, aad, &mut buf[1 + NONCE_LEN..])?;
    buf.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *buf))
}

fn unwrap_key_v1(
    kek: &[u8; KEY_LEN],
    master_key_id: u32,
    aad: &[u8],
    blob: &[u8],
) -> Result<MasterKey, StoreError> {
    let [version, rest @ ..] = blob else {
        return Err(StoreError::Integrity);
    };
    if blob.len() != WRAPPED_MASTER_KEY_LEN {
        return Err(StoreError::Integrity);
    }
    if *version != FORMAT_V1 {
        return Err(StoreError::UnsupportedFormat(*version));
    }
    let (nonce, rest) = rest.split_at(NONCE_LEN);
    let (ciphertext, tag) = rest.split_at(KEY_LEN);
    let nonce = to_array::<NONCE_LEN>(nonce)?;
    let tag = to_array::<TAG_LEN>(tag)?;
    let mut key = SecretBox::new(Box::new([0_u8; KEY_LEN]));
    key.expose_secret_mut().copy_from_slice(ciphertext);
    decrypt_in_place(kek, &nonce, aad, key.expose_secret_mut(), &tag)?;
    Ok(MasterKey {
        id: master_key_id,
        key,
    })
}

fn to_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], StoreError> {
    bytes.try_into().map_err(|_| StoreError::Integrity)
}

/// Encrypts a value under a fresh data key, wrapped by the master key.
///
/// `context` is the output of [`crate::aad::variable_context`].
pub(crate) fn seal_value(
    mk: &MasterKey,
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let dek = random_key()?;
    seal_value_with(
        mk,
        dek.expose_secret(),
        &random()?,
        &random()?,
        context,
        plaintext,
    )
}

fn seal_value_with(
    mk: &MasterKey,
    dek: &[u8; KEY_LEN],
    key_nonce: &[u8; NONCE_LEN],
    value_nonce: &[u8; NONCE_LEN],
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreError> {
    if plaintext.len() > MAX_VALUE_LEN {
        return Err(StoreError::Integrity);
    }
    let key_aad = data_key_aad(mk.id, context)?;
    let val_aad = value_aad(mk.id, context)?;

    // Sized up front: it must never reallocate while plaintext is inside.
    let mut buf = Zeroizing::new(Vec::with_capacity(VALUE_OVERHEAD + plaintext.len()));
    buf.push(FORMAT_V1);
    buf.extend_from_slice(&mk.id.to_be_bytes());

    buf.extend_from_slice(key_nonce);
    let start = buf.len();
    buf.extend_from_slice(dek);
    let tag = encrypt_in_place(
        mk.key.expose_secret(),
        key_nonce,
        &key_aad,
        &mut buf[start..],
    )?;
    buf.extend_from_slice(&tag);

    buf.extend_from_slice(value_nonce);
    let start = buf.len();
    buf.extend_from_slice(plaintext);
    let tag = encrypt_in_place(dek, value_nonce, &val_aad, &mut buf[start..])?;
    buf.extend_from_slice(&tag);

    debug_assert_eq!(buf.len(), VALUE_OVERHEAD + plaintext.len());
    Ok(std::mem::take(&mut *buf))
}

/// Decrypts a value blob.
///
/// # Errors
///
/// [`StoreError::Integrity`] for a malformed blob or a failed authentication,
/// [`StoreError::UnsupportedFormat`] for an unknown version byte and
/// [`StoreError::UnknownMasterKey`] if the blob names another master key.
pub(crate) fn open_value(
    mk: &MasterKey,
    context: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    if blob.len() < VALUE_OVERHEAD || blob.len() > VALUE_OVERHEAD + MAX_VALUE_LEN {
        return Err(StoreError::Integrity);
    }
    if blob[0] != FORMAT_V1 {
        return Err(StoreError::UnsupportedFormat(blob[0]));
    }
    let blob_mk_id = u32::from_be_bytes(to_array::<4>(&blob[1..5])?);
    if blob_mk_id != mk.id {
        return Err(StoreError::UnknownMasterKey(blob_mk_id));
    }
    let key_nonce = to_array::<NONCE_LEN>(&blob[5..17])?;
    let key_tag = to_array::<TAG_LEN>(&blob[49..65])?;
    let value_nonce = to_array::<NONCE_LEN>(&blob[65..77])?;
    let value_tag = to_array::<TAG_LEN>(&blob[blob.len() - TAG_LEN..])?;

    let key_aad = data_key_aad(mk.id, context)?;
    let val_aad = value_aad(mk.id, context)?;

    let mut dek = SecretBox::new(Box::new([0_u8; KEY_LEN]));
    dek.expose_secret_mut().copy_from_slice(&blob[17..49]);
    decrypt_in_place(
        mk.key.expose_secret(),
        &key_nonce,
        &key_aad,
        dek.expose_secret_mut(),
        &key_tag,
    )?;

    let mut value = Zeroizing::new(blob[77..blob.len() - TAG_LEN].to_vec());
    decrypt_in_place(
        dek.expose_secret(),
        &value_nonce,
        &val_aad,
        &mut value,
        &value_tag,
    )?;
    Ok(value)
}

/// Re-encrypts a value blob from `old` to `new` under the same `context`: the plaintext is
/// opened, then sealed under a fresh data key. The associated data binds the master key id, so
/// re-wrapping the data key alone would not authenticate (ADR 0015). The plaintext lives in a
/// zeroizing buffer for the duration of the call only.
///
/// # Errors
///
/// As [`open_value`] for the old blob, and [`StoreError::Random`] if no fresh key is available.
pub(crate) fn reseal_value(
    old: &MasterKey,
    new: &MasterKey,
    context: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let plain = open_value(old, context, blob)?;
    seal_value(new, context, &plain)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::collections::HashSet;

    use proptest::prelude::*;
    use seraf_core::{Scope, VariableName};

    use super::*;
    use crate::aad::{VariableContext, variable_context};
    use crate::kdf::derive_kek;
    use crate::passphrase::Passphrase;

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        bytes.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn fixed_mk(id: u32, fill: u8) -> MasterKey {
        let mut key = SecretBox::new(Box::new([0_u8; 32]));
        key.expose_secret_mut().fill(fill);
        MasterKey { id, key }
    }

    fn kek() -> Kek {
        let pass = Passphrase::from_bytes(b"password").unwrap();
        let salt: [u8; 16] = random().unwrap();
        derive_kek(&pass, &salt, KdfParams::insecure_for_tests()).unwrap()
    }

    fn ctx_bytes(secured: bool, version: u32, name: &str) -> Vec<u8> {
        let n = VariableName::new(name).unwrap();
        variable_context(&VariableContext {
            scope: Scope::Environment,
            repository_id: 5,
            environment_id: 9,
            repository_slug: "web",
            environment_name: "prod",
            secured,
            version,
            name: &n,
        })
        .unwrap()
    }

    /// AES-256-GCM test case 16 from the original GCM specification.
    #[test]
    fn aes_gcm_primitive_matches_the_published_vector() {
        let key: [u8; 32] =
            unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
        let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut buf = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let tag = encrypt_in_place(&key, &nonce, &aad, &mut buf).unwrap();
        assert_eq!(
            hex(&buf),
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        );
        assert_eq!(hex(&tag), "76fc6ece0f4e1768cddf8853bb2d551b");
        decrypt_in_place(&key, &nonce, &aad, &mut buf, &tag).unwrap();
    }

    // Both layout vectors pin the format against accidental change. The AES-GCM primitive
    // itself is checked against a published vector above; the field offsets are asserted
    // structurally.
    #[test]
    fn value_blob_layout_known_answer() {
        let mk = fixed_mk(7, 0x11);
        let ctx = ctx_bytes(true, 2, "DB_PASSWORD");
        let blob =
            seal_value_with(&mk, &[0x22; 32], &[0x33; 12], &[0x44; 12], &ctx, b"s3cr3t").unwrap();
        assert_eq!(blob.len(), 93 + 6);
        assert_eq!(blob[0], 1);
        assert_eq!(&blob[1..5], &7_u32.to_be_bytes());
        assert_eq!(&blob[5..17], &[0x33; 12]);
        assert_eq!(&blob[65..77], &[0x44; 12]);
        assert_eq!(
            hex(&blob),
            "0100000007333333333333333333333333a6a17064e8b0570e909ac94f8509c10a24ea2d16a8fba78eda682ba781aca808a1e7cfc3526161b31c88a1551a1052e5444444444444444444444444e13cc611d157878b41fdb9e8deb47ec196870881fed1"
        );
        assert_eq!(&*open_value(&mk, &ctx, &blob).unwrap(), b"s3cr3t");
    }

    #[test]
    fn wrapped_master_key_layout_known_answer() {
        let mk = fixed_mk(1, 0x55);
        let salt = b"seraf-test-salt!";
        // Known-answer test: the KEK must be fixed too, so it is derived from
        // this fixed test salt rather than from the random-salt `kek()` helper.
        let pass = Passphrase::from_bytes(b"password").unwrap();
        let fixed_kek = derive_kek(&pass, salt, KdfParams::insecure_for_tests()).unwrap();
        let blob = wrap_master_key_with(
            &fixed_kek,
            &mk,
            KdfParams::insecure_for_tests(),
            salt,
            &[0x66; 12],
        )
        .unwrap();
        assert_eq!(blob.len(), 61);
        assert_eq!(blob[0], 1);
        assert_eq!(&blob[1..13], &[0x66; 12]);
        assert_eq!(
            hex(&blob),
            "016666666666666666666666660799286cec68a40327760db1afa073e7436b11cd09531721454d1c08ffb0dd2eae8403ce0b249700b6d8f063453beae6"
        );
    }

    /// The key is bytes 0x00..=0x1f, the one of the recovery known-answer tests.
    fn kat_recovery_kek() -> Kek {
        let mut key = [0_u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        crate::kdf::derive_recovery_kek(&key).unwrap()
    }

    // The recovery wrap has the layout of the passphrase wrap but its own KEK and AAD. The
    // KEK (7e2969a9...) and the AAD (1373657261662f...) are cross-checked against Python's
    // hashlib.blake2b in the `recovery` and `aad` tests; AES-GCM against the published vector.
    // The expected bytes were computed once with this implementation and are pinned here.
    #[test]
    fn recovery_wrap_layout_known_answer() {
        let rkek = kat_recovery_kek();
        let blob =
            wrap_master_key_for_recovery_with(&rkek, &fixed_mk(1, 0x55), &[0x66; 12]).unwrap();
        assert_eq!(blob.len(), 61);
        assert_eq!(blob[0], 1);
        assert_eq!(&blob[1..13], &[0x66; 12]);
        assert_eq!(
            hex(&blob),
            "0166666666666666666666666697705eedd16581ffe6af7634cded63c000cb7a3e051f2bd4c8917b1aced98476039a52ac0de9aa0ef8008d7a406111fe"
        );
        let back = unwrap_master_key_for_recovery(&rkek, 1, &blob).unwrap();
        assert!(back.same_key(&fixed_mk(1, 0x55)));
    }

    #[test]
    fn recovery_wrap_roundtrip_and_tamper() {
        let mk = MasterKey::generate(3).unwrap();
        let rkek = crate::kdf::derive_recovery_kek(&random().unwrap()).unwrap();
        let blob = wrap_master_key_for_recovery(&rkek, &mk).unwrap();
        assert_eq!(blob.len(), WRAPPED_MASTER_KEY_LEN);
        let back = unwrap_master_key_for_recovery(&rkek, 3, &blob).unwrap();
        assert!(back.same_key(&mk));
        assert_eq!(back.id(), 3);

        for i in 0..blob.len() {
            for bit in 0..8 {
                let mut bad = blob.clone();
                bad[i] ^= 1 << bit;
                let err = unwrap_master_key_for_recovery(&rkek, 3, &bad).unwrap_err();
                if i == 0 {
                    assert!(matches!(err, StoreError::UnsupportedFormat(_)), "byte 0");
                } else {
                    assert!(matches!(err, StoreError::Integrity), "byte {i} bit {bit}");
                }
            }
        }
        for len in 0..blob.len() {
            assert!(unwrap_master_key_for_recovery(&rkek, 3, &blob[..len]).is_err());
        }
        let mut long = blob.clone();
        long.push(0);
        assert!(unwrap_master_key_for_recovery(&rkek, 3, &long).is_err());
        // The master key id is bound.
        assert!(unwrap_master_key_for_recovery(&rkek, 4, &blob).is_err());
        // Another recovery key does not open it.
        let other = crate::kdf::derive_recovery_kek(&random().unwrap()).unwrap();
        assert!(unwrap_master_key_for_recovery(&other, 3, &blob).is_err());
    }

    #[test]
    fn passphrase_and_recovery_wraps_are_not_interchangeable() {
        let mk = MasterKey::generate(1).unwrap();
        let params = KdfParams::insecure_for_tests();
        let salt: [u8; 16] = random().unwrap();
        // The same KEK on both sides, so only the AAD tells the wraps apart.
        let kek = kek();
        let passphrase_wrap = wrap_master_key(&kek, &mk, params, &salt).unwrap();
        assert!(unwrap_master_key_for_recovery(&kek, 1, &passphrase_wrap).is_err());
        let recovery_wrap = wrap_master_key_for_recovery(&kek, &mk).unwrap();
        assert!(unwrap_master_key(&kek, 1, params, &salt, &recovery_wrap).is_err());
    }

    #[test]
    fn master_key_roundtrip_and_tamper() {
        let mk = MasterKey::generate(3).unwrap();
        let params = KdfParams::insecure_for_tests();
        let salt: [u8; 16] = random().unwrap();
        let kek = kek();
        let blob = wrap_master_key(&kek, &mk, params, &salt).unwrap();
        assert_eq!(blob.len(), WRAPPED_MASTER_KEY_LEN);
        let back = unwrap_master_key(&kek, 3, params, &salt, &blob).unwrap();
        assert!(back.same_key(&mk));
        assert_eq!(back.id(), 3);

        // Every byte, every bit.
        for i in 0..blob.len() {
            for bit in 0..8 {
                let mut bad = blob.clone();
                bad[i] ^= 1 << bit;
                let err = unwrap_master_key(&kek, 3, params, &salt, &bad).unwrap_err();
                if i == 0 {
                    assert!(matches!(err, StoreError::UnsupportedFormat(_)), "byte 0");
                } else {
                    assert!(matches!(err, StoreError::Integrity), "byte {i} bit {bit}");
                }
            }
        }
        // Truncation and extension.
        for len in 0..blob.len() {
            assert!(unwrap_master_key(&kek, 3, params, &salt, &blob[..len]).is_err());
        }
        let mut long = blob.clone();
        long.push(0);
        assert!(unwrap_master_key(&kek, 3, params, &salt, &long).is_err());

        // Every AAD parameter is bound.
        assert!(unwrap_master_key(&kek, 4, params, &salt, &blob).is_err());
        let other = KdfParams::from_stored(1, 128, 1, 1).unwrap();
        assert!(unwrap_master_key(&kek, 3, other, &salt, &blob).is_err());
        let other = KdfParams::from_stored(1, 64, 2, 1).unwrap();
        assert!(unwrap_master_key(&kek, 3, other, &salt, &blob).is_err());
        let other = KdfParams::from_stored(1, 64, 1, 2).unwrap();
        assert!(unwrap_master_key(&kek, 3, other, &salt, &blob).is_err());
        let mut other_salt = salt;
        other_salt[0] ^= 1;
        assert!(unwrap_master_key(&kek, 3, params, &other_salt, &blob).is_err());
        let mut longer_salt = salt.to_vec();
        longer_salt.push(salt[0]);
        assert!(unwrap_master_key(&kek, 3, params, &longer_salt, &blob).is_err());
    }

    #[test]
    fn roundtrip_and_overhead() {
        let mk = MasterKey::generate(1).unwrap();
        let ctx = ctx_bytes(false, 1, "LOG_LEVEL");
        for n in [0, 1, 15, 16, 17, 4096] {
            let plain = vec![0xa5; n];
            let blob = seal_value(&mk, &ctx, &plain).unwrap();
            assert_eq!(blob.len(), 93 + n);
            assert_eq!(&*open_value(&mk, &ctx, &blob).unwrap(), &plain);
        }
    }

    #[test]
    fn maximum_value_roundtrips_and_larger_is_refused() {
        let mk = MasterKey::generate(1).unwrap();
        let ctx = ctx_bytes(false, 1, "BIG");
        let plain = vec![1_u8; MAX_VALUE_LEN];
        let blob = seal_value(&mk, &ctx, &plain).unwrap();
        assert_eq!(&*open_value(&mk, &ctx, &blob).unwrap(), &plain);
        assert!(seal_value(&mk, &ctx, &vec![1_u8; MAX_VALUE_LEN + 1]).is_err());
        let mut too_big = blob.clone();
        too_big.push(0);
        assert!(matches!(
            open_value(&mk, &ctx, &too_big),
            Err(StoreError::Integrity)
        ));
    }

    #[test]
    fn every_bit_flip_is_detected() {
        let mk = MasterKey::generate(0x0102_0304).unwrap();
        let ctx = ctx_bytes(true, 1, "TOKEN");
        let blob = seal_value(&mk, &ctx, b"some secret value").unwrap();
        for i in 0..blob.len() {
            for bit in 0..8 {
                let mut bad = blob.clone();
                bad[i] ^= 1 << bit;
                let err = open_value(&mk, &ctx, &bad).unwrap_err();
                match i {
                    0 => assert!(matches!(err, StoreError::UnsupportedFormat(_)), "byte 0"),
                    1..=4 => assert!(matches!(err, StoreError::UnknownMasterKey(_)), "byte {i}"),
                    _ => assert!(matches!(err, StoreError::Integrity), "byte {i} bit {bit}"),
                }
            }
        }
    }

    #[test]
    fn every_truncation_fails() {
        let mk = MasterKey::generate(1).unwrap();
        let ctx = ctx_bytes(true, 1, "TOKEN");
        let blob = seal_value(&mk, &ctx, b"abcdef").unwrap();
        for len in 0..blob.len() {
            assert!(open_value(&mk, &ctx, &blob[..len]).is_err(), "len {len}");
        }
        assert!(open_value(&mk, &ctx, &[]).is_err());
    }

    #[test]
    fn each_context_field_is_bound() {
        let mk = MasterKey::generate(1).unwrap();
        let name = VariableName::new("TOKEN").unwrap();
        let other_name = VariableName::new("TOKEN2").unwrap();
        let base = VariableContext {
            scope: Scope::Environment,
            repository_id: 5,
            environment_id: 9,
            repository_slug: "web",
            environment_name: "prod",
            secured: true,
            version: 3,
            name: &name,
        };
        let seal = |c: &VariableContext<'_>| {
            seal_value(&mk, &variable_context(c).unwrap(), b"value").unwrap()
        };
        let blob = seal(&base);
        let opens =
            |c: &VariableContext<'_>| open_value(&mk, &variable_context(c).unwrap(), &blob).is_ok();
        assert!(opens(&base));
        assert!(!opens(&VariableContext {
            scope: Scope::Repository,
            ..base
        }));
        assert!(!opens(&VariableContext {
            scope: Scope::Global,
            ..base
        }));
        assert!(!opens(&VariableContext {
            repository_id: 6,
            ..base
        }));
        assert!(!opens(&VariableContext {
            environment_id: 10,
            ..base
        }));
        assert!(!opens(&VariableContext {
            repository_slug: "other",
            ..base
        }));
        assert!(!opens(&VariableContext {
            environment_name: "staging",
            ..base
        }));
        assert!(!opens(&VariableContext {
            secured: false,
            ..base
        }));
        assert!(!opens(&VariableContext { version: 4, ..base }));
        assert!(!opens(&VariableContext {
            name: &other_name,
            ..base
        }));
    }

    #[test]
    fn a_different_master_key_with_the_same_id_fails() {
        let a = MasterKey::generate(1).unwrap();
        let b = MasterKey::generate(1).unwrap();
        let ctx = ctx_bytes(false, 1, "X");
        let blob = seal_value(&a, &ctx, b"v").unwrap();
        assert!(matches!(
            open_value(&b, &ctx, &blob),
            Err(StoreError::Integrity)
        ));
        let c = MasterKey::generate(2).unwrap();
        assert!(matches!(
            open_value(&c, &ctx, &blob),
            Err(StoreError::UnknownMasterKey(1))
        ));
    }

    #[test]
    fn reseal_moves_a_value_to_the_new_key_with_a_fresh_data_key() {
        let old = MasterKey::generate(1).unwrap();
        let new = MasterKey::generate(2).unwrap();
        let ctx = ctx_bytes(true, 3, "TOKEN");
        let blob = seal_value(&old, &ctx, b"secret").unwrap();
        let fresh = reseal_value(&old, &new, &ctx, &blob).unwrap();
        assert_eq!(&fresh[1..5], &2_u32.to_be_bytes());
        assert_eq!(&*open_value(&new, &ctx, &fresh).unwrap(), b"secret");
        assert!(matches!(
            open_value(&old, &ctx, &fresh),
            Err(StoreError::UnknownMasterKey(2))
        ));
        // A fresh data key and nonces: nothing but the layout is shared.
        assert_ne!(&blob[5..49], &fresh[5..49]);
        assert_eq!(blob.len(), fresh.len());
    }

    #[test]
    fn reseal_refuses_a_blob_that_does_not_open() {
        let old = MasterKey::generate(1).unwrap();
        let new = MasterKey::generate(2).unwrap();
        let ctx = ctx_bytes(false, 1, "X");
        let mut blob = seal_value(&old, &ctx, b"v").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert!(reseal_value(&old, &new, &ctx, &blob).is_err());
        let other = ctx_bytes(false, 2, "X");
        let good = seal_value(&old, &ctx, b"v").unwrap();
        assert!(reseal_value(&old, &new, &other, &good).is_err());
    }

    #[test]
    fn nonces_and_keys_are_never_reused() {
        let mk = MasterKey::generate(1).unwrap();
        let ctx = ctx_bytes(false, 1, "X");
        let mut key_nonces = HashSet::new();
        let mut value_nonces = HashSet::new();
        let mut wrapped_keys = HashSet::new();
        let mut ciphertexts = HashSet::new();
        for _ in 0..10_000 {
            let blob = seal_value(&mk, &ctx, b"same input every time").unwrap();
            key_nonces.insert(blob[5..17].to_vec());
            wrapped_keys.insert(blob[17..49].to_vec());
            value_nonces.insert(blob[65..77].to_vec());
            ciphertexts.insert(blob[77..blob.len() - 16].to_vec());
        }
        assert_eq!(key_nonces.len(), 10_000);
        assert_eq!(value_nonces.len(), 10_000);
        assert_eq!(wrapped_keys.len(), 10_000);
        assert_eq!(ciphertexts.len(), 10_000);
    }

    #[test]
    fn master_key_debug_is_redacted() {
        let mk = fixed_mk(1, 0xab);
        let shown = format!("{mk:?}");
        assert!(shown.contains("REDACTED"));
        assert!(!shown.contains("171")); // 0xab
        assert!(!shown.contains("ab"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn seal_then_open_roundtrips(
            plain in proptest::collection::vec(any::<u8>(), 0..4096),
            scope in 0_u8..3,
            repo in any::<u64>(),
            env in any::<u64>(),
            secured in any::<bool>(),
            version in any::<u32>(),
            name in "[A-Za-z_][A-Za-z0-9_]{0,127}",
        ) {
            let scope = match scope { 0 => Scope::Global, 1 => Scope::Repository, _ => Scope::Environment };
            let name = VariableName::new(name).unwrap();
            let ctx = variable_context(&VariableContext {
                scope, repository_id: repo, environment_id: env, repository_slug: "web", environment_name: "prod", secured, version, name: &name,
            }).unwrap();
            let mk = MasterKey::generate(1).unwrap();
            let blob = seal_value(&mk, &ctx, &plain).unwrap();
            prop_assert_eq!(blob.len(), 93 + plain.len());
            let back = open_value(&mk, &ctx, &blob).unwrap();
            prop_assert_eq!(&*back, &plain);
        }
    }
}
