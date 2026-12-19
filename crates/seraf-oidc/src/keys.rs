//! Issuer key sets (JWKS documents).

use std::fmt;

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256,
    RsaPublicKeyComponents,
};

use crate::b64;
use crate::error::{KeySetError, TokenError};
use crate::json::{self, JsonError, Object, Value};
use crate::rules::Algorithm;

/// Largest accepted key set document, in bytes.
pub const MAX_KEY_SET_BYTES: usize = 256 * 1024;
/// Most keys in one set.
pub const MAX_KEYS: usize = 32;
/// Longest accepted `kid`, in bytes.
pub const MAX_KEY_ID_BYTES: usize = 256;

const MIN_RSA_BITS: usize = 2048;
const MAX_RSA_BITS: usize = 8192;
/// Private members of RSA, EC and symmetric keys (RFC 7518). Any of them refuses the set.
const PRIVATE_MEMBERS: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "k"];

enum Material {
    Rsa {
        pkcs1: ParsedPublicKey,
        pss: ParsedPublicKey,
    },
    Ec(ParsedPublicKey),
}

struct Key {
    kid: String,
    alg: Option<String>,
    material: Material,
}

/// The public signing keys of one issuer.
///
/// Holds only RSA (2048 to 8192 bits) and EC P-256 keys that can verify signatures.
pub struct KeySet {
    keys: Vec<Key>,
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySet")
            .field("keys", &self.keys.len())
            .finish()
    }
}

impl KeySet {
    /// Parses a JWKS document.
    ///
    /// Keys of other types or curves, with `use` other than `sig`, with `key_ops`
    /// that lack `verify`, or without a `kid` are skipped. A malformed RSA or EC
    /// signing key, a private member in any key, or two usable keys with the same
    /// `kid` refuse the whole set, as does a set with no usable key.
    ///
    /// # Errors
    /// A [`KeySetError`] as described above.
    pub fn parse(bytes: &[u8]) -> Result<KeySet, KeySetError> {
        if bytes.len() > MAX_KEY_SET_BYTES {
            return Err(KeySetError::TooLarge);
        }
        let doc = json::parse(bytes).map_err(|e| match e {
            JsonError::Syntax => KeySetError::BadJson,
            JsonError::DuplicateKey => KeySetError::DuplicateMember,
            JsonError::Limit => KeySetError::JsonLimit,
        })?;
        let list = doc
            .as_object()
            .and_then(|o| o.get("keys"))
            .and_then(Value::as_array)
            .ok_or(KeySetError::BadShape)?;
        if list.len() > MAX_KEYS {
            return Err(KeySetError::TooManyKeys);
        }
        let mut objects: Vec<&Object> = Vec::with_capacity(list.len());
        for item in list {
            let obj = item.as_object().ok_or(KeySetError::BadShape)?;
            if PRIVATE_MEMBERS.iter().any(|m| obj.contains(m)) {
                return Err(KeySetError::PrivateMember);
            }
            objects.push(obj);
        }
        let mut keys: Vec<Key> = Vec::new();
        for obj in objects {
            if let Some(key) = parse_key(obj)? {
                if keys.iter().any(|k| k.kid == key.kid) {
                    return Err(KeySetError::DuplicateKeyId);
                }
                keys.push(key);
            }
        }
        if keys.is_empty() {
            return Err(KeySetError::NoUsableKey);
        }
        Ok(KeySet { keys })
    }

    /// Number of usable keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Always false: a key set has at least one usable key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Checks `signature` over `message` with the key named `kid`.
    pub(crate) fn verify(
        &self,
        kid: &str,
        alg: Algorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), TokenError> {
        let key = self
            .keys
            .iter()
            .find(|k| k.kid == kid)
            .ok_or(TokenError::UnknownKey)?;
        if let Some(key_alg) = &key.alg
            && key_alg != alg.name()
        {
            return Err(TokenError::KeyMismatch);
        }
        let parsed = match (&key.material, alg) {
            (Material::Rsa { pkcs1, .. }, Algorithm::Rs256) => pkcs1,
            (Material::Rsa { pss, .. }, Algorithm::Ps256) => pss,
            (Material::Ec(ec), Algorithm::Es256) => {
                if signature.len() != 64 {
                    return Err(TokenError::BadSignature);
                }
                ec
            }
            _ => return Err(TokenError::KeyMismatch),
        };
        parsed
            .verify_sig(message, signature)
            .map_err(|_| TokenError::BadSignature)
    }
}

/// Reads one key. `Ok(None)` means the key is skipped.
fn parse_key(obj: &Object) -> Result<Option<Key>, KeySetError> {
    let kty = obj.get("kty").and_then(Value::as_str);
    if !matches!(kty, Some("RSA" | "EC")) {
        return Ok(None);
    }
    if let Some(usage) = obj.get("use")
        && usage.as_str() != Some("sig")
    {
        return Ok(None);
    }
    if let Some(ops) = obj.get("key_ops") {
        let allows_verify = ops
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("verify")));
        if !allows_verify {
            return Ok(None);
        }
    }
    let Some(kid) = obj.get("kid").and_then(Value::as_str) else {
        return Ok(None);
    };
    if kid.is_empty() || kid.len() > MAX_KEY_ID_BYTES {
        return Ok(None);
    }
    let alg = match obj.get("alg") {
        None => None,
        Some(Value::Str(s)) => Some(s.clone()),
        Some(_) => return Err(KeySetError::MalformedKey),
    };
    let material = if kty == Some("RSA") {
        rsa_material(obj)?
    } else {
        match obj.get("crv") {
            Some(Value::Str(crv)) if crv != "P-256" => return Ok(None),
            Some(Value::Str(_)) => {}
            _ => return Err(KeySetError::MalformedKey),
        }
        ec_material(obj)?
    };
    Ok(Some(Key {
        kid: kid.to_owned(),
        alg,
        material,
    }))
}

fn member_bytes(obj: &Object, name: &str) -> Result<Vec<u8>, KeySetError> {
    obj.get(name)
        .and_then(Value::as_str)
        .and_then(|s| b64::decode(s.as_bytes()))
        .filter(|b| !b.is_empty())
        .ok_or(KeySetError::MalformedKey)
}

fn rsa_material(obj: &Object) -> Result<Material, KeySetError> {
    let n = member_bytes(obj, "n")?;
    let e = member_bytes(obj, "e")?;
    // Both are big-endian without leading zeros.
    if n[0] == 0 || e[0] == 0 {
        return Err(KeySetError::MalformedKey);
    }
    let bits = n.len() * 8 - n[0].leading_zeros() as usize;
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(KeySetError::MalformedKey);
    }
    // Odd, at least 3, and at most 33 bits.
    if e.len() > 5 {
        return Err(KeySetError::MalformedKey);
    }
    let exponent = e.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    if exponent < 3 || exponent % 2 == 0 || exponent >= 1u64 << 33 {
        return Err(KeySetError::MalformedKey);
    }
    let parts = RsaPublicKeyComponents { n: &n, e: &e };
    let pkcs1 = parts
        .to_parsed_public_key(&RSA_PKCS1_2048_8192_SHA256)
        .map_err(|_| KeySetError::MalformedKey)?;
    let pss = parts
        .to_parsed_public_key(&RSA_PSS_2048_8192_SHA256)
        .map_err(|_| KeySetError::MalformedKey)?;
    Ok(Material::Rsa { pkcs1, pss })
}

fn ec_material(obj: &Object) -> Result<Material, KeySetError> {
    let x = member_bytes(obj, "x")?;
    let y = member_bytes(obj, "y")?;
    if x.len() != 32 || y.len() != 32 {
        return Err(KeySetError::MalformedKey);
    }
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    let key = ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .map_err(|_| KeySetError::MalformedKey)?;
    Ok(Material::Ec(key))
}
