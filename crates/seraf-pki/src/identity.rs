//! Identities and the certificate profile that carries them.
//!
//! An identity certificate carries exactly one SAN, a URI
//! `seraf://identity/<runner|personal>/<lowercase uuid v4>`. The subject common name
//! is for display only and is never used for authorization.

use std::fmt;
use std::str::FromStr;

use rustls_pki_types::CertificateDer;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::client::ClientKeyAlgorithm;
use crate::error::PkiError;
use crate::serial::Serial;
use crate::time::{Validity, from_secs};
use crate::x509util::{ec_point, is_ecdsa_sha384};

/// Prefix of the identity URI.
pub const IDENTITY_URI_PREFIX: &str = "seraf://identity/";

/// Why an identity value was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// Not a lowercase UUID version 4.
    #[error("the identity id is not a lowercase UUID v4")]
    InvalidId,
    /// Not `runner` or `personal`.
    #[error("the identity kind is not known")]
    InvalidKind,
    /// Not 1 to 64 characters of `[A-Za-z0-9][A-Za-z0-9._-]*`.
    #[error("the identity name is not valid")]
    InvalidName,
}

/// A random identity id, shown as a lowercase UUID version 4.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityId([u8; 16]);

impl IdentityId {
    /// Draws a new id from the system random number generator.
    ///
    /// # Errors
    ///
    /// [`PkiError::Random`] if no random bytes are available.
    pub fn generate() -> Result<Self, PkiError> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| PkiError::Random)?;
        Ok(Self::from_random(bytes))
    }

    /// Builds an id from random bytes by setting the UUID version (4) and variant bits.
    #[must_use]
    pub const fn from_random(mut bytes: [u8; 16]) -> Self {
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self(bytes)
    }

    /// Reads a stored id back.
    ///
    /// # Errors
    ///
    /// [`IdentityError::InvalidId`] unless the bytes carry the UUID v4 bits.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, IdentityError> {
        if bytes[6] >> 4 == 4 && bytes[8] >> 6 == 0b10 {
            Ok(Self(bytes))
        } else {
            Err(IdentityError::InvalidId)
        }
    }

    /// The 16 id bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl fmt::Display for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityId({self})")
    }
}

impl FromStr for IdentityId {
    type Err = IdentityError;

    /// Strict: 36 characters, lowercase hex, hyphens at 8, 13, 18 and 23, version 4,
    /// variant 10xx. Nothing before or after.
    fn from_str(s: &str) -> Result<Self, IdentityError> {
        let b = s.as_bytes();
        if b.len() != 36 {
            return Err(IdentityError::InvalidId);
        }
        let mut out = [0_u8; 16];
        let mut nibbles = Vec::with_capacity(32);
        for (i, &c) in b.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return Err(IdentityError::InvalidId);
                }
            } else {
                nibbles.push(match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    _ => return Err(IdentityError::InvalidId),
                });
            }
        }
        for (slot, pair) in out.iter_mut().zip(nibbles.as_chunks::<2>().0) {
            *slot = (pair[0] << 4) | pair[1];
        }
        Self::from_bytes(out)
    }
}

/// What kind of party an identity is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityKind {
    /// A CI runner.
    Runner,
    /// A person using the CLI.
    Personal,
}

impl IdentityKind {
    /// The name used in the identity URI.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runner => "runner",
            Self::Personal => "personal",
        }
    }

    /// The code stored in the database and bound into token MACs: 1 or 2.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Runner => 1,
            Self::Personal => 2,
        }
    }

    /// Reads a stored code back.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Runner),
            2 => Some(Self::Personal),
            _ => None,
        }
    }
}

impl fmt::Display for IdentityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IdentityKind {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, IdentityError> {
        match s {
            "runner" => Ok(Self::Runner),
            "personal" => Ok(Self::Personal),
            _ => Err(IdentityError::InvalidKind),
        }
    }
}

/// A display name: 1 to 64 characters of `[A-Za-z0-9][A-Za-z0-9._-]*`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdentityName(String);

impl IdentityName {
    /// Longest name.
    pub const MAX_LEN: usize = 64;

    /// Validates a name.
    ///
    /// # Errors
    ///
    /// [`IdentityError::InvalidName`] if the name breaks the rules above.
    pub fn new(name: &str) -> Result<Self, IdentityError> {
        let mut chars = name.bytes();
        let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
        let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
        if first_ok && rest_ok && name.len() <= Self::MAX_LEN {
            Ok(Self(name.to_owned()))
        } else {
            Err(IdentityError::InvalidName)
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IdentityName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The identity URI for a kind and id.
#[must_use]
pub fn identity_uri(kind: IdentityKind, id: IdentityId) -> String {
    format!("{IDENTITY_URI_PREFIX}{kind}/{id}")
}

fn parse_identity_uri(uri: &str) -> Result<(IdentityKind, IdentityId), PkiError> {
    let rest = uri
        .strip_prefix(IDENTITY_URI_PREFIX)
        .ok_or(PkiError::MalformedIdentity)?;
    let (kind, id) = rest.split_once('/').ok_or(PkiError::MalformedIdentity)?;
    Ok((
        kind.parse().map_err(|_| PkiError::MalformedIdentity)?,
        id.parse().map_err(|_| PkiError::MalformedIdentity)?,
    ))
}

/// What a client certificate says about its holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertIdentity {
    /// The identity id from the URI SAN.
    pub id: IdentityId,
    /// The identity kind from the URI SAN.
    pub kind: IdentityKind,
    /// The algorithm of the subject key.
    pub algorithm: ClientKeyAlgorithm,
    /// The certificate serial.
    pub serial: Serial,
    /// The certificate's validity period.
    pub validity: Validity,
}

/// Parses a client certificate strictly, without checking its signature or the time.
///
/// Use it after rustls has verified the chain. The certificate must be X.509 v3 with a
/// P-384 or P-256 key and an ecdsa-with-SHA384 signature (by the CA), a 16-byte serial in the issued
/// range, `CA:FALSE`, key usage `digitalSignature` (no `keyCertSign`), extended key
/// usage exactly `clientAuth`, and exactly one SAN that is a well-formed identity URI.
///
/// # Errors
///
/// [`PkiError::MalformedIdentity`] for anything else.
pub fn parse_client_certificate(cert: &CertificateDer<'_>) -> Result<CertIdentity, PkiError> {
    fn bad<E>(_: E) -> PkiError {
        PkiError::MalformedIdentity
    }
    let (rest, x) = X509Certificate::from_der(cert.as_ref()).map_err(bad)?;
    if !rest.is_empty() || x.version().0 != 2 {
        return Err(PkiError::MalformedIdentity);
    }
    if !is_ecdsa_sha384(&x.signature_algorithm) || !is_ecdsa_sha384(&x.tbs_certificate.signature) {
        return Err(PkiError::MalformedIdentity);
    }
    let (algorithm, _) = ec_point(x.public_key()).ok_or(PkiError::MalformedIdentity)?;
    let serial =
        Serial::from_bytes(x.tbs_certificate.raw_serial()).ok_or(PkiError::MalformedIdentity)?;

    let bc = x
        .basic_constraints()
        .map_err(bad)?
        .ok_or(PkiError::MalformedIdentity)?;
    if bc.value.ca {
        return Err(PkiError::MalformedIdentity);
    }
    let ku = x
        .key_usage()
        .map_err(bad)?
        .ok_or(PkiError::MalformedIdentity)?;
    if !ku.value.digital_signature() || ku.value.key_cert_sign() {
        return Err(PkiError::MalformedIdentity);
    }
    let eku = x
        .extended_key_usage()
        .map_err(bad)?
        .ok_or(PkiError::MalformedIdentity)?
        .value;
    if !eku.client_auth
        || eku.any
        || eku.server_auth
        || eku.code_signing
        || eku.email_protection
        || eku.time_stamping
        || eku.ocsp_signing
        || !eku.other.is_empty()
    {
        return Err(PkiError::MalformedIdentity);
    }
    let san = x
        .subject_alternative_name()
        .map_err(bad)?
        .ok_or(PkiError::MalformedIdentity)?;
    let [GeneralName::URI(uri)] = san.value.general_names.as_slice() else {
        return Err(PkiError::MalformedIdentity);
    };
    let (kind, id) = parse_identity_uri(uri)?;

    let v = x.validity();
    Ok(CertIdentity {
        id,
        kind,
        algorithm,
        serial,
        validity: Validity {
            not_before: from_secs(v.not_before.timestamp()),
            not_after: from_secs(v.not_after.timestamp()),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d";

    #[test]
    fn id_round_trip_and_version_bits() {
        let id: IdentityId = ID.parse().unwrap();
        assert_eq!(id.to_string(), ID);
        let random = IdentityId::from_random([0xff; 16]);
        let text = random.to_string();
        assert_eq!(&text[14..15], "4");
        assert!(matches!(&text[19..20], "8" | "9" | "a" | "b"));
        assert_eq!(text.parse::<IdentityId>().unwrap(), random);
    }

    #[test]
    fn id_parsing_is_strict() {
        for bad in [
            "",
            &ID.to_uppercase(),
            "0b9e5c6a-3f0e-1d8e-9a51-7a3c2f1e4b6d",
            "0b9e5c6a-3f0e-4d8e-7a51-7a3c2f1e4b6d",
            "0b9e5c6a3f0e4d8e9a517a3c2f1e4b6d",
            &format!("{ID}0"),
            &format!("{ID}/"),
            &format!(" {ID}"),
            "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6%",
            "0b9e5c6a_3f0e-4d8e-9a51-7a3c2f1e4b6d",
        ] {
            assert!(bad.parse::<IdentityId>().is_err(), "{bad}");
        }
    }

    #[test]
    fn names() {
        for ok in ["a", "runner-01", "A.b_c-d", &"x".repeat(64)] {
            assert!(IdentityName::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-a",
            ".a",
            "_a",
            "a b",
            "a/b",
            "é",
            &"x".repeat(65),
            "a\n",
        ] {
            assert!(IdentityName::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn uri_parsing() {
        let id: IdentityId = ID.parse().unwrap();
        assert_eq!(
            parse_identity_uri(&identity_uri(IdentityKind::Runner, id)),
            Ok((IdentityKind::Runner, id))
        );
        for bad in [
            format!("seraf://identity/admin/{ID}"),
            format!("seraf://identity/Runner/{ID}"),
            format!("seraf://identity/runner/{ID}/x"),
            format!("seraf://identity/runner/{ID}?a=b"),
            format!("seraf://identity//{ID}"),
            format!("seraf://identity/runner%2F{ID}"),
            format!("SERAF://identity/runner/{ID}"),
            format!("https://identity/runner/{ID}"),
            "seraf://identity/runner".to_owned(),
        ] {
            assert_eq!(
                parse_identity_uri(&bad),
                Err(PkiError::MalformedIdentity),
                "{bad}"
            );
        }
    }
}
