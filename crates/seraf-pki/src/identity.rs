//! Identities and the certificate profile that carries them.
//!
//! An identity certificate carries exactly one SAN, a URI
//! `seraf://identity/<runner|personal>/<lowercase uuid v4>`. The subject common name
//! is for display only and is never used for authorization.
//!
//! The id, kind and name types live in `seraf-core` and are re-exported here.

use rustls_pki_types::CertificateDer;
pub use seraf_core::{IdentityError, IdentityId, IdentityKind, IdentityName};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::client::ClientKeyAlgorithm;
use crate::error::PkiError;
use crate::serial::Serial;
use crate::time::{Validity, from_secs};
use crate::x509util::{ec_point, is_ecdsa_sha384};

/// Prefix of the identity URI.
pub const IDENTITY_URI_PREFIX: &str = "seraf://identity/";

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
    let kind: IdentityKind = kind.parse().map_err(|_| PkiError::MalformedIdentity)?;
    let id = id.parse().map_err(|_| PkiError::MalformedIdentity)?;
    if !kind.has_certificate() {
        return Err(PkiError::KindWithoutCertificate);
    }
    Ok((kind, id))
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
    fn a_uri_of_a_kind_without_a_certificate_is_refused() {
        let id: IdentityId = ID.parse().unwrap();
        assert_eq!(
            parse_identity_uri(&identity_uri(IdentityKind::Job, id)),
            Err(PkiError::KindWithoutCertificate)
        );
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
