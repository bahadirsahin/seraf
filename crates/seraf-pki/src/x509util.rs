//! Small shared helpers over x509-parser: the accepted key types and signatures.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, UnparsedPublicKey, VerificationAlgorithm,
};
use x509_parser::prelude::{AlgorithmIdentifier, SubjectPublicKeyInfo};

use crate::client::ClientKeyAlgorithm;

const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP384R1: &str = "1.3.132.0.34";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
/// Length of an uncompressed P-384 point.
pub(crate) const P384_POINT_LEN: usize = 97;
/// Length of an uncompressed P-256 point.
pub(crate) const P256_POINT_LEN: usize = 65;

/// The key algorithm and uncompressed point of an `id-ecPublicKey` key on P-384 or
/// P-256, else `None`.
pub(crate) fn ec_point<'a>(
    spki: &'a SubjectPublicKeyInfo<'_>,
) -> Option<(ClientKeyAlgorithm, &'a [u8])> {
    let alg = &spki.algorithm;
    if alg.algorithm.to_id_string() != OID_EC_PUBLIC_KEY {
        return None;
    }
    let curve = alg.parameters.as_ref()?.as_oid().ok()?.to_id_string();
    let (algorithm, len) = match curve.as_str() {
        OID_SECP384R1 => (ClientKeyAlgorithm::P384, P384_POINT_LEN),
        OID_PRIME256V1 => (ClientKeyAlgorithm::P256, P256_POINT_LEN),
        _ => return None,
    };
    if spki.subject_public_key.unused_bits != 0 {
        return None;
    }
    let point: &[u8] = &spki.subject_public_key.data;
    (point.len() == len && point.first() == Some(&0x04)).then_some((algorithm, point))
}

/// The uncompressed point of a P-384 key, else `None`.
pub(crate) fn p384_point<'a>(spki: &'a SubjectPublicKeyInfo<'_>) -> Option<&'a [u8]> {
    match ec_point(spki) {
        Some((ClientKeyAlgorithm::P384, p)) => Some(p),
        _ => None,
    }
}

/// True for exactly `ecdsa-with-SHA384` with absent parameters.
pub(crate) fn is_ecdsa_sha384(alg: &AlgorithmIdentifier<'_>) -> bool {
    alg.algorithm.to_id_string() == OID_ECDSA_SHA384 && alg.parameters.is_none()
}

/// True when `alg` is the one signature algorithm accepted with this key algorithm:
/// ecdsa-with-SHA384 for P-384, ecdsa-with-SHA256 for P-256, no parameters.
pub(crate) fn signature_matches_key(
    alg: &AlgorithmIdentifier<'_>,
    key: ClientKeyAlgorithm,
) -> bool {
    let want = match key {
        ClientKeyAlgorithm::P384 => OID_ECDSA_SHA384,
        ClientKeyAlgorithm::P256 => OID_ECDSA_SHA256,
    };
    alg.algorithm.to_id_string() == want && alg.parameters.is_none()
}

fn verify_with(
    alg: &'static dyn VerificationAlgorithm,
    point: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    UnparsedPublicKey::new(alg, point)
        .verify(message, signature)
        .is_ok()
}

/// Verifies an ASN.1 DER ECDSA signature made with the key's matching hash.
pub(crate) fn verify_ecdsa(
    key: ClientKeyAlgorithm,
    point: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    match key {
        ClientKeyAlgorithm::P384 => verify_with(&ECDSA_P384_SHA384_ASN1, point, message, signature),
        ClientKeyAlgorithm::P256 => verify_with(&ECDSA_P256_SHA256_ASN1, point, message, signature),
    }
}

/// Verifies an ASN.1 DER ECDSA P-384 / SHA-384 signature.
pub(crate) fn verify_p384(point: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify_ecdsa(ClientKeyAlgorithm::P384, point, message, signature)
}
