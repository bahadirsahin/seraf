//! Certificate requests: verified, and reduced to the public key they carry.

use rcgen::SubjectPublicKeyInfo;
use rustls_pki_types::CertificateDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer;
use x509_parser::x509::X509Version;

use crate::client::ClientKeyAlgorithm;
use crate::error::PkiError;
use crate::time::MAX_CSR_LEN;
use crate::x509util::{ec_point, signature_matches_key, verify_ecdsa};

/// A certificate request whose signature has been verified.
///
/// Only the public key survives. The subject, attributes and requested extensions
/// are dropped, so a request cannot ask for CA rights, other usages or other names.
/// (rcgen's `CertificateSigningRequestParams::from_der` copies those requests into
/// the certificate, which is why it is not used.)
#[derive(Debug)]
pub struct VerifiedCsr {
    spki: SubjectPublicKeyInfo,
    point: Vec<u8>,
    algorithm: ClientKeyAlgorithm,
}

impl VerifiedCsr {
    /// Parses and verifies a DER certificate request.
    ///
    /// 1. At most [`MAX_CSR_LEN`] bytes, no trailing bytes, version 0.
    /// 2. The key must be `id-ecPublicKey` on secp384r1 or prime256v1 with an
    ///    uncompressed point.
    /// 3. The signature algorithm must be exactly the pair of that key: ecdsa-with-SHA384
    ///    for P-384, ecdsa-with-SHA256 for P-256, without parameters. Mixed pairs, P-521,
    ///    Ed25519, RSA and compressed points are refused.
    /// 4. The signature over the raw `CertificationRequestInfo` must verify.
    /// 5. Only the `SubjectPublicKeyInfo` is kept.
    ///
    /// # Errors
    ///
    /// [`PkiError::CsrTooLarge`], [`PkiError::CsrMalformed`], [`PkiError::UnsupportedKey`]
    /// or [`PkiError::CsrSignature`].
    pub fn from_der(der: &[u8]) -> Result<Self, PkiError> {
        if der.len() > MAX_CSR_LEN {
            return Err(PkiError::CsrTooLarge);
        }
        let (rest, csr) =
            X509CertificationRequest::from_der(der).map_err(|_| PkiError::CsrMalformed)?;
        if !rest.is_empty() || csr.certification_request_info.version != X509Version(0) {
            return Err(PkiError::CsrMalformed);
        }
        let info = &csr.certification_request_info;
        let (algorithm, point) = ec_point(&info.subject_pki).ok_or(PkiError::UnsupportedKey)?;
        if !signature_matches_key(&csr.signature_algorithm, algorithm) {
            return Err(PkiError::UnsupportedKey);
        }
        if csr.signature_value.unused_bits != 0
            || !verify_ecdsa(algorithm, point, info.raw, &csr.signature_value.data)
        {
            return Err(PkiError::CsrSignature);
        }
        let spki = SubjectPublicKeyInfo::from_der(info.subject_pki.raw)
            .map_err(|_| PkiError::CsrMalformed)?;
        Ok(Self {
            spki,
            point: point.to_vec(),
            algorithm,
        })
    }

    pub(crate) const fn spki(&self) -> &SubjectPublicKeyInfo {
        &self.spki
    }

    /// The key algorithm of the request.
    #[must_use]
    pub const fn algorithm(&self) -> ClientKeyAlgorithm {
        self.algorithm
    }

    /// The uncompressed public point (97 bytes for P-384, 65 for P-256).
    #[must_use]
    pub fn public_point(&self) -> &[u8] {
        &self.point
    }

    /// Whether `cert` carries the same public key as this request.
    ///
    /// Used at renewal to tell whether a client reused its key. Public keys
    /// are not secret, so the comparison need not be constant-time.
    ///
    /// # Errors
    ///
    /// [`PkiError::InvalidCertificate`] if `cert` is not a parsable certificate.
    pub fn has_same_key(&self, cert: &CertificateDer<'_>) -> Result<bool, PkiError> {
        let (rest, x) =
            X509Certificate::from_der(cert.as_ref()).map_err(|_| PkiError::InvalidCertificate)?;
        if !rest.is_empty() {
            return Err(PkiError::InvalidCertificate);
        }
        Ok(ec_point(x.public_key())
            .is_some_and(|(a, p)| a == self.algorithm && p == self.point.as_slice()))
    }
}
