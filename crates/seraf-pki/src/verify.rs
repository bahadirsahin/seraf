//! Chain verification, done by the same library rustls uses (webpki).

use rustls_pki_types::{
    CertificateDer, ServerName, SignatureVerificationAlgorithm, TrustAnchor, UnixTime,
};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::ca::CaCertificate;
use crate::error::PkiError;
use crate::identity::{CertIdentity, parse_client_certificate};
use crate::pin::CaPin;

/// DER content of the `id-kp-serverAuth` OID (1.3.6.1.5.5.7.3.1).
const SERVER_AUTH_EKU: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

static ALGS: &[&dyn SignatureVerificationAlgorithm] = &[webpki::aws_lc_rs::ECDSA_P384_SHA384];

fn map_error(e: &webpki::Error) -> PkiError {
    use webpki::Error as E;
    match e {
        E::CertExpired { .. } => PkiError::Expired,
        E::CertNotValidYet { .. } => PkiError::NotYetValid,
        E::RequiredEkuNotFoundContext(_) => PkiError::WrongUsage,
        E::CertNotValidForName(_) => PkiError::WrongServerName,
        E::UnknownIssuer
        | E::InvalidSignatureForPublicKey
        | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_)
        | E::UnsupportedSignatureAlgorithmContext(_) => PkiError::UntrustedIssuer,
        _ => PkiError::InvalidCertificate,
    }
}

/// Fully verifies a client certificate: chain to one of `cas`, validity at `now`,
/// `clientAuth`, then the strict identity profile of [`parse_client_certificate`].
///
/// # Errors
///
/// [`PkiError::Expired`], [`PkiError::NotYetValid`], [`PkiError::UntrustedIssuer`],
/// [`PkiError::WrongUsage`], or [`PkiError::MalformedIdentity`].
pub fn verify_client_certificate(
    cas: &[CaCertificate],
    cert: &CertificateDer<'_>,
    now: UnixTime,
) -> Result<CertIdentity, PkiError> {
    let anchors: Vec<TrustAnchor<'_>> = cas
        .iter()
        .filter_map(|ca| anchor_from_trusted_cert(ca.der()).ok())
        .collect();
    let ee = EndEntityCert::try_from(cert).map_err(|_| PkiError::MalformedIdentity)?;
    ee.verify_for_usage(
        ALGS,
        &anchors,
        &[],
        now,
        KeyUsage::client_auth(),
        None,
        None,
    )
    .map_err(|e| map_error(&e))?;
    parse_client_certificate(cert)
}

/// Verifies a server's chain against a pinned CA key, before any token is sent.
///
/// The CA certificate must be in `intermediates` and its public key must hash to
/// `pin`. The leaf must chain to it, carry the `serverAuth` EKU (a leaf without any EKU is refused), be valid at `now`, and be
/// valid for `name`. Returns the CA certificate that matched.
///
/// # Errors
///
/// [`PkiError::PinMismatch`], [`PkiError::UntrustedIssuer`], [`PkiError::WrongUsage`],
/// [`PkiError::Expired`], [`PkiError::NotYetValid`] or [`PkiError::WrongServerName`].
pub fn verify_server_with_pin(
    ee: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    name: &ServerName<'_>,
    pin: &CaPin,
    now: UnixTime,
) -> Result<CaCertificate, PkiError> {
    let (index, ca) = intermediates
        .iter()
        .enumerate()
        .find_map(|(i, c)| {
            let (_, x) = X509Certificate::from_der(c.as_ref()).ok()?;
            if CaPin::of_spki_der(x.public_key().raw) != *pin {
                return None;
            }
            CaCertificate::from_der(c.as_ref()).ok().map(|ca| (i, ca))
        })
        .ok_or(PkiError::PinMismatch)?;
    ca.validity().check(now)?;
    let others: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != index)
        .map(|(_, c)| c.clone())
        .collect();
    let anchors = [anchor_from_trusted_cert(ca.der()).map_err(|_| PkiError::CaCertificate)?];
    let leaf = EndEntityCert::try_from(ee).map_err(|_| PkiError::InvalidCertificate)?;
    leaf.verify_for_usage(
        ALGS,
        &anchors,
        &others,
        now,
        KeyUsage::required(SERVER_AUTH_EKU),
        None,
        None,
    )
    .map_err(|e| map_error(&e))?;
    leaf.verify_is_valid_for_subject_name(name)
        .map_err(|e| map_error(&e))?;
    Ok(ca)
}
