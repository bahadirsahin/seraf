//! The client certificate verifier: the web PKI verifier, plus a log line for every
//! certificate it refuses (catalogue L8).

use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use seraf_core::format_utc;
use seraf_pki::parse_client_certificate;

use super::ratelimit::LogLimiter;

/// Wraps the real verifier. It accepts no certificate too (`Enroll` needs that), so the
/// handshake only fails for a certificate that was offered and is wrong.
#[derive(Debug)]
pub struct LoggingClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    /// Anyone who can reach the port can trigger these lines, so there is a limit.
    log: Arc<LogLimiter>,
}

impl LoggingClientVerifier {
    /// Wraps `inner`; the lines it logs go through `log`.
    #[must_use]
    pub fn new(inner: Arc<dyn ClientCertVerifier>, log: Arc<LogLimiter>) -> Self {
        Self { inner, log }
    }
}

/// What an operator is told about a refused certificate. Best effort: the certificate is
/// parsed without trusting it, only to name the identity.
fn describe(cert: &CertificateDer<'_>, err: &Error) -> String {
    let who = parse_client_certificate(cert).ok();
    let id = who.as_ref().map(|c| c.id.to_string());
    let cause = match err {
        Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        ) => {
            let at = who.as_ref().map_or_else(
                || "an unknown time".to_owned(),
                |c| {
                    format!(
                        "{} UTC",
                        format_utc(i64::try_from(c.validity.not_after.as_secs()).unwrap_or(0))
                    )
                },
            );
            format!(
                "client certificate expired at {at} (identity {}): the machine must enroll again with a new token",
                id.as_deref().unwrap_or("unknown")
            )
        }
        Error::InvalidCertificate(
            CertificateError::UnknownIssuer
            | CertificateError::UnhandledCriticalExtension
            | CertificateError::BadSignature
            | CertificateError::UnsupportedSignatureAlgorithmContext { .. }
            | CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. },
        ) => format!(
            "client certificate (identity {}) not signed by this CA: check the client's configuration",
            id.as_deref().unwrap_or("unknown")
        ),
        _ => format!(
            "client certificate (identity {}) refused: check the client's configuration, and upgrade the client if it is old",
            id.as_deref().unwrap_or("unknown")
        ),
    };
    match who {
        Some(c) => format!("{cause}; serial {}", c.serial),
        None => cause,
    }
}

impl ClientCertVerifier for LoggingClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
            .inspect_err(|e| {
                self.log.info(&format_args!(
                    "TLS handshake failed: {}",
                    describe(end_entity, e)
                ));
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner
            .verify_tls13_signature(message, cert, dss)
            .inspect_err(|_| {
                self.log.info(&format_args!(
                    "TLS handshake failed: client certificate (identity {}) did not prove its key with an accepted algorithm: upgrade the client",
                    parse_client_certificate(cert)
                        .map_or_else(|_| "unknown".to_owned(), |c| c.id.to_string())
                ));
            })
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}
