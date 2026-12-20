//! The TLS configuration of the client (ADR 0019, "TLS").
//!
//! TLS 1.3 only, aws-lc-rs, ALPN `h2`, no session resumption and no early data. Key
//! exchange prefers X25519MLKEM768 and still accepts X25519. The server's certificate
//! chain is verified only with ECDSA P-384 and SHA-384 (the CA's algorithm), against the
//! CA certificates in `ca.pem`, and its name is checked against the host of `server`.
//! This machine proves its key with a certificate from `credentials.pem`.

use std::sync::{Arc, Mutex, PoisonError};

use rustls::client::Resumption;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::version::TLS13;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use seraf_pki::{CaCertificate, CaPin, PkiError, verify_server_with_pin};
use webpki::aws_lc_rs::ECDSA_P384_SHA384;

/// What the client verifies: the server's chain and handshake signature are P-384 and
/// SHA-384 only, which is what the server's CA issues.
static CLIENT_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ECDSA_P384_SHA384],
    mapping: &[(SignatureScheme::ECDSA_NISTP384_SHA384, &[ECDSA_P384_SHA384])],
};

/// The crypto provider: aws-lc-rs with the restricted algorithms, and the TLS 1.3 suites
/// only (the ones that `default_provider` lists, in its order). The `tls12` feature of
/// rustls is compiled in for the request to GitHub, and its suites must not be here.
#[must_use]
pub fn provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.cipher_suites.retain(|s| s.tls13().is_some());
    provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519];
    provider.signature_verification_algorithms = CLIENT_ALGS;
    provider
}

/// What every client configuration of `seraf` shares: ALPN `h2`, no session resumption
/// and no early data.
fn finish(mut config: ClientConfig) -> Arc<ClientConfig> {
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Arc::new(config)
}

/// The client configuration of a machine: trust `roots`, and show the certificate `chain`
/// with its `signer`. There is no way to build it without a key, so a machine connection
/// can never go out without one.
///
/// # Errors
///
/// rustls refuses the protocol versions.
pub fn machine_config(
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    signer: Arc<dyn SigningKey>,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
            chain, signer,
        ))));
    Ok(finish(config))
}

/// What the pinned verifier learned, for the code that started the handshake.
#[derive(Debug, Default)]
struct Outcome {
    ca: Option<CaCertificate>,
    error: Option<PkiError>,
}

/// Reads what a [`PinnedVerifier`] concluded.
#[derive(Clone, Debug)]
pub struct PinHandle(Arc<Mutex<Outcome>>);

impl PinHandle {
    /// The CA the server presented that matches the pin, once a handshake has passed.
    #[must_use]
    pub fn pinned_ca(&self) -> Option<CaCertificate> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ca
            .clone()
    }

    /// Why the last handshake was refused, if the pin check refused it.
    #[must_use]
    pub fn refusal(&self) -> Option<PkiError> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).error
    }
}

/// Trusts a server whose chain holds a CA with the pinned public key and verifies to it
/// (ADR 0018). It is used by `seraf enroll` before this machine has a CA bundle: nothing
/// is sent to the server until this has passed.
#[derive(Debug)]
struct PinnedVerifier {
    pin: CaPin,
    outcome: Arc<Mutex<Outcome>>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut outcome = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        match verify_server_with_pin(end_entity, intermediates, server_name, &self.pin, now) {
            Ok(ca) => {
                outcome.ca = Some(ca);
                outcome.error = None;
                Ok(ServerCertVerified::assertion())
            }
            Err(e) => {
                outcome.ca = None;
                outcome.error = Some(e);
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ))
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &CLIENT_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        CLIENT_ALGS.supported_schemes()
    }
}

/// What a job trusts the server through. Only ever the server's own CA, never the public web
/// roots: those are for the request to GitHub alone ([`crate::github`]).
#[derive(Clone, Debug)]
pub enum Trust {
    /// The pin of the server's CA (`SERAF_CA_PIN`): the chain must hold a CA with this key.
    Pin(CaPin),
    /// The CA certificates of `ca.pem`, on a machine that is enrolled.
    Bundle(RootCertStore),
}

/// What checks the server's certificate on a job's connection. The same object is used by
/// [`job_config`], and tests ask it directly what it accepts.
///
/// # Errors
///
/// rustls refuses the roots.
pub fn job_verifier(
    trust: Trust,
) -> Result<(Arc<dyn ServerCertVerifier>, Option<PinHandle>), rustls::Error> {
    match trust {
        Trust::Pin(pin) => {
            let (verifier, handle) = pinned_verifier(pin);
            Ok((verifier, Some(handle)))
        }
        Trust::Bundle(roots) => {
            let verifier =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(provider()))
                    .build()
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
            Ok((verifier, None))
        }
    }
}

/// The client configuration of a job: no client certificate, and the server is trusted
/// through `trust`. There is no parameter for a key, so a job connection can never go out
/// with one. With a pin, the handle tells what the pin check concluded.
///
/// # Errors
///
/// rustls refuses the protocol versions.
pub fn job_config(trust: Trust) -> Result<(Arc<ClientConfig>, Option<PinHandle>), rustls::Error> {
    let (verifier, handle) = job_verifier(trust)?;
    let config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok((finish(config), handle))
}

/// The client configuration of `seraf enroll`: no client certificate, and the server is
/// trusted only through `pin`. The handle tells what the pin check concluded.
///
/// # Errors
///
/// rustls refuses the protocol versions.
pub fn pinned_config(pin: CaPin) -> Result<(Arc<ClientConfig>, PinHandle), rustls::Error> {
    let (verifier, handle) = pinned_verifier(pin);
    let config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok((finish(config), handle))
}

/// The verifier of a pinned connection, with the handle that reads its verdict.
fn pinned_verifier(pin: CaPin) -> (Arc<dyn ServerCertVerifier>, PinHandle) {
    let outcome = Arc::new(Mutex::new(Outcome::default()));
    let verifier = Arc::new(PinnedVerifier {
        pin,
        outcome: Arc::clone(&outcome),
    });
    (verifier, PinHandle(outcome))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::testing::{at, issue, new_ca, now_secs, write_dir};

    #[test]
    fn the_configuration_is_tls13_with_the_restricted_algorithms() {
        let tmp = tempfile::tempdir().unwrap();
        write_dir(
            tmp.path(),
            "localhost:8443",
            &issue(new_ca(now_secs()), now_secs()),
        );
        let (chain, key) = crate::credentials::load(tmp.path(), at(now_secs()))
            .unwrap()
            .into_tls();
        let config = machine_config(RootCertStore::empty(), chain, key).unwrap();
        assert!(config.alpn_protocols == [b"h2".to_vec()]);
        assert!(!config.enable_early_data);
        let p = provider();
        assert!(p.kx_groups.len() == 2);
        assert!(p.kx_groups[0].name() == rustls::NamedGroup::X25519MLKEM768);
        assert!(p.kx_groups[1].name() == rustls::NamedGroup::X25519);
        assert!(
            p.signature_verification_algorithms.supported_schemes()
                == vec![SignatureScheme::ECDSA_NISTP384_SHA384]
        );
        // Only TLS 1.3 suites are held, and they are the ones the default provider has: none
        // is added or left out.
        let suites = |p: &CryptoProvider| -> Vec<_> {
            p.cipher_suites
                .iter()
                .filter(|s| s.tls13().is_some())
                .map(rustls::SupportedCipherSuite::suite)
                .collect()
        };
        assert!(!p.cipher_suites.is_empty());
        assert!(p.cipher_suites.iter().all(|s| s.tls13().is_some()));
        assert!(suites(&p) == suites(&default_provider()));
        assert!(
            config
                .crypto_provider()
                .cipher_suites
                .iter()
                .all(|s| s.tls13().is_some())
        );
    }
}
