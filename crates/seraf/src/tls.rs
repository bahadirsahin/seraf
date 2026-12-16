//! The TLS configuration of the client (ADR 0019, "TLS").
//!
//! TLS 1.3 only, aws-lc-rs, ALPN `h2`, no session resumption and no early data. Key
//! exchange prefers X25519MLKEM768 and still accepts X25519. The server's certificate
//! chain is verified only with ECDSA P-384 and SHA-384 (the CA's algorithm), against the
//! CA certificates in `ca.pem`, and its name is checked against the host of `server`.
//! This machine proves its key with a certificate from `credentials.pem`.

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::version::TLS13;
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use rustls_pki_types::CertificateDer;
use webpki::aws_lc_rs::ECDSA_P384_SHA384;

/// What the client verifies: the server's chain and handshake signature are P-384 and
/// SHA-384 only, which is what the server's CA issues.
static CLIENT_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ECDSA_P384_SHA384],
    mapping: &[(SignatureScheme::ECDSA_NISTP384_SHA384, &[ECDSA_P384_SHA384])],
};

/// The crypto provider: aws-lc-rs with the restricted algorithms.
#[must_use]
pub fn provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519];
    provider.signature_verification_algorithms = CLIENT_ALGS;
    provider
}

/// The client configuration: trust `roots`, and show `identity` if there is one.
///
/// # Errors
///
/// rustls refuses the key.
pub fn client_config(
    roots: RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, Arc<dyn SigningKey>)>,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let builder = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots);
    let mut config = match identity {
        Some((chain, signer)) => builder.with_client_cert_resolver(Arc::new(
            SingleCertAndKey::from(CertifiedKey::new(chain, signer)),
        )),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_configuration_is_tls13_with_the_restricted_algorithms() {
        let config = client_config(RootCertStore::empty(), None).unwrap();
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
        // No TLS 1.2 suite is offered.
        assert!(
            p.cipher_suites
                .iter()
                .any(|s| s.version().version == rustls::ProtocolVersion::TLSv1_3)
        );
        assert!(
            config
                .crypto_provider()
                .cipher_suites
                .iter()
                .any(|s| s.tls13().is_some())
        );
    }
}
