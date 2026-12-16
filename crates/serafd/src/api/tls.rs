//! The TLS configuration of the runner API (ADR 0019, "TLS").
//!
//! TLS 1.3 only, aws-lc-rs, ALPN `h2`, no 0-RTT and no session resumption. Key exchange
//! prefers X25519MLKEM768 and still accepts X25519. Certificate chains are verified only
//! with ECDSA P-384 and SHA-384 (the CA's algorithm), and a client proves its key with
//! `ecdsa_secp384r1_sha384` or `ecdsa_secp256r1_sha256`, each only on its own curve.
//! Anything else fails the handshake.

use std::sync::{Arc, PoisonError, RwLock};

use rustls::crypto::aws_lc_rs::{default_provider, kx_group, sign::any_ecdsa_type};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig, SignatureScheme, version::TLS13};
use seraf_pki::{CaCertificate, ServerCredentials};
use webpki::aws_lc_rs::{ECDSA_P256_SHA256, ECDSA_P384_SHA384};
use zeroize::Zeroize;

use super::ratelimit::LogLimiter;
use super::verifier::LoggingClientVerifier;

/// What the server verifies: chains with P-384/SHA-384 only, and a client's handshake
/// signature on its own curve.
static SERVER_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ECDSA_P384_SHA384],
    mapping: &[
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[ECDSA_P384_SHA384]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[ECDSA_P256_SHA256]),
    ],
};

/// Why the TLS configuration could not be built.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// A CA certificate is not usable as a trust anchor.
    #[error("a CA certificate is not usable as a trust anchor: run `serafd ca show`")]
    TrustAnchor,
    /// rustls refused the configuration or the key.
    #[error("the TLS configuration was refused: {0}")]
    Config(#[from] rustls::Error),
}

/// The crypto provider: aws-lc-rs with the restricted algorithms.
#[must_use]
pub fn provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519];
    provider.signature_verification_algorithms = SERVER_ALGS;
    provider
}

/// Gives rustls the current server certificate; it can be replaced while serving.
#[derive(Debug)]
pub struct CertResolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl CertResolver {
    /// Starts with `first`.
    #[must_use]
    pub fn new(first: CertifiedKey) -> Self {
        Self {
            current: RwLock::new(Arc::new(first)),
        }
    }

    /// Uses `next` for every new handshake.
    pub fn replace(&self, next: CertifiedKey) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(next);
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(
            &self.current.read().unwrap_or_else(PoisonError::into_inner),
        ))
    }
}

/// Loads freshly issued credentials into rustls and wipes the key copy that was made
/// for the purpose.
///
/// # Errors
///
/// [`TlsError::Config`] if rustls does not accept the key.
pub fn certified_key(credentials: &ServerCredentials) -> Result<CertifiedKey, TlsError> {
    let mut key = credentials.private_key();
    let signing = any_ecdsa_type(&key);
    // The key now lives only inside rustls (and in the credentials' own zeroizing buffer).
    key.zeroize();
    Ok(CertifiedKey::new(credentials.chain.clone(), signing?))
}

/// Builds the server configuration for one listener cycle.
///
/// # Errors
///
/// [`TlsError::TrustAnchor`] if a CA certificate cannot be used, [`TlsError::Config`] if
/// rustls refuses the rest.
pub fn server_config(
    trust: &[CaCertificate],
    resolver: Arc<CertResolver>,
    log: Arc<LogLimiter>,
) -> Result<ServerConfig, TlsError> {
    let provider = Arc::new(provider());
    let mut roots = RootCertStore::empty();
    for ca in trust {
        roots
            .add(ca.der().clone())
            .map_err(|_| TlsError::TrustAnchor)?;
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|_| TlsError::TrustAnchor)?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(Arc::new(LoggingClientVerifier::new(verifier, log)))
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(config)
}
