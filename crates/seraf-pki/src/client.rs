//! The private key a runner or person holds, and the request it sends.

use std::fmt;

use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
};
use rustls_pki_types::CertificateDer;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::{Zeroize, Zeroizing};

use crate::error::PkiError;
use crate::keyguard::KeyGuard;
use crate::pem::{decode_b64, pem_len, write_pem};
use crate::x509util::ec_point;

/// The key algorithm of a client: P-384 with SHA-384 (the default) or P-256 with SHA-256
/// (for keys that live in hardware that cannot do P-384).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientKeyAlgorithm {
    /// ECDSA on secp384r1 with SHA-384.
    P384,
    /// ECDSA on prime256v1 with SHA-256.
    P256,
}

/// A client key pair (ECDSA P-384 by default). Never cloned, never printed; zeroized on drop.
pub struct ClientKey {
    key: KeyPair,
    algorithm: ClientKeyAlgorithm,
}

impl ClientKey {
    /// Generates a fresh P-384 key.
    ///
    /// # Errors
    ///
    /// [`PkiError::Generate`] if key generation fails.
    pub fn generate() -> Result<Self, PkiError> {
        Self::generate_with(ClientKeyAlgorithm::P384)
    }

    /// Generates a fresh key of the given algorithm.
    ///
    /// # Errors
    ///
    /// [`PkiError::Generate`] if key generation fails.
    pub fn generate_with(algorithm: ClientKeyAlgorithm) -> Result<Self, PkiError> {
        let alg = match algorithm {
            ClientKeyAlgorithm::P384 => &PKCS_ECDSA_P384_SHA384,
            ClientKeyAlgorithm::P256 => &PKCS_ECDSA_P256_SHA256,
        };
        let key = KeyPair::generate_for(alg).map_err(|_| PkiError::Generate)?;
        Ok(Self { key, algorithm })
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> ClientKeyAlgorithm {
        self.algorithm
    }

    /// Reads a PKCS#8 PEM private key. The PEM text is decoded in this crate into
    /// zeroized buffers.
    ///
    /// # Errors
    ///
    /// [`PkiError::Pem`] if it is not PEM, [`PkiError::UnsupportedKey`] if it is neither P-384 nor P-256.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, PkiError> {
        let body = pem
            .trim()
            .strip_prefix("-----BEGIN PRIVATE KEY-----")
            .and_then(|r| r.strip_suffix("-----END PRIVATE KEY-----"))
            .ok_or(PkiError::Pem)?;
        let der = decode_b64(body).ok_or(PkiError::Pem)?;
        let key = KeyGuard::new(KeyPair::try_from(der.as_slice()).map_err(|_| PkiError::Pem)?);
        let algorithm = if key.get()?.algorithm() == &PKCS_ECDSA_P384_SHA384 {
            ClientKeyAlgorithm::P384
        } else if key.get()?.algorithm() == &PKCS_ECDSA_P256_SHA256 {
            ClientKeyAlgorithm::P256
        } else {
            return Err(PkiError::UnsupportedKey);
        };
        Ok(Self {
            key: key.into_key()?,
            algorithm,
        })
    }

    /// The key as PKCS#8 PEM, zeroized on drop. Built in this crate so that no
    /// unzeroized copy of the encoding is left behind.
    #[must_use]
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        let der = Zeroizing::new(self.key.serialize_der());
        let mut out = Zeroizing::new(String::with_capacity(pem_len("PRIVATE KEY", der.len())));
        write_pem("PRIVATE KEY", &der, &mut out);
        out
    }

    /// The key as PKCS#8 DER in a buffer that is zeroized on drop, for loading into a
    /// signer by borrowing it.
    #[must_use]
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.key.serialize_der())
    }

    /// A certificate request with an empty subject and no attributes.
    ///
    /// # Errors
    ///
    /// [`PkiError::Generate`] if signing fails.
    pub fn csr_der(&self) -> Result<Vec<u8>, PkiError> {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        let csr = params
            .serialize_request(&self.key)
            .map_err(|_| PkiError::Generate)?;
        Ok(csr.der().as_ref().to_vec())
    }

    /// True when the certificate carries this key's public key.
    #[must_use]
    pub fn matches(&self, cert: &CertificateDer<'_>) -> bool {
        let Ok((_, x)) = X509Certificate::from_der(cert.as_ref()) else {
            return false;
        };
        ec_point(x.public_key())
            .is_some_and(|(a, p)| a == self.algorithm && p == self.key.public_key_raw())
    }
}

impl Drop for ClientKey {
    fn drop(&mut self) {
        // rcgen's `KeyPair` is `Zeroize` but not `Drop`.
        self.key.zeroize();
    }
}

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientKey([REDACTED])")
    }
}
