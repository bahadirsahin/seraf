//! Seraf's internal certificate authority, enrollment tokens and certificate checks.
//!
//! This crate is pure library code: it never reads the clock (every function that
//! needs the time takes `now`), never logs, and never touches the network or the
//! file system. The CA and the server keys are ECDSA P-384 and every certificate is signed with
//! SHA-384; client keys are P-384 (default) or P-256 with SHA-256.
//!
//! * [`Ca`] mints client certificates (runners and personal identities) and
//!   server certificates. The CA key is exported and reloaded as PKCS#8 through
//!   [`CaKeyMaterial`]; encrypting it at rest is the store's job.
//! * [`VerifiedCsr`] checks a certificate request and keeps only its public key.
//!   Subject, SANs and requested extensions are ignored.
//! * [`EnrollmentToken`] is the single-use secret that lets a runner enroll.
//! * [`verify_client_certificate`], [`parse_client_certificate`] and
//!   [`verify_server_with_pin`] check certificates the way rustls will.
//!
//! Error messages never contain secret material.

mod base32;
mod ca;
mod client;
mod csr;
mod error;
mod identity;
mod keyguard;
mod pem;
mod pin;
mod serial;
mod time;
mod token;
mod verify;
mod x509util;

pub use ca::{
    Ca, CaCertificate, CaKeyMaterial, ClientCertRequest, IssuedCertificate, ServerCredentials,
    ServerRole,
};
pub use client::{ClientKey, ClientKeyAlgorithm};
pub use csr::VerifiedCsr;
pub use error::PkiError;
pub use identity::{
    CertIdentity, IDENTITY_URI_PREFIX, IdentityError, IdentityId, IdentityKind, IdentityName,
    identity_uri, parse_client_certificate,
};
pub use pem::{certificates_from_pem, certificates_to_pem};
pub use pin::CaPin;
pub use serial::Serial;
pub use time::{
    BACKDATE, CA_LIFETIME, MAX_CSR_LEN, PERSONAL_CERT_LIFETIME, RUNNER_CERT_LIFETIME,
    SERVER_CERT_LIFETIME, Validity,
};
pub use token::{
    EnrollmentToken, EnrollmentTokenText, NewToken, StoredToken, TokenBinding, TokenError, TokenId,
    TokenMacKey, TokenVerifier,
};
pub use verify::{verify_client_certificate, verify_server_with_pin};

/// Re-exports of the third-party types that appear in this crate's API.
pub use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
