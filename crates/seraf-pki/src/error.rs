//! Error type of the PKI operations.

/// Why a PKI operation failed. Messages never contain key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PkiError {
    /// The system random number generator failed.
    #[error(
        "the system could not provide random bytes: check that the operating system random source (/dev/urandom) is available, then retry"
    )]
    Random,
    /// A key or certificate could not be generated.
    #[error(
        "a key or certificate could not be generated: retry; if it keeps failing, report it as a bug"
    )]
    Generate,
    /// The CA certificate is not a valid Seraf CA certificate.
    #[error(
        "the CA certificate is not valid: restore it from a backup, or fetch the CA bundle again with `seraf enroll`"
    )]
    CaCertificate,
    /// The CA key is not a P-384 PKCS#8 key, or does not belong to the CA certificate.
    #[error(
        "the CA key is invalid or does not match the CA certificate: restore both from the same backup"
    )]
    CaKeyMismatch,
    /// The CA certificate is outside its validity period, so it cannot issue.
    #[error(
        "the CA certificate is expired or not yet valid: rotate the CA (see the CA rotation runbook), and check the clock (NTP)"
    )]
    CaExpired,
    /// The certificate request is longer than the allowed maximum.
    #[error("CSR is too large: generate a new key and CSR with `seraf enroll`")]
    CsrTooLarge,
    /// The certificate request is not well-formed.
    #[error("CSR is malformed: generate a new key and CSR with `seraf enroll`")]
    CsrMalformed,
    /// The signature of the certificate request does not verify.
    #[error("CSR signature does not verify: generate a new key and CSR")]
    CsrSignature,
    /// The key or signature algorithm is not the one Seraf accepts (ECDSA P-384, SHA-384).
    #[error("CSR key type not allowed: use P-384 or P-256")]
    UnsupportedKey,
    /// The certificate is not valid yet.
    #[error(
        "certificate is not valid yet: check the clock (NTP) on this machine and on the server"
    )]
    NotYetValid,
    /// The certificate has expired.
    #[error(
        "certificate has expired: run `seraf renew`, or re-enroll if renewal is no longer possible"
    )]
    Expired,
    /// The certificate was not issued by a trusted CA.
    #[error(
        "certificate was not issued by a trusted CA: fetch the current CA bundle, or re-enroll"
    )]
    UntrustedIssuer,
    /// The certificate may not be used for this purpose.
    #[error(
        "certificate may not be used for this purpose: use a client certificate for clients and a server certificate for servers"
    )]
    WrongUsage,
    /// The certificate is not valid for the server name.
    #[error(
        "certificate is not valid for the server name: connect with a name or address the server certificate lists"
    )]
    WrongServerName,
    /// No certificate in the chain matches the pinned CA key.
    #[error(
        "server CA does not match the pin: check the `--ca-pin` value with the administrator; do not continue"
    )]
    PinMismatch,
    /// The CA pin text is not `sha256:` followed by 64 hex digits.
    #[error(
        "CA pin is not valid: write it as `sha256:` followed by 64 hex digits, as the administrator gave it"
    )]
    InvalidPin,
    /// The certificate is not a well-formed Seraf identity certificate.
    #[error("certificate is not a valid identity certificate: re-enroll to get a new one")]
    MalformedIdentity,
    /// The certificate is invalid in a way not covered by another variant.
    #[error("certificate is not valid: re-enroll to get a new one")]
    InvalidCertificate,
    /// PEM input is malformed, empty, or holds something other than certificates.
    #[error(
        "PEM data is not valid: check the file holds only CERTIFICATE blocks, or fetch it again"
    )]
    Pem,
    /// The requested validity period is empty or negative.
    #[error("requested validity period is empty: use an expiry in the future")]
    Lifetime,
    /// The identity kind never holds a client certificate.
    #[error("a job identity has no client certificate: use a runner or personal identity")]
    KindWithoutCertificate,
}

impl From<seraf_core::RandomUnavailable> for PkiError {
    fn from(_: seraf_core::RandomUnavailable) -> Self {
        Self::Random
    }
}

#[cfg(test)]
mod tests {
    use super::PkiError;

    #[test]
    fn every_error_names_the_next_step() {
        let all = [
            PkiError::Random,
            PkiError::Generate,
            PkiError::CaCertificate,
            PkiError::CaKeyMismatch,
            PkiError::CaExpired,
            PkiError::CsrTooLarge,
            PkiError::CsrMalformed,
            PkiError::CsrSignature,
            PkiError::UnsupportedKey,
            PkiError::NotYetValid,
            PkiError::Expired,
            PkiError::UntrustedIssuer,
            PkiError::WrongUsage,
            PkiError::WrongServerName,
            PkiError::PinMismatch,
            PkiError::InvalidPin,
            PkiError::MalformedIdentity,
            PkiError::InvalidCertificate,
            PkiError::Pem,
            PkiError::Lifetime,
            PkiError::KindWithoutCertificate,
        ];
        for e in all {
            let text = e.to_string();
            let (what, next) = text.split_once(": ").unwrap();
            assert!(!what.is_empty() && !next.trim().is_empty(), "{text}");
        }
    }
}
