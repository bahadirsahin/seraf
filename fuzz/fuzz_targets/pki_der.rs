//! Certificate parsers: a certificate request (from the network), client and CA certificates and
//! PEM (from files and the store). The calls are those of `crates/seraf-pki/tests/fuzz.rs`.
//!
//! Properties: no panic; certificates read from PEM and written back read to the same
//! certificates.
#![no_main]

use libfuzzer_sys::fuzz_target;
use seraf_pki::{
    CaCertificate, CertificateDer, ClientKey, VerifiedCsr, certificates_from_pem,
    certificates_to_pem, parse_client_certificate,
};

fuzz_target!(|data: &[u8]| {
    let _ = VerifiedCsr::from_der(data);
    let _ = parse_client_certificate(&CertificateDer::from(data.to_vec()));
    let _ = CaCertificate::from_der(data);
    if let Ok(certs) = certificates_from_pem(data) {
        let written = certificates_to_pem(&certs);
        let back = certificates_from_pem(written.as_bytes());
        assert!(back.is_ok_and(|b| b == certs), "PEM did not round trip");
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = ClientKey::from_pkcs8_pem(text);
    }
});
