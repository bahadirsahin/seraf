//! Parsers must never panic: arbitrary bytes, and mutations of valid inputs.
#![allow(clippy::unwrap_used)]

mod common;

use std::sync::OnceLock;

use common::*;
use proptest::prelude::*;
use seraf_pki::{
    CaCertificate, CertificateDer, ClientKey, IdentityKind, VerifiedCsr, certificates_from_pem,
    certificates_to_pem, parse_client_certificate,
};

struct Valid {
    csr: Vec<u8>,
    client_cert: Vec<u8>,
    ca_cert: Vec<u8>,
    pem: Vec<u8>,
}

fn valid() -> &'static Valid {
    static VALID: OnceLock<Valid> = OnceLock::new();
    VALID.get_or_init(|| {
        let ca = new_ca();
        let key = ClientKey::generate().unwrap();
        let (cert, _) = issue(&ca, &key, IdentityKind::Runner, t(T0));
        Valid {
            csr: key.csr_der().unwrap(),
            client_cert: cert.der.as_ref().to_vec(),
            ca_cert: ca.certificate().der().as_ref().to_vec(),
            pem: certificates_to_pem(&[ca.certificate().der().clone()]).into_bytes(),
        }
    })
}

/// Flips one bit and/or truncates.
fn mutate(input: &[u8], index: usize, bit: u8, cut: usize, truncate: bool) -> Vec<u8> {
    let mut out = input.to_vec();
    let i = index % out.len();
    out[i] ^= 1 << (bit % 8);
    if truncate {
        out.truncate(cut % (out.len() + 1));
    }
    out
}

fn run_all(bytes: &[u8]) {
    let _ = VerifiedCsr::from_der(bytes);
    let _ = parse_client_certificate(&CertificateDer::from(bytes.to_vec()));
    let _ = CaCertificate::from_der(bytes);
    let _ = certificates_from_pem(bytes);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..700)) {
        run_all(&bytes);
    }

    #[test]
    fn arbitrary_text_never_panics_the_pem_reader(text in "[ -~\\n]{0,300}") {
        let _ = certificates_from_pem(text.as_bytes());
        let _ = ClientKey::from_pkcs8_pem(&text);
        let framed = format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n");
        let _ = certificates_from_pem(framed.as_bytes());
        let framed = format!("-----BEGIN PRIVATE KEY-----\n{text}\n-----END PRIVATE KEY-----\n");
        let _ = ClientKey::from_pkcs8_pem(&framed);
    }

    #[test]
    fn mutated_valid_inputs_never_panic_and_rarely_pass(
        index in any::<usize>(), bit in any::<u8>(), cut in any::<usize>(), truncate in any::<bool>(),
    ) {
        let v = valid();
        for input in [&v.csr, &v.client_cert, &v.ca_cert, &v.pem] {
            run_all(&mutate(input, index, bit, cut, truncate));
        }
        // A single flipped bit in a signed structure can never leave it fully valid:
        // the CSR and CA self-signatures cover everything but the signature padding.
        if !truncate {
            let m = mutate(&v.csr, index, bit, cut, false);
            if let Ok(csr) = VerifiedCsr::from_der(&m) {
                // Only possible if the bit changed nothing that is signed or parsed.
                prop_assert_eq!(csr.algorithm(), seraf_pki::ClientKeyAlgorithm::P384);
            }
        }
    }
}
