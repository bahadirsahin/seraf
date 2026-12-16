//! Pin and PEM known answers against OpenSSL, using a CA certificate made by OpenSSL.
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use seraf_pki::{
    Ca, CaCertificate, CaPin, CertificateDer, ClientKey, IdentityKind, PkiError, ServerName,
    ServerRole, certificates_from_pem, certificates_to_pem, verify_server_with_pin,
};

const CA_PEM: &str = include_str!("data/test-ca.pem");
/// From: openssl x509 -in tests/data/test-ca.pem -pubkey -noout |
///       openssl pkey -pubin -outform DER | openssl dgst -sha256
const KAT_PIN: &str = "sha256:4ab6f273c0518431e35be120fe0c1cd16eaf7727766d18adffa8e7b00e543de9";

fn openssl_ca() -> CaCertificate {
    let der = certificates_from_pem(CA_PEM.as_bytes()).unwrap();
    assert_eq!(der.len(), 1);
    CaCertificate::from_der(der[0].as_ref()).unwrap()
}

#[test]
fn pin_matches_openssl() {
    let cert = openssl_ca();
    assert_eq!(cert.pin().to_string(), KAT_PIN);
    assert_eq!(
        CaPin::of_certificate(&cert),
        KAT_PIN.parse::<CaPin>().unwrap()
    );
    assert_eq!(cert.pin().short(), "4ab6f273");
}

#[test]
fn pin_is_stable_when_the_ca_is_reloaded() {
    let ca = new_ca();
    let again = Ca::from_parts(ca.certificate().clone(), &ca.export_key()).unwrap();
    assert_eq!(again.certificate().pin(), ca.certificate().pin());
}

#[test]
fn pem_matches_openssl_output() {
    let der = certificates_from_pem(CA_PEM.as_bytes()).unwrap();
    assert_eq!(certificates_to_pem(&der), CA_PEM);
    // Two blocks, with text between them and CRLF line ends.
    let doubled = format!("noise\n{CA_PEM}more noise\n{CA_PEM}").replace('\n', "\r\n");
    assert_eq!(certificates_from_pem(doubled.as_bytes()).unwrap().len(), 2);
}

#[test]
fn pem_rejects_keys_and_nothing() {
    let key = ClientKey::generate().unwrap();
    assert_eq!(
        certificates_from_pem(key.to_pkcs8_pem().as_bytes()).unwrap_err(),
        PkiError::Pem
    );
    assert_eq!(certificates_from_pem(b"").unwrap_err(), PkiError::Pem);
}

#[test]
fn client_key_pem_round_trip_and_rejections() {
    for alg in [
        seraf_pki::ClientKeyAlgorithm::P384,
        seraf_pki::ClientKeyAlgorithm::P256,
    ] {
        let key = ClientKey::generate_with(alg).unwrap();
        let pem = key.to_pkcs8_pem();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        let back = ClientKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(back.algorithm(), alg);
        // Same key: a certificate for one matches the other.
        let ca = new_ca();
        let (cert, _) = issue(&ca, &key, IdentityKind::Runner, t(T0));
        assert!(back.matches(&cert.der));
    }
    assert_eq!(
        ClientKey::from_pkcs8_pem("nonsense").unwrap_err(),
        PkiError::Pem
    );
    assert_eq!(
        ClientKey::from_pkcs8_pem(CA_PEM).unwrap_err(),
        PkiError::Pem
    );
    let ed = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .unwrap()
        .serialize_pem();
    assert_eq!(
        ClientKey::from_pkcs8_pem(&ed).unwrap_err(),
        PkiError::UnsupportedKey
    );
}

#[test]
fn secrets_are_redacted_in_debug() {
    let ca = new_ca();
    let key = ClientKey::generate().unwrap();
    let creds = ca.issue_server(ServerRole::Grpc, &[], t(T0)).unwrap();
    let all = format!("{ca:?} {key:?} {creds:?} {:?}", ca.export_key());
    assert!(all.contains("REDACTED"));
    let der_hex = |b: &[u8]| {
        use std::fmt::Write;
        b.iter().fold(String::new(), |mut s, x| {
            write!(s, "{x:02x}").unwrap();
            s
        })
    };
    assert!(!all.contains(&der_hex(ca.export_key().as_pkcs8_der())));
    assert!(!all.contains("PRIVATE KEY"));
}

#[test]
fn pinned_verification_works_with_an_openssl_pin() {
    // A CA from OpenSSL cannot sign here (its key was discarded), so only the
    // pin-mismatch path is checked against it.
    let ca = new_ca();
    let creds = ca.issue_server(ServerRole::Grpc, &[], t(T0)).unwrap();
    let wrong: CaPin = KAT_PIN.parse().unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let err = verify_server_with_pin(&creds.chain[0], &creds.chain[1..], &name, &wrong, t(T0))
        .unwrap_err();
    assert_eq!(err, PkiError::PinMismatch);
    let _ = CertificateDer::from(vec![0_u8]);
}
