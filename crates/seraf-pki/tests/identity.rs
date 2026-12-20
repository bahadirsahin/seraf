//! Strict identity parsing: certificates crafted with rcgen and signed by the test CA.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::semicolon_if_nothing_returned
)]

mod common;

use common::*;
use rcgen::{
    BasicConstraints, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};
use seraf_pki::{
    CertificateDer, ClientKey, ClientKeyAlgorithm, IdentityKind, PkiError,
    parse_client_certificate, verify_client_certificate,
};

fn uri(s: &str) -> SanType {
    SanType::URI(s.to_owned().try_into().unwrap())
}

fn good_uri() -> String {
    identity_uri("runner", UUID)
}

/// Builds a crafted certificate from good parameters changed by `f`.
fn crafted(
    f: impl FnOnce(&mut rcgen::CertificateParams),
) -> (seraf_pki::Ca, CertificateDer<'static>) {
    let ca = new_ca();
    let mut params = good_params(&good_uri(), T0);
    f(&mut params);
    let der = craft(&ca, &params, &p384_key());
    (ca, der)
}

#[test]
fn a_correct_crafted_certificate_is_accepted() {
    let (ca, der) = crafted(|_| {});
    let id = parse_client_certificate(&der).unwrap();
    assert_eq!(id.kind, IdentityKind::Runner);
    assert_eq!(id.id.to_string(), UUID);
    assert_eq!(id.algorithm, ClientKeyAlgorithm::P384);
    let verified = verify_client_certificate(&[ca.certificate().clone()], &der, t(T0)).unwrap();
    assert_eq!(verified, id);
}

#[test]
fn a_certificate_with_a_job_uri_is_refused_and_a_job_is_never_issued_one() {
    let (ca, der) = crafted(|p| p.subject_alt_names = vec![uri(&identity_uri("job", UUID))]);
    assert_eq!(
        parse_client_certificate(&der).unwrap_err(),
        PkiError::KindWithoutCertificate
    );
    assert_eq!(
        verify_client_certificate(&[ca.certificate().clone()], &der, t(T0)).unwrap_err(),
        PkiError::KindWithoutCertificate
    );
    let key = ClientKey::generate().unwrap();
    let csr = verified(&key);
    let n = name("job-1");
    let req = seraf_pki::ClientCertRequest {
        csr: &csr,
        identity: seraf_pki::IdentityId::generate().unwrap(),
        kind: IdentityKind::Job,
        name: &n,
        not_after_cap: None,
    };
    assert_eq!(
        ca.issue_client(&req, t(T0)).unwrap_err(),
        PkiError::KindWithoutCertificate
    );
}

#[test]
fn malformed_identities_are_rejected_by_parse_and_verify() {
    type Break = Box<dyn Fn(&mut rcgen::CertificateParams)>;
    let cases: Vec<(&str, Break)> = vec![
        ("no san", Box::new(|p| p.subject_alt_names.clear())),
        (
            "two uris",
            Box::new(|p| {
                p.subject_alt_names = vec![
                    uri(&good_uri()),
                    uri(&identity_uri(
                        "runner",
                        "11111111-1111-4111-8111-111111111111",
                    )),
                ]
            }),
        ),
        (
            "uri plus dns",
            Box::new(|p| {
                p.subject_alt_names = vec![
                    uri(&good_uri()),
                    SanType::DnsName("a.example".try_into().unwrap()),
                ];
            }),
        ),
        (
            "dns only",
            Box::new(|p| {
                p.subject_alt_names = vec![SanType::DnsName("a.example".try_into().unwrap())]
            }),
        ),
        (
            "other scheme",
            Box::new(|p| {
                p.subject_alt_names = vec![uri(&format!("https://identity/runner/{UUID}"))]
            }),
        ),
        (
            "unknown kind",
            Box::new(|p| p.subject_alt_names = vec![uri(&identity_uri("admin", UUID))]),
        ),
        (
            "uppercase uuid",
            Box::new(|p| {
                p.subject_alt_names = vec![uri(&identity_uri("runner", &UUID.to_uppercase()))]
            }),
        ),
        (
            "uuid v1",
            Box::new(|p| {
                p.subject_alt_names = vec![uri(&identity_uri(
                    "runner",
                    "0b9e5c6a-3f0e-1d8e-9a51-7a3c2f1e4b6d",
                ))]
            }),
        ),
        (
            "bad variant",
            Box::new(|p| {
                p.subject_alt_names = vec![uri(&identity_uri(
                    "runner",
                    "0b9e5c6a-3f0e-4d8e-1a51-7a3c2f1e4b6d",
                ))]
            }),
        ),
        (
            "trailing character",
            Box::new(|p| p.subject_alt_names = vec![uri(&format!("{}x", good_uri()))]),
        ),
        (
            "trailing slash",
            Box::new(|p| p.subject_alt_names = vec![uri(&format!("{}/", good_uri()))]),
        ),
        (
            "percent encoding",
            Box::new(|p| {
                p.subject_alt_names = vec![uri(
                    "seraf://identity/runner/%30b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d",
                )]
            }),
        ),
        ("no eku", Box::new(|p| p.extended_key_usages.clear())),
        (
            "server eku",
            Box::new(|p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth]),
        ),
        (
            "client and server eku",
            Box::new(|p| {
                p.extended_key_usages = vec![
                    ExtendedKeyUsagePurpose::ClientAuth,
                    ExtendedKeyUsagePurpose::ServerAuth,
                ];
            }),
        ),
        (
            "client and email eku",
            Box::new(|p| {
                p.extended_key_usages = vec![
                    ExtendedKeyUsagePurpose::ClientAuth,
                    ExtendedKeyUsagePurpose::EmailProtection,
                ];
            }),
        ),
        (
            "ca true",
            Box::new(|p| p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained)),
        ),
        ("no basic constraints", Box::new(|p| p.is_ca = IsCa::NoCa)),
        ("no key usage", Box::new(|p| p.key_usages.clear())),
        (
            "cert sign key usage",
            Box::new(|p| {
                p.key_usages = vec![
                    KeyUsagePurpose::DigitalSignature,
                    KeyUsagePurpose::KeyCertSign,
                ];
            }),
        ),
        (
            "20-byte serial",
            Box::new(|p| p.serial_number = Some(SerialNumber::from_slice(&[0x41; 20]))),
        ),
        (
            "15-byte serial",
            Box::new(|p| p.serial_number = Some(SerialNumber::from_slice(&[0x41; 15]))),
        ),
        (
            "small serial",
            Box::new(|p| p.serial_number = Some(SerialNumber::from_slice(&[0x01; 16]))),
        ),
        (
            "high-bit (negative or padded) serial",
            Box::new(|p| p.serial_number = Some(SerialNumber::from_slice(&[0xff; 16]))),
        ),
    ];
    for (label, f) in cases {
        let (ca, der) = crafted(|p| f(p));
        assert_eq!(
            parse_client_certificate(&der).unwrap_err(),
            PkiError::MalformedIdentity,
            "{label}"
        );
        // The CA signed it and it is in date, so full verification fails on the profile.
        let r = verify_client_certificate(&[ca.certificate().clone()], &der, t(T0));
        let err = r.unwrap_err();
        let want_usage = label == "server eku";
        if want_usage {
            assert_eq!(err, PkiError::WrongUsage, "{label}");
        } else {
            assert!(
                matches!(
                    err,
                    PkiError::MalformedIdentity | PkiError::InvalidCertificate
                ),
                "{label}: {err:?}"
            );
        }
    }
}

#[test]
fn truncated_and_padded_der_are_rejected() {
    let (ca, der) = crafted(|_| {});
    let good = der.as_ref();
    let cas = [ca.certificate().clone()];
    for bad in [
        good[..good.len() - 1].to_vec(),
        good[..good.len() / 2].to_vec(),
        [good, &[0_u8]].concat(),
        [good, good].concat(),
        Vec::new(),
        vec![0x30, 0x00],
    ] {
        let bad = CertificateDer::from(bad);
        assert_eq!(
            parse_client_certificate(&bad).unwrap_err(),
            PkiError::MalformedIdentity
        );
        assert!(verify_client_certificate(&cas, &bad, t(T0)).is_err());
    }
}

#[test]
fn p256_subject_keys_are_accepted_but_other_curves_are_not() {
    let ca = new_ca();
    let params = good_params(&good_uri(), T0);
    let p256 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let der = craft(&ca, &params, &p256);
    let id = parse_client_certificate(&der).unwrap();
    assert_eq!(id.algorithm, ClientKeyAlgorithm::P256);
    assert!(verify_client_certificate(&[ca.certificate().clone()], &der, t(T0)).is_ok());

    for alg in [&rcgen::PKCS_ECDSA_P521_SHA512, &rcgen::PKCS_ED25519] {
        let k = KeyPair::generate_for(alg).unwrap();
        let der = craft(&ca, &params, &k);
        assert_eq!(
            parse_client_certificate(&der).unwrap_err(),
            PkiError::MalformedIdentity
        );
    }
}

#[test]
fn a_certificate_not_signed_with_sha384_is_malformed() {
    // A self-signed P-256 certificate (ecdsa-with-SHA256) with an otherwise correct profile.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let params = good_params(&good_uri(), T0);
    let der = params.self_signed(&key).unwrap().der().clone();
    assert_eq!(
        parse_client_certificate(&der).unwrap_err(),
        PkiError::MalformedIdentity
    );
}

#[test]
fn issued_certificates_round_trip_through_parse_for_both_curves() {
    for alg in [ClientKeyAlgorithm::P384, ClientKeyAlgorithm::P256] {
        let ca = new_ca();
        let key = ClientKey::generate_with(alg).unwrap();
        for kind in [IdentityKind::Runner, IdentityKind::Personal] {
            let (cert, id) = issue(&ca, &key, kind, t(T0 + 5));
            let parsed = parse_client_certificate(&cert.der).unwrap();
            assert_eq!(parsed.id, id);
            assert_eq!(parsed.kind, kind);
            assert_eq!(parsed.serial, cert.serial);
            assert_eq!(parsed.validity, cert.validity);
            assert_eq!(parsed.algorithm, alg);
            let verified =
                verify_client_certificate(&[ca.certificate().clone()], &cert.der, t(T0 + 5))
                    .unwrap();
            assert_eq!(verified, parsed);
        }
    }
}
