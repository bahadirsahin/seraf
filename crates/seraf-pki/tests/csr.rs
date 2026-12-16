//! Certificate request verification, with real keys and hand-built requests.
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P521_SHA512, PKCS_ED25519, SanType,
};
use seraf_pki::{
    Ca, ClientCertRequest, ClientKey, ClientKeyAlgorithm, IdentityId, IdentityKind, MAX_CSR_LEN,
    PkiError, VerifiedCsr,
};
use x509_parser::prelude::*;

const ALGS: [ClientKeyAlgorithm; 2] = [ClientKeyAlgorithm::P384, ClientKeyAlgorithm::P256];

#[test]
fn real_csrs_are_accepted_for_both_curves() {
    for alg in ALGS {
        let key = ClientKey::generate_with(alg).unwrap();
        assert_eq!(key.algorithm(), alg);
        let der = key.csr_der().unwrap();
        assert!(der.len() < 400, "{}", der.len());
        let csr = VerifiedCsr::from_der(&der).unwrap();
        assert_eq!(csr.algorithm(), alg);
        let ca = new_ca();
        let (cert, _) = issue(&ca, &key, IdentityKind::Runner, t(T0));
        assert!(key.matches(&cert.der));
        let x = parse(&cert.der);
        assert_eq!(
            x.public_key().subject_public_key.data.as_ref(),
            csr.public_point()
        );
        // Another key's certificate does not match.
        let other = ClientKey::generate().unwrap();
        assert!(!other.matches(&cert.der));
    }
}

#[test]
fn hand_built_requests_of_both_accepted_pairs_pass() {
    let s = p384_sha384();
    let der = hand_csr(&s, OID_SECP384R1, OID_SHA384);
    assert_eq!(
        VerifiedCsr::from_der(&der).unwrap().algorithm(),
        ClientKeyAlgorithm::P384
    );
    let s = p256_sha256();
    let der = hand_csr(&s, OID_PRIME256V1, OID_SHA256);
    assert_eq!(
        VerifiedCsr::from_der(&der).unwrap().algorithm(),
        ClientKeyAlgorithm::P256
    );
}

#[test]
fn mixed_pairs_are_unsupported_in_both_directions() {
    // P-384 signed with SHA-256, and P-256 signed with SHA-384: the declared pair is
    // refused outright, before any signature work.
    let s = p384_sha256();
    let der = hand_csr(&s, OID_SECP384R1, OID_SHA256);
    assert_eq!(
        VerifiedCsr::from_der(&der).unwrap_err(),
        PkiError::UnsupportedKey
    );
    let s = p256_sha384();
    let der = hand_csr(&s, OID_PRIME256V1, OID_SHA384);
    assert_eq!(
        VerifiedCsr::from_der(&der).unwrap_err(),
        PkiError::UnsupportedKey
    );
    // Declaring the accepted pair while signing with the other hash lies: the
    // signature does not verify.
    let s = p384_sha256();
    let der = hand_csr(&s, OID_SECP384R1, OID_SHA384);
    assert_eq!(
        VerifiedCsr::from_der(&der).unwrap_err(),
        PkiError::CsrSignature
    );
    let s = p256_sha384();
    let der = hand_csr(&s, OID_PRIME256V1, OID_SHA256);
    assert_eq!(
        VerifiedCsr::from_der(&der).unwrap_err(),
        PkiError::CsrSignature
    );
}

#[test]
fn signature_algorithm_with_parameters_is_unsupported() {
    let s = p384_sha384();
    let alg = tlv(0x30, &[OID_SHA384, &[0x05, 0x00]].concat());
    let der = csr(0, &spki(OID_SECP384R1, &s.point()), &alg, &s);
    assert_eq!(
        VerifiedCsr::from_der(&der).unwrap_err(),
        PkiError::UnsupportedKey
    );
}

#[test]
fn other_key_types_are_unsupported() {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    for alg in [&PKCS_ECDSA_P521_SHA512, &PKCS_ED25519] {
        let key = KeyPair::generate_for(alg).unwrap();
        let der = params.serialize_request(&key).unwrap();
        assert_eq!(
            VerifiedCsr::from_der(der.der().as_ref()).unwrap_err(),
            PkiError::UnsupportedKey
        );
    }
    let rsa = KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048).unwrap();
    let der = params.serialize_request(&rsa).unwrap();
    assert_eq!(
        VerifiedCsr::from_der(der.der().as_ref()).unwrap_err(),
        PkiError::UnsupportedKey
    );
}

#[test]
fn compressed_points_are_unsupported() {
    for (signer, curve, oid) in [
        (p384_sha384(), OID_SECP384R1, OID_SHA384),
        (p256_sha256(), OID_PRIME256V1, OID_SHA256),
    ] {
        let uncompressed = signer.point();
        let mut compressed = vec![if uncompressed.last().unwrap() % 2 == 0 {
            2
        } else {
            3
        }];
        compressed.extend_from_slice(&uncompressed[1..=(uncompressed.len() - 1) / 2]);
        let der = csr(0, &spki(curve, &compressed), &sig_alg(oid), &signer);
        assert_eq!(
            VerifiedCsr::from_der(&der).unwrap_err(),
            PkiError::UnsupportedKey
        );
    }
}

#[test]
fn tampered_requests_fail_the_signature() {
    for alg in ALGS {
        let key = ClientKey::generate_with(alg).unwrap();
        let good = key.csr_der().unwrap();
        let point = VerifiedCsr::from_der(&good)
            .unwrap()
            .public_point()
            .to_vec();
        let pos = good.windows(point.len()).position(|w| w == point).unwrap();

        // Flip a bit in the public key (request info) and in the last signature byte.
        for index in [
            pos + 10,
            pos + point.len() - 1,
            good.len() - 1,
            good.len() - 20,
        ] {
            for bit in [0x01_u8, 0x80] {
                let mut bad = good.clone();
                bad[index] ^= bit;
                let err = VerifiedCsr::from_der(&bad).unwrap_err();
                assert!(
                    matches!(err, PkiError::CsrSignature | PkiError::CsrMalformed),
                    "{alg:?} index {index}: {err:?}"
                );
            }
        }
        // Specifically: a flipped key bit in the signed region is a signature error.
        let mut bad = good.clone();
        bad[pos + 20] ^= 0x01;
        assert_eq!(
            VerifiedCsr::from_der(&bad).unwrap_err(),
            PkiError::CsrSignature
        );
        let mut bad = good.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert_eq!(
            VerifiedCsr::from_der(&bad).unwrap_err(),
            PkiError::CsrSignature
        );

        // Swap in another key's public point, keeping the signature.
        let other = ClientKey::generate_with(alg).unwrap();
        let other_point = VerifiedCsr::from_der(&other.csr_der().unwrap())
            .unwrap()
            .public_point()
            .to_vec();
        let mut swapped = good.clone();
        swapped[pos..pos + point.len()].copy_from_slice(&other_point);
        assert_eq!(
            VerifiedCsr::from_der(&swapped).unwrap_err(),
            PkiError::CsrSignature
        );
    }
}

#[test]
fn malformed_requests() {
    let good = ClientKey::generate().unwrap().csr_der().unwrap();
    assert_eq!(
        VerifiedCsr::from_der(&[]).unwrap_err(),
        PkiError::CsrMalformed
    );
    assert_eq!(
        VerifiedCsr::from_der(b"garbage").unwrap_err(),
        PkiError::CsrMalformed
    );
    assert_eq!(
        VerifiedCsr::from_der(&good[..good.len() - 5]).unwrap_err(),
        PkiError::CsrMalformed
    );
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        VerifiedCsr::from_der(&trailing).unwrap_err(),
        PkiError::CsrMalformed
    );
    assert_eq!(
        VerifiedCsr::from_der(&vec![0x30; MAX_CSR_LEN + 1]).unwrap_err(),
        PkiError::CsrTooLarge
    );
    assert_eq!(MAX_CSR_LEN, 4096);
    // Version 1 is not a v1 request.
    let s = p384_sha384();
    let der = csr(
        1,
        &spki(OID_SECP384R1, &s.point()),
        &sig_alg(OID_SHA384),
        &s,
    );
    assert_eq!(
        VerifiedCsr::from_der(&der).unwrap_err(),
        PkiError::CsrMalformed
    );
}

#[test]
fn everything_but_the_key_in_a_request_is_ignored() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "i-am-the-admin");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.subject_alt_names = vec![
        SanType::DnsName("evil.example".try_into().unwrap()),
        SanType::URI(
            "seraf://identity/runner/00000000-0000-4000-8000-000000000000"
                .try_into()
                .unwrap(),
        ),
    ];
    let request = params.serialize_request(&key).unwrap();
    let csr = VerifiedCsr::from_der(request.der().as_ref()).unwrap();

    let ca = Ca::generate(t(T0)).unwrap();
    let id = IdentityId::generate().unwrap();
    let n = name("real-name");
    let cert = ca
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: id,
                kind: IdentityKind::Runner,
                name: &n,
                not_after_cap: None,
            },
            t(T0),
        )
        .unwrap();
    let x = parse(&cert.der);
    assert_eq!(x.subject().to_string(), "CN=real-name");
    let san = x.subject_alternative_name().unwrap().unwrap();
    assert_eq!(san.value.general_names.len(), 1);
    assert_eq!(
        san.value.general_names[0],
        GeneralName::URI(&format!("seraf://identity/runner/{id}"))
    );
    assert!(!x.basic_constraints().unwrap().unwrap().value.ca);
    let eku = x.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.client_auth && !eku.server_auth);
    // The cert is for the CSR's key.
    assert_eq!(
        x.public_key().subject_public_key.data.as_ref(),
        key.public_key_raw()
    );
}

#[test]
fn has_same_key_compares_the_public_key() {
    let ca = new_ca();
    for alg in ALGS {
        let key = ClientKey::generate_with(alg).unwrap();
        let (cert, _) = issue(&ca, &key, IdentityKind::Runner, t(T0));
        assert_eq!(verified(&key).has_same_key(&cert.der), Ok(true));

        let other = ClientKey::generate_with(alg).unwrap();
        assert_eq!(verified(&other).has_same_key(&cert.der), Ok(false));
    }
    // A key on the other curve is never the same key.
    let p384 = ClientKey::generate_with(ClientKeyAlgorithm::P384).unwrap();
    let p256 = ClientKey::generate_with(ClientKeyAlgorithm::P256).unwrap();
    let (cert, _) = issue(&ca, &p384, IdentityKind::Runner, t(T0));
    assert_eq!(verified(&p256).has_same_key(&cert.der), Ok(false));
    // The CA certificate's key is not the client's.
    assert_eq!(
        verified(&p384).has_same_key(ca.certificate().der()),
        Ok(false)
    );
    // Garbage and trailing bytes are errors, not "different key".
    let garbage = seraf_pki::CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x01]);
    assert_eq!(
        verified(&p384).has_same_key(&garbage),
        Err(PkiError::InvalidCertificate)
    );
    let mut trailing = cert.der.as_ref().to_vec();
    trailing.push(0);
    assert_eq!(
        verified(&p384).has_same_key(&seraf_pki::CertificateDer::from(trailing)),
        Err(PkiError::InvalidCertificate)
    );
}
