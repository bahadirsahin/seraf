//! Chain verification: time boundaries, wrong CAs, usages, pins and server names.
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use rcgen::{DistinguishedName, DnType};
use seraf_pki::{
    Ca, CaCertificate, CertificateDer, ClientKey, ClientKeyAlgorithm, IdentityKind, PkiError,
    ServerName, ServerRole, verify_client_certificate, verify_server_with_pin,
};

#[test]
fn client_validity_boundaries_are_inclusive() {
    for alg in [ClientKeyAlgorithm::P384, ClientKeyAlgorithm::P256] {
        let ca = new_ca();
        let cas = [ca.certificate().clone()];
        let key = ClientKey::generate_with(alg).unwrap();
        let now = T0 + 1000;
        let (cert, _) = issue(&ca, &key, IdentityKind::Runner, t(now));
        let (nb, na) = (now - 3600, now + 30 * DAY);
        let check = |at: u64| verify_client_certificate(&cas, &cert.der, t(at));
        assert_eq!(check(nb - 1).unwrap_err(), PkiError::NotYetValid);
        assert!(check(nb).is_ok());
        assert!(check(now).is_ok());
        assert!(check(na).is_ok());
        assert_eq!(check(na + 1).unwrap_err(), PkiError::Expired);
    }
}

#[test]
fn another_ca_or_a_lookalike_is_untrusted() {
    let ca = new_ca();
    let other = new_ca();
    let key = ClientKey::generate().unwrap();
    let (cert, _) = issue(&ca, &key, IdentityKind::Runner, t(T0));
    assert!(verify_client_certificate(&[ca.certificate().clone()], &cert.der, t(T0)).is_ok());
    // Another CA only.
    assert_eq!(
        verify_client_certificate(&[other.certificate().clone()], &cert.der, t(T0)).unwrap_err(),
        PkiError::UntrustedIssuer
    );
    // No CA at all.
    assert_eq!(
        verify_client_certificate(&[], &cert.der, t(T0)).unwrap_err(),
        PkiError::UntrustedIssuer
    );
    // Either of several CAs works.
    assert!(
        verify_client_certificate(
            &[other.certificate().clone(), ca.certificate().clone()],
            &cert.der,
            t(T0)
        )
        .is_ok()
    );

    // A self-signed certificate that claims the CA's name, with a good profile.
    let ca_cn = parse(ca.certificate().der())
        .subject()
        .iter_common_name()
        .next()
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    let mut params = good_params(&identity_uri("runner", UUID), T0);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, ca_cn);
    params.distinguished_name = dn;
    let forged_key = p384_key();
    let forged = params.self_signed(&forged_key).unwrap().der().clone();
    assert_eq!(
        verify_client_certificate(&[ca.certificate().clone()], &forged, t(T0)).unwrap_err(),
        PkiError::UntrustedIssuer
    );

    // The same leaf with a flipped bit in its signature does not verify.
    let mut bad = cert.der.as_ref().to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(
        verify_client_certificate(
            &[ca.certificate().clone()],
            &CertificateDer::from(bad),
            t(T0)
        )
        .is_err()
    );
}

#[test]
fn certificates_cannot_be_used_for_the_other_role() {
    let ca = new_ca();
    let cas = [ca.certificate().clone()];
    // A server certificate offered as a client certificate.
    let server = ca.issue_server(ServerRole::Grpc, &[], t(T0)).unwrap();
    assert_eq!(
        verify_client_certificate(&cas, &server.chain[0], t(T0)).unwrap_err(),
        PkiError::WrongUsage
    );
    // A client certificate offered as a server certificate.
    let key = ClientKey::generate().unwrap();
    let (client, _) = issue(&ca, &key, IdentityKind::Runner, t(T0));
    let name = ServerName::try_from("localhost").unwrap();
    assert_eq!(
        verify_server_with_pin(
            &client.der,
            &[ca.certificate().der().clone()],
            &name,
            &ca.certificate().pin(),
            t(T0)
        )
        .unwrap_err(),
        PkiError::WrongUsage
    );
}

fn chain(
    ca: &Ca,
    names: &[ServerName<'_>],
) -> (CertificateDer<'static>, Vec<CertificateDer<'static>>) {
    let creds = ca.issue_server(ServerRole::Grpc, names, t(T0)).unwrap();
    (creds.chain[0].clone(), creds.chain[1..].to_vec())
}

#[test]
fn pinned_server_verification() {
    let ca = new_ca();
    let pin = ca.certificate().pin();
    let names = [ServerName::try_from("seraf.example.com").unwrap()];
    let (leaf, rest) = chain(&ca, &names);
    let now = t(T0 + 10);

    for good in ["seraf.example.com", "localhost", "127.0.0.1", "::1"] {
        let name = ServerName::try_from(good).unwrap();
        let got = verify_server_with_pin(&leaf, &rest, &name, &pin, now).unwrap();
        assert_eq!(got.pin(), pin, "{good}");
    }

    // A wrong pin, and a pin whose CA is not in the chain.
    let other = new_ca();
    let name = ServerName::try_from("localhost").unwrap();
    assert_eq!(
        verify_server_with_pin(&leaf, &rest, &name, &other.certificate().pin(), now).unwrap_err(),
        PkiError::PinMismatch
    );
    assert_eq!(
        verify_server_with_pin(&leaf, &[], &name, &pin, now).unwrap_err(),
        PkiError::PinMismatch
    );

    // Wrong names, for DNS and for IP.
    for bad in ["other.example.com", "evil.localhost.example", "10.9.9.9"] {
        let name = ServerName::try_from(bad).unwrap();
        assert_eq!(
            verify_server_with_pin(&leaf, &rest, &name, &pin, now).unwrap_err(),
            PkiError::WrongServerName,
            "{bad}"
        );
    }

    // A matching IP SAN is accepted.
    let ip_names = [ServerName::try_from("192.0.2.7").unwrap()];
    let (ip_leaf, ip_rest) = chain(&ca, &ip_names);
    let ip = ServerName::try_from("192.0.2.7").unwrap();
    assert!(verify_server_with_pin(&ip_leaf, &ip_rest, &ip, &pin, now).is_ok());

    // A leaf signed by another CA, with the pinned CA offered in the chain.
    let (rogue_leaf, _) = chain(&other, &names);
    assert_eq!(
        verify_server_with_pin(&rogue_leaf, &rest, &name, &pin, now).unwrap_err(),
        PkiError::UntrustedIssuer
    );
    // Chain in a different order still works.
    let swapped = [other.certificate().der().clone(), rest[0].clone()];
    assert!(verify_server_with_pin(&leaf, &swapped, &name, &pin, now).is_ok());
}

#[test]
fn expired_or_early_server_certificates() {
    let ca = new_ca();
    let pin = ca.certificate().pin();
    let (leaf, rest) = chain(&ca, &[]);
    let name = ServerName::try_from("localhost").unwrap();
    let (nb, na) = (T0 - 3600, T0 + 30 * DAY);
    assert_eq!(
        verify_server_with_pin(&leaf, &rest, &name, &pin, t(na + 1)).unwrap_err(),
        PkiError::Expired
    );
    assert!(verify_server_with_pin(&leaf, &rest, &name, &pin, t(na)).is_ok());
    assert_eq!(
        verify_server_with_pin(&leaf, &rest, &name, &pin, t(nb - 1)).unwrap_err(),
        PkiError::NotYetValid
    );
    // Past the CA's own end.
    let far = ca.certificate().validity().not_after.as_secs() + 1;
    assert_eq!(
        verify_server_with_pin(&leaf, &rest, &name, &pin, t(far)).unwrap_err(),
        PkiError::Expired
    );
}

#[test]
fn pinned_ca_must_be_a_real_ca_certificate() {
    // A leaf offered in place of the CA is not accepted even if its key hashes to the pin.
    let ca = new_ca();
    let (leaf, _) = chain(&ca, &[]);
    let leaf_pin = CaCertificate::from_der(leaf.as_ref()).err();
    assert_eq!(leaf_pin, Some(PkiError::CaCertificate));
    let x = parse(&leaf);
    let pin = seraf_pki::CaPin::from_bytes(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, x.public_key().raw)
            .as_ref()
            .try_into()
            .unwrap(),
    );
    let name = ServerName::try_from("localhost").unwrap();
    assert_eq!(
        verify_server_with_pin(&leaf, std::slice::from_ref(&leaf), &name, &pin, t(T0)).unwrap_err(),
        PkiError::PinMismatch
    );
}

#[test]
fn a_server_leaf_without_eku_is_rejected() {
    // Signed by the pinned CA, correct name and dates, but no extended key usage.
    let ca = new_ca();
    let mut params = good_params(&identity_uri("runner", UUID), T0);
    params.extended_key_usages.clear();
    params.subject_alt_names = vec![rcgen::SanType::DnsName("localhost".try_into().unwrap())];
    let leaf = craft(&ca, &params, &p384_key());
    let name = ServerName::try_from("localhost").unwrap();
    let rest = [ca.certificate().der().clone()];
    assert_eq!(
        verify_server_with_pin(&leaf, &rest, &name, &ca.certificate().pin(), t(T0)).unwrap_err(),
        PkiError::WrongUsage
    );
    // The same leaf with serverAuth is accepted, so the EKU is the only difference.
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = craft(&ca, &params, &p384_key());
    assert!(verify_server_with_pin(&leaf, &rest, &name, &ca.certificate().pin(), t(T0)).is_ok());
}

#[test]
fn ca_issued_names_only_the_signing_ca() {
    let a = new_ca();
    let b = new_ca();
    let key = ClientKey::generate().unwrap();
    let (from_a, _) = issue(&a, &key, IdentityKind::Runner, t(T0 + 10));
    let (from_b, _) = issue(&b, &key, IdentityKind::Runner, t(T0 + 10));
    assert!(a.certificate().issued(&from_a.der));
    assert!(b.certificate().issued(&from_b.der));
    assert!(!a.certificate().issued(&from_b.der));
    assert!(!b.certificate().issued(&from_a.der));
    // Not a certificate at all, or with trailing bytes.
    assert!(
        !a.certificate()
            .issued(&CertificateDer::from(vec![0x30, 0x03, 0x01, 0x01, 0x00]))
    );
    let mut padded = from_a.der.as_ref().to_vec();
    padded.push(0);
    assert!(!a.certificate().issued(&CertificateDer::from(padded)));
}

#[test]
fn ca_issued_refuses_a_forged_signature() {
    let a = new_ca();
    let key = ClientKey::generate().unwrap();
    let (cert, _) = issue(&a, &key, IdentityKind::Runner, t(T0 + 10));
    // Flip a bit in the signature (the last bytes of the certificate).
    let mut forged = cert.der.as_ref().to_vec();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert!(!a.certificate().issued(&CertificateDer::from(forged)));
}
