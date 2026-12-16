//! Issuance: every profile field, lifetimes and caps, serials, and CA reloading.
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use common::*;
use rcgen::KeyPair;
use seraf_pki::{
    BACKDATE, CA_LIFETIME, Ca, CaCertificate, CaKeyMaterial, ClientCertRequest, ClientKey,
    ClientKeyAlgorithm, IdentityId, IdentityKind, PERSONAL_CERT_LIFETIME, PkiError,
    RUNNER_CERT_LIFETIME, SERVER_CERT_LIFETIME, ServerName, ServerRole, UnixTime,
    verify_client_certificate,
};
use x509_parser::prelude::*;
use zeroize::Zeroizing;

const SHA384_OID: &str = "1.2.840.10045.4.3.3";

fn ts(x: &X509Certificate<'_>) -> (u64, u64) {
    let v = x.validity();
    (
        u64::try_from(v.not_before.timestamp()).unwrap(),
        u64::try_from(v.not_after.timestamp()).unwrap(),
    )
}

fn ski(x: &X509Certificate<'_>) -> Vec<u8> {
    x.extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
            _ => None,
        })
        .unwrap()
}

fn aki(x: &X509Certificate<'_>) -> Vec<u8> {
    x.extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(a) => {
                a.key_identifier.as_ref().map(|k| k.0.to_vec())
            }
            _ => None,
        })
        .unwrap()
}

fn assert_serial(x: &X509Certificate<'_>) {
    let raw = x.tbs_certificate.raw_serial();
    assert_eq!(raw.len(), 16);
    assert!((0x40..=0x7f).contains(&raw[0]));
}

#[test]
fn ca_profile() {
    let ca = new_ca();
    let cert = ca.certificate();
    let x = parse(cert.der());
    let pin = cert.pin();
    assert_eq!(
        x.subject().to_string(),
        format!("CN=seraf CA {}", pin.short())
    );
    assert_eq!(x.subject().as_raw(), x.issuer().as_raw());
    assert_eq!(x.version(), X509Version::V3);
    assert_eq!(x.signature_algorithm.algorithm.to_id_string(), SHA384_OID);
    assert_serial(&x);
    let bc = x.basic_constraints().unwrap().unwrap();
    assert!(bc.critical && bc.value.ca);
    assert_eq!(bc.value.path_len_constraint, Some(0));
    let ku = x.key_usage().unwrap().unwrap();
    assert!(ku.critical);
    assert!(ku.value.key_cert_sign() && ku.value.crl_sign());
    assert!(!ku.value.digital_signature());
    assert_eq!(
        x.public_key().algorithm.algorithm.to_id_string(),
        "1.2.840.10045.2.1"
    );
    assert_eq!(x.public_key().subject_public_key.data.len(), 97);
    assert_eq!(ts(&x), (T0 - 3600, T0 + 3650 * DAY));
    assert_eq!(cert.validity().not_before, t(T0 - 3600));
    assert_eq!(cert.validity().not_after, t(T0 + 3650 * DAY));
}

#[test]
fn client_profile_for_both_kinds_and_curves() {
    for alg in [ClientKeyAlgorithm::P384, ClientKeyAlgorithm::P256] {
        for (kind, days) in [(IdentityKind::Runner, 30), (IdentityKind::Personal, 7)] {
            let ca = new_ca();
            let key = ClientKey::generate_with(alg).unwrap();
            let now = T0 + 100;
            let (cert, id) = issue(&ca, &key, kind, t(now));
            let x = parse(&cert.der);
            let ca_x = parse(ca.certificate().der());

            assert_eq!(x.version(), X509Version::V3);
            assert_eq!(x.subject().to_string(), "CN=runner-01");
            assert_eq!(x.issuer().as_raw(), ca_x.subject().as_raw());
            assert_eq!(x.signature_algorithm.algorithm.to_id_string(), SHA384_OID);
            assert_eq!(
                x.tbs_certificate.signature.algorithm.to_id_string(),
                SHA384_OID
            );
            assert_serial(&x);
            assert_eq!(x.tbs_certificate.raw_serial(), cert.serial.as_bytes());

            let san = x.subject_alternative_name().unwrap().unwrap();
            assert_eq!(san.value.general_names.len(), 1);
            assert_eq!(
                san.value.general_names[0],
                GeneralName::URI(&format!("seraf://identity/{kind}/{id}"))
            );
            let bc = x.basic_constraints().unwrap().unwrap();
            assert!(bc.critical && !bc.value.ca);
            let ku = x.key_usage().unwrap().unwrap();
            assert!(ku.critical);
            assert_eq!(ku.value.flags, 1, "digitalSignature only");
            let eku = x.extended_key_usage().unwrap().unwrap().value;
            assert!(eku.client_auth);
            assert!(!eku.server_auth && !eku.any && !eku.code_signing && !eku.email_protection);
            assert_eq!(eku.other.len(), 0);
            assert_eq!(aki(&x), ski(&ca_x));
            assert_ne!(ski(&x), ski(&ca_x));

            assert_eq!(ts(&x), (now - 3600, now + days * DAY));
            assert_eq!(cert.validity.not_before, t(now - 3600));
            assert_eq!(cert.validity.not_after, t(now + days * DAY));
            assert!(key.matches(&cert.der));
        }
    }
    assert_eq!(RUNNER_CERT_LIFETIME.as_secs(), 30 * DAY);
    assert_eq!(PERSONAL_CERT_LIFETIME.as_secs(), 7 * DAY);
    assert_eq!(SERVER_CERT_LIFETIME.as_secs(), 30 * DAY);
    assert_eq!(BACKDATE.as_secs(), 3600);
    assert_eq!(CA_LIFETIME.as_secs(), 3650 * DAY);
}

fn req_with_cap<'a>(
    csr: &'a seraf_pki::VerifiedCsr,
    n: &'a seraf_pki::IdentityName,
    cap: Option<UnixTime>,
) -> ClientCertRequest<'a> {
    ClientCertRequest {
        csr,
        identity: IdentityId::generate().unwrap(),
        kind: IdentityKind::Runner,
        name: n,
        not_after_cap: cap,
    }
}

#[test]
fn not_after_is_capped_by_the_request_and_by_the_ca() {
    let ca = new_ca();
    let key = ClientKey::generate().unwrap();
    let csr = verified(&key);
    let n = name("capped");
    let now = T0;

    // Cap before the lifetime ends wins; a later cap changes nothing.
    let c = ca
        .issue_client(&req_with_cap(&csr, &n, Some(t(now + 1000))), t(now))
        .unwrap();
    assert_eq!(c.validity.not_after, t(now + 1000));
    assert_eq!(ts(&parse(&c.der)).1, now + 1000);
    let c = ca
        .issue_client(&req_with_cap(&csr, &n, Some(t(now + 99 * DAY))), t(now))
        .unwrap();
    assert_eq!(c.validity.not_after, t(now + 30 * DAY));

    // Cap in the past or at now: nothing to issue.
    for cap in [t(now), t(now - 1)] {
        assert_eq!(
            ca.issue_client(&req_with_cap(&csr, &n, Some(cap)), t(now))
                .unwrap_err(),
            PkiError::Lifetime
        );
    }

    // Near the CA's end date the CA wins.
    let ca_end = ca.certificate().validity().not_after.as_secs();
    let late = ca_end - 10 * DAY;
    let c = ca
        .issue_client(&req_with_cap(&csr, &n, None), t(late))
        .unwrap();
    assert_eq!(c.validity.not_after, t(ca_end));
    // Servers are bounded too.
    let s = ca.issue_server(ServerRole::Grpc, &[], t(late)).unwrap();
    assert_eq!(s.validity.not_after, t(ca_end));
}

#[test]
fn issuing_outside_the_ca_validity_fails() {
    let ca = new_ca();
    let key = ClientKey::generate().unwrap();
    let csr = verified(&key);
    let n = name("late");
    let v = ca.certificate().validity();
    let end = v.not_after.as_secs();
    for now in [end + 1, end, end + 400 * DAY] {
        assert_eq!(
            ca.issue_client(&req_with_cap(&csr, &n, None), t(now))
                .unwrap_err(),
            PkiError::CaExpired,
            "{now}"
        );
        assert_eq!(
            ca.issue_server(ServerRole::Ui, &[], t(now)).unwrap_err(),
            PkiError::CaExpired
        );
    }
    assert!(
        ca.issue_client(&req_with_cap(&csr, &n, None), t(end - 1))
            .is_ok()
    );
    assert_eq!(
        ca.issue_client(&req_with_cap(&csr, &n, None), t(v.not_before.as_secs() - 1))
            .unwrap_err(),
        PkiError::NotYetValid
    );
}

#[test]
fn serials_are_unique_across_10000_issuances_and_repeat_issuance() {
    let ca = new_ca();
    let key = ClientKey::generate().unwrap();
    let csr = verified(&key);
    let n = name("many");
    let mut seen = HashSet::new();
    for i in 0..10_000_u64 {
        let c = ca
            .issue_client(&req_with_cap(&csr, &n, None), t(T0 + i))
            .unwrap();
        assert!(seen.insert(*c.serial.as_bytes()), "duplicate serial at {i}");
    }
    assert_eq!(seen.len(), 10_000);
    // The same CSR twice at the same instant gets two different serials.
    let a = ca
        .issue_client(&req_with_cap(&csr, &n, None), t(T0))
        .unwrap();
    let b = ca
        .issue_client(&req_with_cap(&csr, &n, None), t(T0))
        .unwrap();
    assert_ne!(a.serial, b.serial);
    assert_ne!(a.der, b.der);
}

#[test]
fn a_reloaded_ca_verifies_against_the_original() {
    let ca = new_ca();
    let key = ClientKey::generate().unwrap();
    let reloaded = Ca::from_parts(
        CaCertificate::from_der(ca.certificate().der().as_ref()).unwrap(),
        &ca.export_key(),
    )
    .unwrap();
    assert_eq!(reloaded.certificate().pin(), ca.certificate().pin());
    let (cert, id) = issue(&reloaded, &key, IdentityKind::Runner, t(T0));
    let parsed = verify_client_certificate(&[ca.certificate().clone()], &cert.der, t(T0)).unwrap();
    assert_eq!(parsed.id, id);
    // AKI still points at the CA's SKI.
    assert_eq!(aki(&parse(&cert.der)), ski(&parse(ca.certificate().der())));
    // And the original verifies certificates of the reloaded CA's chain too.
    let s = reloaded.issue_server(ServerRole::Grpc, &[], t(T0)).unwrap();
    assert_eq!(s.chain[1], *ca.certificate().der());
}

#[test]
fn from_parts_rejects_bad_inputs_without_panicking() {
    let ca = new_ca();
    let other = new_ca();
    let good_cert = || CaCertificate::from_der(ca.certificate().der().as_ref()).unwrap();

    // Wrong key.
    assert_eq!(
        Ca::from_parts(good_cert(), &other.export_key()).unwrap_err(),
        PkiError::CaKeyMismatch
    );
    // P-256 key, garbage, empty, truncated.
    let p256 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let truncated = ca.export_key().as_pkcs8_der()[..40].to_vec();
    for der in [
        p256.serialize_der(),
        b"garbage".to_vec(),
        Vec::new(),
        truncated,
        vec![0x30; 3],
    ] {
        assert_eq!(
            Ca::from_parts(
                good_cert(),
                &CaKeyMaterial::from_pkcs8_der(Zeroizing::new(der))
            )
            .unwrap_err(),
            PkiError::CaKeyMismatch
        );
    }
    // A leaf instead of a CA certificate, and damaged CA certificates.
    let key = ClientKey::generate().unwrap();
    let (leaf, _) = issue(&ca, &key, IdentityKind::Runner, t(T0));
    assert_eq!(
        CaCertificate::from_der(leaf.der.as_ref()).unwrap_err(),
        PkiError::CaCertificate
    );
    let server = ca.issue_server(ServerRole::Grpc, &[], t(T0)).unwrap();
    assert_eq!(
        CaCertificate::from_der(server.chain[0].as_ref()).unwrap_err(),
        PkiError::CaCertificate
    );
    let der = ca.certificate().der().as_ref().to_vec();
    assert!(CaCertificate::from_der(&[]).is_err());
    assert!(CaCertificate::from_der(&der[..der.len() - 3]).is_err());
    let mut trailing = der.clone();
    trailing.push(0);
    assert!(CaCertificate::from_der(&trailing).is_err());
    for index in [der.len() - 1, der.len() / 2, 40] {
        let mut bad = der.clone();
        bad[index] ^= 0x01;
        assert!(CaCertificate::from_der(&bad).is_err(), "flip at {index}");
    }
}

#[test]
fn server_profile() {
    let ca = new_ca();
    let now = T0 + 7;
    let names = [
        ServerName::try_from("seraf.example.com").unwrap(),
        ServerName::try_from("10.1.2.3").unwrap(),
        ServerName::try_from("localhost").unwrap(),
    ];
    for (role, cn) in [
        (ServerRole::Grpc, "seraf server"),
        (ServerRole::Ui, "seraf ui"),
    ] {
        let creds = ca.issue_server(role, &names, t(now)).unwrap();
        assert_eq!(creds.chain.len(), 2);
        assert_eq!(creds.chain[1], *ca.certificate().der());
        let x = parse(&creds.chain[0]);
        assert_eq!(x.subject().to_string(), format!("CN={cn}"));
        assert_eq!(x.signature_algorithm.algorithm.to_id_string(), SHA384_OID);
        assert_serial(&x);
        assert_eq!(x.tbs_certificate.raw_serial(), creds.serial.as_bytes());
        let bc = x.basic_constraints().unwrap().unwrap();
        assert!(bc.critical && !bc.value.ca);
        let ku = x.key_usage().unwrap().unwrap();
        assert!(ku.critical);
        assert_eq!(ku.value.flags, 1);
        let eku = x.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth && !eku.client_auth && !eku.any);
        assert_eq!(ts(&x), (now - 3600, now + 30 * DAY));
        assert_eq!(creds.validity.not_after, t(now + 30 * DAY));
        assert_eq!(aki(&x), ski(&parse(ca.certificate().der())));

        let san = x.subject_alternative_name().unwrap().unwrap();
        let mut dns: Vec<String> = Vec::new();
        let mut ips: Vec<IpAddr> = Vec::new();
        for g in &san.value.general_names {
            match g {
                GeneralName::DNSName(d) => dns.push((*d).to_owned()),
                GeneralName::IPAddress(b) => ips.push(match b.len() {
                    4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(*b).unwrap())),
                    16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(*b).unwrap())),
                    _ => panic!("bad ip"),
                }),
                other => panic!("unexpected SAN {other:?}"),
            }
        }
        dns.sort();
        assert_eq!(dns, ["localhost", "seraf.example.com"]);
        ips.sort();
        assert_eq!(
            ips,
            [
                IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );

        // The returned key belongs to the leaf.
        let key = KeyPair::try_from(&creds.private_key()).unwrap();
        assert_eq!(
            x.public_key().subject_public_key.data.as_ref(),
            key.public_key_raw()
        );
    }

    // With no names only the local names appear, and each server gets its own key.
    let a = ca.issue_server(ServerRole::Ui, &[], t(now)).unwrap();
    let b = ca.issue_server(ServerRole::Ui, &[], t(now)).unwrap();
    let san = parse(&a.chain[0])
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .len();
    assert_eq!(san, 3);
    assert_ne!(
        parse(&a.chain[0]).public_key().subject_public_key.data,
        parse(&b.chain[0]).public_key().subject_public_key.data
    );
}

#[test]
fn private_keys_are_wiped_on_drop() {
    // rcgen's key pair has no Drop of its own, so both owners must.
    // The `Drop` bound is the point: it only holds for an explicit `impl Drop`.
    #[allow(drop_bounds)]
    fn assert_drop<T: Drop>() {}
    assert_drop::<Ca>();
    assert_drop::<ClientKey>();
}

#[test]
fn ca_certificate_profile_is_enforced() {
    use rcgen::{BasicConstraints, CustomExtension};

    assert!(CaCertificate::from_der(self_signed_ca(|_| {}).as_ref()).is_ok());

    // pathLen must be 0.
    for bc in [
        BasicConstraints::Unconstrained,
        BasicConstraints::Constrained(1),
    ] {
        let der = self_signed_ca(|p| p.is_ca = rcgen::IsCa::Ca(bc));
        assert_eq!(
            CaCertificate::from_der(der.as_ref()).unwrap_err(),
            PkiError::CaCertificate
        );
    }

    // keyUsage must be critical: the same bits in a non-critical extension.
    let der = self_signed_ca(|p| {
        p.key_usages.clear();
        let mut ext =
            CustomExtension::from_oid_content(&[2, 5, 29, 15], vec![0x03, 0x02, 0x01, 0x06]);
        ext.set_criticality(false);
        p.custom_extensions.push(ext);
    });
    let x = parse(&der);
    let ku = x.key_usage().unwrap().unwrap();
    assert!(
        !ku.critical && ku.value.key_cert_sign(),
        "helper must make a non-critical keyUsage"
    );
    assert_eq!(
        CaCertificate::from_der(der.as_ref()).unwrap_err(),
        PkiError::CaCertificate
    );

    // not_before must be before not_after.
    for (nb, na) in [(T0, T0), (T0 + 10, T0)] {
        let der = self_signed_ca(|p| {
            p.not_before = UnixTimeExt(nb).offset();
            p.not_after = UnixTimeExt(na).offset();
        });
        assert_eq!(
            CaCertificate::from_der(der.as_ref()).unwrap_err(),
            PkiError::CaCertificate,
            "{nb} {na}"
        );
    }
}
