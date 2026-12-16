//! Shared helpers for the integration tests. Test-only keys are generated at run time.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use aws_lc_rs::digest::{SHA256, SHA384};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaCurve, EcdsaKeyPair, EcdsaSignatureFormat, EcdsaSigningAlgorithm, KeyPair as _,
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, SerialNumber,
};
use seraf_pki::{
    Ca, CertificateDer, ClientCertRequest, ClientKey, IdentityId, IdentityKind, IdentityName,
    IssuedCertificate, UnixTime, VerifiedCsr,
};
use x509_parser::prelude::{FromDer, X509Certificate};

pub const T0: u64 = 1_800_000_000;
pub const DAY: u64 = 86_400;

pub fn t(secs: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(secs))
}

pub fn name(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

pub fn new_ca() -> Ca {
    Ca::generate(t(T0)).unwrap()
}

pub fn verified(key: &ClientKey) -> VerifiedCsr {
    VerifiedCsr::from_der(&key.csr_der().unwrap()).unwrap()
}

/// Issues a client certificate for `key` at `now`, returning it with its identity id.
pub fn issue(
    ca: &Ca,
    key: &ClientKey,
    kind: IdentityKind,
    now: UnixTime,
) -> (IssuedCertificate, IdentityId) {
    let id = IdentityId::generate().unwrap();
    let csr = verified(key);
    let n = name("runner-01");
    let cert = ca
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: id,
                kind,
                name: &n,
                not_after_cap: None,
            },
            now,
        )
        .unwrap();
    (cert, id)
}

pub fn parse<'a>(der: &'a CertificateDer<'a>) -> X509Certificate<'a> {
    X509Certificate::from_der(der.as_ref()).unwrap().1
}

/// The CA's key as an rcgen key pair, to craft certificates the CA signs.
pub fn ca_signing_key(ca: &Ca) -> KeyPair {
    KeyPair::try_from(ca.export_key().as_pkcs8_der()).unwrap()
}

/// Signs `params` for `subject_key` with the test CA, with no policy of our own.
pub fn craft(
    ca: &Ca,
    params: &CertificateParams,
    subject_key: &KeyPair,
) -> CertificateDer<'static> {
    let key = ca_signing_key(ca);
    let issuer = Issuer::from_ca_cert_der(ca.certificate().der(), &key).unwrap();
    params
        .signed_by(subject_key, &issuer)
        .unwrap()
        .der()
        .clone()
}

/// Parameters of a correct runner certificate, ready to be broken in one way.
pub fn good_params(uri: &str, now: u64) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "crafted");
    p.distinguished_name = dn;
    p.subject_alt_names = vec![rcgen::SanType::URI(uri.to_owned().try_into().unwrap())];
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    p.use_authority_key_identifier_extension = true;
    p.serial_number = Some(SerialNumber::from_slice(&[0x41; 16]));
    p.not_before = (UnixTimeExt(now - 3600)).offset();
    p.not_after = (UnixTimeExt(now + 30 * DAY)).offset();
    p
}

pub struct UnixTimeExt(pub u64);

impl UnixTimeExt {
    pub fn offset(&self) -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp(i64::try_from(self.0).unwrap()).unwrap()
    }
}

pub fn p384_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap()
}

pub fn identity_uri(kind: &str, id: &str) -> String {
    format!("seraf://identity/{kind}/{id}")
}

pub const UUID: &str = "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d";

// --- hand-built certificate requests --------------------------------------------

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 128 {
        out.push(u8::try_from(len).unwrap());
    } else if len < 256 {
        out.extend([0x81, u8::try_from(len).unwrap()]);
    } else {
        out.extend([
            0x82,
            u8::try_from(len >> 8).unwrap(),
            u8::try_from(len & 0xff).unwrap(),
        ]);
    }
    out.extend_from_slice(content);
    out
}

pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub const OID_SECP384R1: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
pub const OID_PRIME256V1: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub const OID_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
pub const OID_SHA384: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

pub fn spki(curve_oid: &[u8], point: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &[OID_EC_PUBLIC_KEY, curve_oid].concat());
    let mut bits = vec![0_u8];
    bits.extend_from_slice(point);
    tlv(0x30, &[alg, tlv(0x03, &bits)].concat())
}

/// A key and signer for a (curve, hash) pair.
pub struct Signer {
    pair: EcdsaKeyPair,
}

impl Signer {
    pub fn new(alg: &'static EcdsaSigningAlgorithm) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Self {
            pair: EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap(),
        }
    }

    pub fn point(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.pair
            .sign(&SystemRandom::new(), msg)
            .unwrap()
            .as_ref()
            .to_vec()
    }
}

fn signer(curve: EcdsaCurve, hash: &'static aws_lc_rs::digest::Algorithm) -> Signer {
    let alg = EcdsaSigningAlgorithm::get(curve, hash, EcdsaSignatureFormat::ASN1).unwrap();
    Signer::new(alg)
}

pub fn p384_sha384() -> Signer {
    signer(EcdsaCurve::P384, &SHA384)
}
/// A P-384 key whose signatures really use SHA-256.
pub fn p384_sha256() -> Signer {
    signer(EcdsaCurve::P384, &SHA256)
}
pub fn p256_sha256() -> Signer {
    signer(EcdsaCurve::P256, &SHA256)
}
/// A P-256 key whose signatures really use SHA-384.
pub fn p256_sha384() -> Signer {
    signer(EcdsaCurve::P256, &SHA384)
}

/// Builds a CSR with an empty subject. `sig_alg` is the full `AlgorithmIdentifier` DER.
pub fn csr(version: u8, spki: &[u8], sig_alg: &[u8], signer: &Signer) -> Vec<u8> {
    let info = tlv(
        0x30,
        &[
            tlv(0x02, &[version]),
            tlv(0x30, &[]),
            spki.to_vec(),
            tlv(0xa0, &[]),
        ]
        .concat(),
    );
    let mut bits = vec![0_u8];
    bits.extend(signer.sign(&info));
    tlv(0x30, &[info, sig_alg.to_vec(), tlv(0x03, &bits)].concat())
}

pub fn sig_alg(oid: &[u8]) -> Vec<u8> {
    tlv(0x30, oid)
}

pub fn curve_oid(point_len: usize) -> &'static [u8] {
    if point_len == 97 {
        OID_SECP384R1
    } else {
        OID_PRIME256V1
    }
}

/// A correctly formed CSR of the pair, built by hand.
pub fn hand_csr(signer: &Signer, curve: &[u8], sig_oid: &[u8]) -> Vec<u8> {
    csr(0, &spki(curve, &signer.point()), &sig_alg(sig_oid), signer)
}

/// A self-signed CA certificate with a correct profile, changed by `f`.
pub fn self_signed_ca(f: impl FnOnce(&mut CertificateParams)) -> CertificateDer<'static> {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "crafted ca");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.serial_number = Some(SerialNumber::from_slice(&[0x41; 16]));
    p.not_before = UnixTimeExt(T0 - 3600).offset();
    p.not_after = UnixTimeExt(T0 + 30 * DAY).offset();
    f(&mut p);
    p.self_signed(&p384_key()).unwrap().der().clone()
}
