//! The internal certificate authority.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, PublicKeyData, SanType, SerialNumber,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::{Zeroize, Zeroizing};

use crate::csr::VerifiedCsr;
use crate::error::PkiError;
use crate::identity::{IdentityId, IdentityKind, IdentityName, identity_uri};
use crate::keyguard::KeyGuard;
use crate::pin::CaPin;
use crate::serial::Serial;
use crate::time::{
    BACKDATE, CA_LIFETIME, PERSONAL_CERT_LIFETIME, RUNNER_CERT_LIFETIME, SERVER_CERT_LIFETIME,
    Validity, add, from_secs, sub, to_offset,
};
use crate::x509util::{is_ecdsa_sha384, p384_point, verify_p384};

/// A CA certificate: self-signed, P-384, `CA:TRUE` (critical) with `pathLen` 0, critical
/// `keyCertSign`, and a non-empty validity period.
#[derive(Clone, Debug)]
pub struct CaCertificate {
    der: CertificateDer<'static>,
    validity: Validity,
    spki: Vec<u8>,
    point: Vec<u8>,
}

impl CaCertificate {
    /// Parses and checks a CA certificate, including its self-signature.
    ///
    /// # Errors
    ///
    /// [`PkiError::CaCertificate`] if it is not a valid Seraf CA certificate.
    pub fn from_der(der: &[u8]) -> Result<Self, PkiError> {
        fn bad<E>(_: E) -> PkiError {
            PkiError::CaCertificate
        }
        let (rest, x) = X509Certificate::from_der(der).map_err(bad)?;
        if !rest.is_empty() || x.version().0 != 2 {
            return Err(PkiError::CaCertificate);
        }
        if !is_ecdsa_sha384(&x.signature_algorithm)
            || !is_ecdsa_sha384(&x.tbs_certificate.signature)
        {
            return Err(PkiError::CaCertificate);
        }
        let point = p384_point(x.public_key()).ok_or(PkiError::CaCertificate)?;
        let bc = x
            .basic_constraints()
            .map_err(bad)?
            .ok_or(PkiError::CaCertificate)?;
        if !bc.critical || !bc.value.ca || bc.value.path_len_constraint != Some(0) {
            return Err(PkiError::CaCertificate);
        }
        let ku = x.key_usage().map_err(bad)?.ok_or(PkiError::CaCertificate)?;
        if !ku.critical || !ku.value.key_cert_sign() {
            return Err(PkiError::CaCertificate);
        }
        if x.tbs_certificate.subject.as_raw() != x.tbs_certificate.issuer.as_raw() {
            return Err(PkiError::CaCertificate);
        }
        if x.signature_value.unused_bits != 0
            || !verify_p384(point, x.tbs_certificate.as_ref(), &x.signature_value.data)
        {
            return Err(PkiError::CaCertificate);
        }
        let v = x.validity();
        if v.not_before.timestamp() >= v.not_after.timestamp() {
            return Err(PkiError::CaCertificate);
        }
        Ok(Self {
            der: CertificateDer::from(der.to_vec()),
            validity: Validity {
                not_before: from_secs(v.not_before.timestamp()),
                not_after: from_secs(v.not_after.timestamp()),
            },
            spki: x.public_key().raw.to_vec(),
            point: point.to_vec(),
        })
    }

    /// Whether this CA issued `leaf`: the leaf's issuer name is this CA's subject, its
    /// authority key identifier (if it has one) is this CA's subject key identifier (if
    /// it has one), and its signature verifies under this CA's key. Anything that does not
    /// parse is `false`. The time is not checked.
    #[must_use]
    pub fn issued(&self, leaf: &CertificateDer<'_>) -> bool {
        let Ok((rest, ca)) = X509Certificate::from_der(self.der.as_ref()) else {
            return false;
        };
        let Ok((leaf_rest, x)) = X509Certificate::from_der(leaf.as_ref()) else {
            return false;
        };
        if !rest.is_empty()
            || !leaf_rest.is_empty()
            || x.tbs_certificate.issuer.as_raw() != ca.tbs_certificate.subject.as_raw()
        {
            return false;
        }
        let key_id = |cert: &X509Certificate<'_>, authority: bool| -> Option<Vec<u8>> {
            cert.extensions()
                .iter()
                .find_map(|e| match e.parsed_extension() {
                    ParsedExtension::AuthorityKeyIdentifier(a) if authority => {
                        a.key_identifier.as_ref().map(|k| k.0.to_vec())
                    }
                    ParsedExtension::SubjectKeyIdentifier(s) if !authority => Some(s.0.to_vec()),
                    _ => None,
                })
        };
        if let (Some(aki), Some(ski)) = (key_id(&x, true), key_id(&ca, false))
            && aki != ski
        {
            return false;
        }
        is_ecdsa_sha384(&x.signature_algorithm)
            && is_ecdsa_sha384(&x.tbs_certificate.signature)
            && x.signature_value.unused_bits == 0
            && verify_p384(
                &self.point,
                x.tbs_certificate.as_ref(),
                &x.signature_value.data,
            )
    }

    /// The certificate in DER form.
    #[must_use]
    pub const fn der(&self) -> &CertificateDer<'static> {
        &self.der
    }

    /// The pin of this CA's public key.
    #[must_use]
    pub fn pin(&self) -> CaPin {
        CaPin::of_spki_der(&self.spki)
    }

    /// The validity period.
    #[must_use]
    pub const fn validity(&self) -> Validity {
        self.validity
    }
}

/// The CA private key as PKCS#8 DER, zeroized on drop. Encrypt it before storing.
pub struct CaKeyMaterial(Zeroizing<Vec<u8>>);

impl CaKeyMaterial {
    /// Wraps stored PKCS#8 bytes.
    #[must_use]
    pub const fn from_pkcs8_der(der: Zeroizing<Vec<u8>>) -> Self {
        Self(der)
    }

    /// The PKCS#8 DER bytes.
    #[must_use]
    pub fn as_pkcs8_der(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for CaKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaKeyMaterial([REDACTED])")
    }
}

/// The CA: its certificate and private key.
pub struct Ca {
    certificate: CaCertificate,
    key: KeyPair,
}

impl Drop for Ca {
    fn drop(&mut self) {
        // rcgen's `KeyPair` is `Zeroize` but not `Drop`.
        self.key.zeroize();
    }
}

impl fmt::Debug for Ca {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ca")
            .field("certificate", &self.certificate)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// What to issue to a client. Only the CSR's public key is used.
#[derive(Debug)]
pub struct ClientCertRequest<'a> {
    /// The verified request.
    pub csr: &'a VerifiedCsr,
    /// The identity id for the URI SAN.
    pub identity: IdentityId,
    /// The identity kind: picks the profile and lifetime.
    pub kind: IdentityKind,
    /// The display name for the subject common name.
    pub name: &'a IdentityName,
    /// An upper bound for `not_after`, for example the identity's expiry.
    pub not_after_cap: Option<UnixTime>,
}

/// An issued client certificate.
#[derive(Clone, Debug)]
pub struct IssuedCertificate {
    /// The certificate.
    pub der: CertificateDer<'static>,
    /// Its serial.
    pub serial: Serial,
    /// Its validity period.
    pub validity: Validity,
}

/// Which server a certificate is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerRole {
    /// The gRPC server (port 8443).
    Grpc,
    /// The web UI (port 9443).
    Ui,
}

/// A server certificate with its freshly generated key.
pub struct ServerCredentials {
    /// `[leaf, CA]`.
    pub chain: Vec<CertificateDer<'static>>,
    key: Zeroizing<Vec<u8>>,
    /// The leaf serial.
    pub serial: Serial,
    /// The leaf validity.
    pub validity: Validity,
}

impl ServerCredentials {
    /// The private key as PKCS#8.
    ///
    /// This copies the bytes, and the returned [`PrivateKeyDer`] is **not** zeroized on
    /// drop. The caller must call `zeroize()` on it (or on the bytes it wraps) once it
    /// has been loaded into rustls, for example through the provider's
    /// `load_private_key`.
    #[must_use]
    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(self.key.to_vec()))
    }
}

impl fmt::Debug for ServerCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerCredentials")
            .field("serial", &self.serial)
            .field("validity", &self.validity)
            .field("key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

fn dn(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    dn
}

fn rcgen_serial(serial: Serial) -> SerialNumber {
    SerialNumber::from_slice(serial.as_bytes())
}

impl Ca {
    /// Creates a new CA with a fresh P-384 key. Valid from `now - 1h` for 3650 days.
    ///
    /// # Errors
    ///
    /// [`PkiError::Generate`] or [`PkiError::Random`].
    pub fn generate(now: UnixTime) -> Result<Self, PkiError> {
        Self::generate_with_serial(now, Serial::generate()?)
    }

    pub(crate) fn generate_with_serial(now: UnixTime, serial: Serial) -> Result<Self, PkiError> {
        let key = KeyGuard::new(
            KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|_| PkiError::Generate)?,
        );
        let pin = CaPin::of_spki_der(&key.get()?.subject_public_key_info());
        let mut params = CertificateParams::default();
        params.distinguished_name = dn(&format!("seraf CA {}", pin.short()));
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(rcgen_serial(serial));
        let not_before = sub(now, BACKDATE);
        params.not_before = to_offset(not_before)?;
        params.not_after = to_offset(add(now, CA_LIFETIME))?;
        let cert = params
            .self_signed(key.get()?)
            .map_err(|_| PkiError::Generate)?;
        let certificate = CaCertificate::from_der(cert.der().as_ref())?;
        Ok(Self {
            certificate,
            key: key.into_key()?,
        })
    }

    /// Rebuilds a CA from its stored certificate and key.
    ///
    /// # Errors
    ///
    /// [`PkiError::CaKeyMismatch`] if the key is not P-384 PKCS#8 or is not the
    /// certificate's key. The certificate was already checked by [`CaCertificate::from_der`].
    pub fn from_parts(certificate: CaCertificate, key: &CaKeyMaterial) -> Result<Self, PkiError> {
        let key = KeyPair::try_from(key.as_pkcs8_der()).map_err(|_| PkiError::CaKeyMismatch)?;
        // From here on the key is wiped by `Ca::drop`, including on the error paths.
        let ca = Self { certificate, key };
        if ca.key.algorithm() != &PKCS_ECDSA_P384_SHA384
            || ca.key.public_key_raw() != ca.certificate.point.as_slice()
        {
            return Err(PkiError::CaKeyMismatch);
        }
        Ok(ca)
    }

    /// The CA certificate.
    #[must_use]
    pub const fn certificate(&self) -> &CaCertificate {
        &self.certificate
    }

    /// The CA key as PKCS#8, for the store to encrypt.
    #[must_use]
    pub fn export_key(&self) -> CaKeyMaterial {
        CaKeyMaterial(Zeroizing::new(self.key.serialize_der()))
    }

    fn issuer(&self) -> Result<Issuer<'_, &KeyPair>, PkiError> {
        Issuer::from_ca_cert_der(&self.certificate.der, &self.key).map_err(|_| PkiError::Generate)
    }

    /// `not_after` for a certificate of `lifetime`, bounded by the CA and `cap`.
    fn bounded_not_after(
        &self,
        now: UnixTime,
        lifetime: Duration,
        cap: Option<UnixTime>,
    ) -> Result<UnixTime, PkiError> {
        self.certificate.validity.check(now).map_err(|e| {
            if e == PkiError::Expired {
                PkiError::CaExpired
            } else {
                e
            }
        })?;
        let ca_end = self.certificate.validity.not_after;
        if ca_end <= now {
            return Err(PkiError::CaExpired);
        }
        let mut end = add(now, lifetime).min(ca_end);
        if let Some(cap) = cap {
            end = end.min(cap);
        }
        if end <= now {
            return Err(PkiError::Lifetime);
        }
        Ok(end)
    }

    /// Issues a client certificate for a verified request.
    ///
    /// The certificate carries the request's public key and nothing else from the
    /// request: subject `CN=<name>`, one URI SAN, `CA:FALSE`, `digitalSignature`,
    /// `clientAuth`. `not_after` is the smallest of `now + 30d` (7d for personal),
    /// the request's cap and the CA's own end date.
    ///
    /// # Errors
    ///
    /// [`PkiError::CaExpired`], [`PkiError::NotYetValid`], [`PkiError::Lifetime`],
    /// [`PkiError::Random`] or [`PkiError::Generate`].
    pub fn issue_client(
        &self,
        req: &ClientCertRequest<'_>,
        now: UnixTime,
    ) -> Result<IssuedCertificate, PkiError> {
        self.issue_client_with_serial(req, now, Serial::generate()?)
    }

    pub(crate) fn issue_client_with_serial(
        &self,
        req: &ClientCertRequest<'_>,
        now: UnixTime,
        serial: Serial,
    ) -> Result<IssuedCertificate, PkiError> {
        let lifetime = match req.kind {
            IdentityKind::Runner => RUNNER_CERT_LIFETIME,
            IdentityKind::Personal => PERSONAL_CERT_LIFETIME,
            IdentityKind::Job => return Err(PkiError::KindWithoutCertificate),
        };
        let not_before = sub(now, BACKDATE);
        let not_after = self.bounded_not_after(now, lifetime, req.not_after_cap)?;

        let uri = Ia5String::try_from(identity_uri(req.kind, req.identity))
            .map_err(|_| PkiError::Generate)?;
        let mut params = CertificateParams::default();
        params.distinguished_name = dn(req.name.as_str());
        params.subject_alt_names = vec![SanType::URI(uri)];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(rcgen_serial(serial));
        params.not_before = to_offset(not_before)?;
        params.not_after = to_offset(not_after)?;
        let cert = params
            .signed_by(req.csr.spki(), &self.issuer()?)
            .map_err(|_| PkiError::Generate)?;
        Ok(IssuedCertificate {
            der: cert.der().clone(),
            serial,
            validity: Validity {
                not_before,
                not_after,
            },
        })
    }

    /// Issues a server certificate with a fresh P-384 key.
    ///
    /// The SANs are `names` plus `localhost`, `127.0.0.1` and `::1`. The chain is
    /// `[leaf, CA]`. The key is never stored by this crate.
    ///
    /// # Errors
    ///
    /// [`PkiError::CaExpired`], [`PkiError::NotYetValid`], [`PkiError::Random`] or
    /// [`PkiError::Generate`].
    pub fn issue_server(
        &self,
        role: ServerRole,
        names: &[ServerName<'_>],
        now: UnixTime,
    ) -> Result<ServerCredentials, PkiError> {
        self.issue_server_with_serial(role, names, now, Serial::generate()?)
    }

    pub(crate) fn issue_server_with_serial(
        &self,
        role: ServerRole,
        names: &[ServerName<'_>],
        now: UnixTime,
        serial: Serial,
    ) -> Result<ServerCredentials, PkiError> {
        let not_before = sub(now, BACKDATE);
        let not_after = self.bounded_not_after(now, SERVER_CERT_LIFETIME, None)?;

        let mut sans: Vec<SanType> = Vec::new();
        for name in names {
            let san = match name {
                ServerName::DnsName(d) => SanType::DnsName(
                    Ia5String::try_from(d.as_ref().to_owned()).map_err(|_| PkiError::Generate)?,
                ),
                ServerName::IpAddress(ip) => SanType::IpAddress(IpAddr::from(*ip)),
                _ => return Err(PkiError::Generate),
            };
            if !sans.contains(&san) {
                sans.push(san);
            }
        }
        let local = [
            SanType::DnsName(Ia5String::try_from("localhost").map_err(|_| PkiError::Generate)?),
            SanType::IpAddress(IpAddr::from([127, 0, 0, 1])),
            SanType::IpAddress(IpAddr::from(std::net::Ipv6Addr::LOCALHOST)),
        ];
        for san in local {
            if !sans.contains(&san) {
                sans.push(san);
            }
        }

        let key = KeyGuard::new(
            KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|_| PkiError::Generate)?,
        );
        let cn = match role {
            ServerRole::Grpc => "seraf server",
            ServerRole::Ui => "seraf ui",
        };
        let mut params = CertificateParams::default();
        params.distinguished_name = dn(cn);
        params.subject_alt_names = sans;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(rcgen_serial(serial));
        params.not_before = to_offset(not_before)?;
        params.not_after = to_offset(not_after)?;
        let cert = params
            .signed_by(key.get()?, &self.issuer()?)
            .map_err(|_| PkiError::Generate)?;
        Ok(ServerCredentials {
            chain: vec![cert.der().clone(), self.certificate.der.clone()],
            key: Zeroizing::new(key.get()?.serialize_der()),
            serial,
            validity: Validity {
                not_before,
                not_after,
            },
        })
    }
}
