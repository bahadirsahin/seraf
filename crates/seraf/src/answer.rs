//! Checking what the server answers to `Enroll` and `Renew`, before anything is written
//! (ADR 0019 B5).
//!
//! A server that is trusted can still send something that would leave this machine with
//! files it cannot use, so the answer is checked first: the certificate must be for the
//! key that was generated here, it must verify against the CA bundle that came with it,
//! and, for `enroll`, the CA that was pinned must be in that bundle.

use rustls_pki_types::UnixTime;
use seraf_pki::{
    CaCertificate, CertIdentity, CertificateDer, ClientKey, certificates_to_pem,
    verify_client_certificate,
};
use seraf_proto::v1::IssuedCertificate;
use zeroize::Zeroizing;

use crate::exit::Failure;
use crate::messages::{self, AnswerFault};

/// The most CA certificates an answer may carry (an active one and a next one, with room).
const MAX_CAS: usize = 8;

/// An answer that passed every check.
pub struct Accepted {
    /// What the certificate says.
    pub identity: CertIdentity,
    /// The text of `ca.pem`: exactly the CA certificates of the answer.
    pub ca_pem: String,
    /// The certificate as PEM.
    pub certificate_pem: String,
}

/// What the bundle of an answer must still hold from before.
#[derive(Clone, Copy)]
pub enum Anchor<'a> {
    /// `enroll`: this CA, the one that was pinned.
    Pinned(&'a CaCertificate),
    /// `renew`: at least one of the CAs this machine trusted until now, by public key.
    /// The server of this connection was verified against them, so a bundle that drops
    /// all of them would leave this machine unable to verify that server again.
    OneOf(&'a [CaCertificate]),
}

/// Checks `issued` for `key` at time `now`, and that the bundle holds the `anchor`.
///
/// # Errors
///
/// C43 with what was wrong.
pub fn check(
    command: &str,
    issued: &IssuedCertificate,
    key: &ClientKey,
    anchor: Anchor<'_>,
    now: UnixTime,
) -> Result<Accepted, Failure> {
    let refuse = |fault| messages::answer_refused(command, fault);
    if issued.ca_certificates.is_empty() || issued.ca_certificates.len() > MAX_CAS {
        return Err(refuse(AnswerFault::Unreadable));
    }
    let cert = CertificateDer::from(issued.certificate.clone());
    let mut cas = Vec::with_capacity(issued.ca_certificates.len());
    for der in &issued.ca_certificates {
        cas.push(CaCertificate::from_der(der).map_err(|_| refuse(AnswerFault::Unreadable))?);
    }
    let anchored = match anchor {
        Anchor::Pinned(pinned) => cas
            .iter()
            .any(|ca| ca.der().as_ref() == pinned.der().as_ref()),
        Anchor::OneOf(before) => cas
            .iter()
            .any(|ca| before.iter().any(|old| old.pin() == ca.pin())),
    };
    if !anchored {
        return Err(refuse(AnswerFault::PinnedCaMissing));
    }
    if !key.matches(&cert) {
        return Err(refuse(AnswerFault::WrongKey));
    }
    let identity = verify_client_certificate(&cas, &cert, now)
        .map_err(|_| refuse(AnswerFault::NotVerified))?;
    let ders: Vec<CertificateDer<'static>> = cas.iter().map(|ca| ca.der().clone()).collect();
    Ok(Accepted {
        identity,
        ca_pem: certificates_to_pem(&ders),
        certificate_pem: certificates_to_pem(&[cert]),
    })
}

/// The text of `credentials.pem`: the key, then the certificate, in one buffer that is
/// wiped when it is dropped and never grows.
#[must_use]
pub fn credentials_text(key: &ClientKey, certificate_pem: &str) -> Zeroizing<String> {
    let key_pem = key.to_pkcs8_pem();
    let mut out = Zeroizing::new(String::with_capacity(key_pem.len() + certificate_pem.len()));
    out.push_str(&key_pem);
    out.push_str(certificate_pem);
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use seraf_pki::{ClientKey, certificates_from_pem};

    use super::*;
    use crate::credentials::testing::{at, issue, issue_for, new_ca, now_secs};

    // L3: a renewal whose bundle holds none of the CAs trusted so far is refused.
    #[test]
    fn a_renewal_bundle_must_keep_a_ca_that_was_trusted() {
        let ca = new_ca(now_secs());
        let old_ca = ca.certificate().clone();
        let issued = issue(ca, now_secs());
        let key = ClientKey::from_pkcs8_pem(&issued.pem_a).unwrap();
        let cert = certificates_from_pem(issued.pem_b.as_bytes())
            .unwrap()
            .remove(0);
        let answer = IssuedCertificate {
            certificate: cert.as_ref().to_vec(),
            ca_certificates: vec![old_ca.der().as_ref().to_vec()],
            not_after: 0,
        };
        let now = at(now_secs() + Duration::from_secs(60).as_secs());
        let other = new_ca(now_secs()).certificate().clone();
        assert!(
            check(
                "renew",
                &answer,
                &key,
                Anchor::OneOf(std::slice::from_ref(&old_ca)),
                now
            )
            .is_ok()
        );
        let err = check("renew", &answer, &key, Anchor::OneOf(&[other]), now)
            .err()
            .unwrap();
        assert!(err.message.contains("the server's answer was refused"));
    }

    /// An answer for `key` with `cert_pem`'s certificate and the bundle `cas`.
    fn answer_for(cert_pem: &str, cas: &[&CaCertificate]) -> IssuedCertificate {
        let cert = certificates_from_pem(cert_pem.as_bytes())
            .unwrap()
            .remove(0);
        IssuedCertificate {
            certificate: cert.as_ref().to_vec(),
            ca_certificates: cas.iter().map(|c| c.der().as_ref().to_vec()).collect(),
            not_after: 0,
        }
    }

    // ADR 0023: the bundle sequence of a planned rollover, [A], [A, B], [B], is accepted
    // across renewals. Each renewal is anchored on what `ca.pem` held before it.
    #[test]
    fn the_bundles_of_a_rollover_are_accepted_across_renewals() {
        let now = now_secs();
        let ca_a = new_ca(now);
        let ca_b = new_ca(now);
        let (a, b) = (ca_a.certificate().clone(), ca_b.certificate().clone());
        let later = at(now + 60);

        // Phase 0 to 1: a certificate from A, bundle [A, B]; ca.pem was [A].
        let key = ClientKey::generate().unwrap();
        let first = issue_for(&ca_a, &key, now);
        let ok = check(
            "renew",
            &answer_for(&first, &[&a, &b]),
            &key,
            Anchor::OneOf(std::slice::from_ref(&a)),
            later,
        )
        .unwrap();
        let bundle = certificates_from_pem(ok.ca_pem.as_bytes()).unwrap();
        assert!(bundle.len() == 2, "ca.pem becomes [A, B]");

        // Phase 2: a certificate from B, bundle [B]; ca.pem was [A, B].
        let key = ClientKey::generate().unwrap();
        let second = issue_for(&ca_b, &key, now);
        let before = [a.clone(), b.clone()];
        let ok = check(
            "renew",
            &answer_for(&second, &[&b]),
            &key,
            Anchor::OneOf(&before),
            later,
        )
        .unwrap();
        let bundle = certificates_from_pem(ok.ca_pem.as_bytes()).unwrap();
        assert!(bundle.len() == 1, "ca.pem becomes [B]: A is dropped");
        assert!(bundle[0].as_ref() == b.der().as_ref());

        // Phase 3: a renewal with [B] while ca.pem is [B].
        let key = ClientKey::generate().unwrap();
        let third = issue_for(&ca_b, &key, now);
        assert!(
            check(
                "renew",
                &answer_for(&third, &[&b]),
                &key,
                Anchor::OneOf(std::slice::from_ref(&b)),
                later,
            )
            .is_ok()
        );
    }

    // ADR 0023: a bundle with no CA that was trusted is refused, even if the certificate
    // verifies against it (a runner that missed [A, B] cannot jump from [A] to [B]).
    #[test]
    fn a_bundle_without_a_trusted_ca_is_refused() {
        let now = now_secs();
        let ca_a = new_ca(now);
        let ca_b = new_ca(now);
        let (a, b) = (ca_a.certificate().clone(), ca_b.certificate().clone());
        let key = ClientKey::generate().unwrap();
        let cert = issue_for(&ca_b, &key, now);
        let err = check(
            "renew",
            &answer_for(&cert, &[&b]),
            &key,
            Anchor::OneOf(std::slice::from_ref(&a)),
            at(now + 60),
        )
        .err()
        .unwrap();
        assert!(err.message.contains("the server's answer was refused"));
    }

    // ADR 0023: a bundle that keeps a trusted CA but does not verify the certificate is
    // refused too.
    #[test]
    fn a_certificate_that_the_bundle_does_not_verify_is_refused() {
        let now = now_secs();
        let ca_a = new_ca(now);
        let ca_b = new_ca(now);
        let (a, b) = (ca_a.certificate().clone(), ca_b.certificate().clone());
        let key = ClientKey::generate().unwrap();
        // Signed by A, but the bundle holds only B, which was trusted before as well.
        let cert = issue_for(&ca_a, &key, now);
        let before = [a, b.clone()];
        assert!(
            check(
                "renew",
                &answer_for(&cert, &[&b]),
                &key,
                Anchor::OneOf(&before),
                at(now + 60),
            )
            .is_err()
        );
    }
}
