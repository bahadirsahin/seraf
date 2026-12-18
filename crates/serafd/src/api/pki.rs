//! The runner API's only use of `seraf-pki` (ADR 0018 and 0019): loading the CAs from the
//! store and issuing the server certificate.

use std::fmt;
use std::time::Duration;

use rustls_pki_types::ServerName;
use seraf_core::{IdentityId, IdentityKind, IdentityName};
use seraf_pki::{
    Ca, CaCertificate, ClientCertRequest, IssuedCertificate, PkiError, ServerCredentials,
    ServerRole, UnixTime, VerifiedCsr,
};
use seraf_proto::v1;
use seraf_store::{AccessError, CaState, NewCertificate, Store};

use super::errors::{ApiError, CsrProblem};
use crate::ca::{self, CaError};

/// The numbers and states of the stored CAs. A cycle compares it with the store's to learn
/// that the CAs changed (ADR 0023, "the listener restarts on every CA change").
pub type CaEpoch = Vec<(u32, CaState)>;

/// The CAs the runner API uses while it is open (ADR 0023, section 1).
///
/// Two lists with different jobs: `roots` decides which client certificates the handshake
/// accepts, `bundle` is what `Enroll` and `Renew` hand to a runner as its new trust.
pub struct CaSet {
    /// The active CA: it signs the server certificate and the client certificates.
    pub issuer: Ca,
    /// The number of the active CA.
    pub issuer_id: u32,
    /// The roots for client certificates: the active CA and a retired one. A CA that is
    /// only prepared (`next`) has signed nothing and is not a root.
    pub roots: Vec<CaCertificate>,
    /// What a runner is told to trust: the active and the next CA. A retired CA is never
    /// in it.
    pub bundle: Vec<CaCertificate>,
    /// The CAs this set was built from.
    pub epoch: CaEpoch,
}

impl fmt::Debug for CaSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaSet")
            .field("issuer_id", &self.issuer_id)
            .field("roots", &self.roots.len())
            .field("bundle", &self.bundle.len())
            .finish_non_exhaustive()
    }
}

/// Why the runner API cannot use the store's CAs.
#[derive(Debug)]
pub enum LoadError {
    /// The store has no active CA.
    Missing,
    /// A CA certificate and its key do not belong together, or do not parse.
    Damaged,
    /// The store refused: sealed or the access data failed its check.
    Store(AccessError),
}

/// The numbers and states of the stored CAs, without reading any key.
///
/// # Errors
///
/// Whatever the store refuses: sealed, or a failed integrity check.
pub fn epoch(store: &Store) -> Result<CaEpoch, AccessError> {
    Ok(store
        .ca_records()?
        .iter()
        .map(|r| (r.ca_id, r.state))
        .collect())
}

/// Loads the CAs, checking every certificate that has a key against it. The roots of a
/// retired CA come from its certificate alone: its key no longer exists.
///
/// # Errors
///
/// [`LoadError::Missing`] without an active CA, [`LoadError::Damaged`] if a CA cannot be
/// rebuilt, and [`LoadError::Store`] while sealed or after a failed integrity check.
pub fn load(store: &Store) -> Result<CaSet, LoadError> {
    let cas = store.cas().map_err(LoadError::Store)?;
    let records = store.ca_records().map_err(LoadError::Store)?;
    let mut issuer = None;
    let mut roots = Vec::new();
    let mut bundle = Vec::new();
    for (record, key) in &cas {
        let rebuilt = ca::rebuild(record, key).map_err(|e| match e {
            CaError::Access(a) => LoadError::Store(a),
            other => {
                ca::log_damage(&other);
                LoadError::Damaged
            }
        })?;
        bundle.push(rebuilt.certificate().clone());
        if record.state == CaState::Active {
            roots.push(rebuilt.certificate().clone());
            issuer = Some((record.ca_id, rebuilt));
        }
    }
    for record in records.iter().filter(|r| r.state == CaState::Retired) {
        let cert = CaCertificate::from_der(&record.cert_der).map_err(|e| {
            ca::log_damage(&CaError::Damaged(e));
            LoadError::Damaged
        })?;
        roots.push(cert);
    }
    let (issuer_id, issuer) = issuer.ok_or(LoadError::Missing)?;
    // The epoch is made of what was loaded: if the store changed in the meantime, the
    // cycle sees the difference at its next look and ends.
    let mut epoch: CaEpoch = cas
        .iter()
        .map(|(r, _)| (r.ca_id, r.state))
        .chain(
            records
                .iter()
                .filter(|r| r.state == CaState::Retired)
                .map(|r| (r.ca_id, r.state)),
        )
        .collect();
    epoch.sort_by_key(|(id, _)| *id);
    Ok(CaSet {
        issuer,
        issuer_id,
        roots,
        bundle,
        epoch,
    })
}

/// Issues the server certificate with a fresh key: `[leaf, CA]`.
///
/// # Errors
///
/// Whatever the PKI crate refuses, for example an expired CA.
pub fn issue_server(
    ca: &Ca,
    names: &[ServerName<'static>],
    now: UnixTime,
) -> Result<ServerCredentials, seraf_pki::PkiError> {
    ca.issue_server(ServerRole::Grpc, names, now)
}

/// Unix seconds as the PKI crate's time; before 1970 reads as 1970.
#[must_use]
pub fn unix_time(secs: i64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(secs).unwrap_or(0)))
}

/// Unix seconds from the PKI crate's time.
#[must_use]
pub fn unix_secs(time: UnixTime) -> i64 {
    i64::try_from(time.as_secs()).unwrap_or(i64::MAX)
}

/// Checks a certificate request: its signature and its key type. Only its public key is
/// kept; everything else it asks for is ignored.
///
/// # Errors
///
/// [`ApiError::CsrRefused`] with the problem.
pub fn verify_csr(der: &[u8]) -> Result<VerifiedCsr, ApiError> {
    VerifiedCsr::from_der(der).map_err(|e| {
        ApiError::CsrRefused(match e {
            PkiError::CsrTooLarge => CsrProblem::TooLarge,
            PkiError::CsrSignature => CsrProblem::BadSignature,
            PkiError::UnsupportedKey => CsrProblem::UnsupportedKey,
            _ => CsrProblem::Malformed,
        })
    })
}

/// A client certificate that was issued and is still to be recorded.
pub struct Issued {
    /// The certificate and its serial and validity.
    pub certificate: IssuedCertificate,
    /// What the store records about it.
    pub record: NewCertificate,
}

/// Has the active CA issue a client certificate for the key of `csr`, valid to at most
/// `cap`.
///
/// # Errors
///
/// [`ApiError::Internal`] if the CA cannot issue, for example because it expired.
pub fn issue_client(
    ca: &CaSet,
    csr: &VerifiedCsr,
    who: (IdentityId, IdentityKind, &IdentityName),
    cap: Option<i64>,
    now: i64,
) -> Result<Issued, ApiError> {
    let (identity, kind, name) = who;
    let certificate = ca
        .issuer
        .issue_client(
            &ClientCertRequest {
                csr,
                identity,
                kind,
                name,
                not_after_cap: cap.map(unix_time),
            },
            unix_time(now),
        )
        .map_err(|e| ApiError::internal("issue certificate", &e))?;
    let record = NewCertificate {
        serial: *certificate.serial.as_bytes(),
        ca_id: ca.issuer_id,
        issued_at: now,
        not_after: unix_secs(certificate.validity.not_after),
    };
    Ok(Issued {
        certificate,
        record,
    })
}

/// The certificate as the API sends it, with every CA the client must trust.
#[must_use]
pub fn wire_certificate(ca: &CaSet, issued: &Issued) -> v1::IssuedCertificate {
    v1::IssuedCertificate {
        certificate: issued.certificate.der.as_ref().to_vec(),
        ca_certificates: ca
            .bundle
            .iter()
            .map(|c| c.der().as_ref().to_vec())
            .collect(),
        not_after: issued.record.not_after,
    }
}
