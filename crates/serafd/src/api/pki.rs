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

/// The CAs the runner API uses while it is open.
pub struct CaSet {
    /// The active CA: it signs the server certificate (and, later, client certificates).
    pub issuer: Ca,
    /// The number of the active CA.
    pub issuer_id: u32,
    /// The certificates clients may present: those of the active and the next CA.
    pub trust: Vec<CaCertificate>,
}

impl fmt::Debug for CaSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaSet")
            .field("issuer_id", &self.issuer_id)
            .field("trust", &self.trust.len())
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

/// Loads the active and the next CA, checking every certificate against its key.
///
/// # Errors
///
/// [`LoadError::Missing`] without an active CA, [`LoadError::Damaged`] if a CA cannot be
/// rebuilt, and [`LoadError::Store`] while sealed or after a failed integrity check.
pub fn load(store: &Store) -> Result<CaSet, LoadError> {
    let cas = store.cas().map_err(LoadError::Store)?;
    let mut issuer = None;
    let mut trust = Vec::new();
    for (record, key) in &cas {
        match record.state {
            CaState::Active | CaState::Next => {
                let rebuilt = ca::rebuild(record, key).map_err(|e| match e {
                    CaError::Access(a) => LoadError::Store(a),
                    other => {
                        ca::log_damage(&other);
                        LoadError::Damaged
                    }
                })?;
                trust.push(rebuilt.certificate().clone());
                if record.state == CaState::Active {
                    issuer = Some((record.ca_id, rebuilt));
                }
            }
            CaState::Retired => {}
        }
    }
    let (issuer_id, issuer) = issuer.ok_or(LoadError::Missing)?;
    Ok(CaSet {
        issuer,
        issuer_id,
        trust,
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
        ca_certificates: ca.trust.iter().map(|c| c.der().as_ref().to_vec()).collect(),
        not_after: issued.record.not_after,
    }
}
