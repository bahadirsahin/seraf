//! The runner API's only use of `seraf-pki` (ADR 0018 and 0019): loading the CAs from the
//! store and issuing the server certificate.

use std::fmt;

use rustls_pki_types::ServerName;
use seraf_pki::{Ca, CaCertificate, ServerCredentials, ServerRole, UnixTime};
use seraf_store::{AccessError, CaState, Store};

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
