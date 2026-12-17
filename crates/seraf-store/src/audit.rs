//! The audit log: security-relevant operations on the keystore (ADR 0016).
//!
//! Details are fixed texts that contain at most key ids, identity and
//! certificate names, serials, peer addresses and, for variables,
//! the scope, repository, environment and variable name; never passphrases,
//! keys or values. The table is unencrypted metadata.

use rusqlite::{Connection, params};

use crate::error::StoreError;
use crate::keystore::now;

/// Control-socket commands, i.e. the container. Runner API calls use `identity:NAME`.
pub(crate) const ACTOR_CONTAINER: &str = "container";

/// Action names.
pub(crate) mod action {
    pub(crate) const KEYSTORE_INIT: &str = "keystore.init";
    pub(crate) const RECOVERY_UNSEAL: &str = "recovery.unseal";
    pub(crate) const PASSPHRASE_RESET: &str = "passphrase.reset";
    pub(crate) const PASSPHRASE_CHANGE: &str = "passphrase.change";
    pub(crate) const KEYSTORE_REKEY: &str = "keystore.rekey";
    pub(crate) const RECOVERY_ROTATE: &str = "recovery.rotate";
    pub(crate) const VARIABLE_SET: &str = "variable.set";
    pub(crate) const VARIABLE_DELETE: &str = "variable.delete";
    pub(crate) const REPOSITORY_CREATE: &str = "repository.create";
    pub(crate) const ENVIRONMENT_CREATE: &str = "environment.create";
    pub(crate) const CA_CREATE: &str = "ca.create";
    pub(crate) const CA_REPLACE: &str = "ca.replace";
    pub(crate) const IDENTITY_CREATE: &str = "identity.create";
    pub(crate) const IDENTITY_DELETE: &str = "identity.delete";
    pub(crate) const IDENTITY_REVOKE: &str = "identity.revoke";
    pub(crate) const IDENTITY_UNENROLL: &str = "identity.unenroll";
    pub(crate) const IDENTITY_ENROLL: &str = "identity.enroll";
    pub(crate) const CERTIFICATE_RENEW: &str = "certificate.renew";
    pub(crate) const CERTIFICATE_REUSE: &str = "certificate.reuse";
    pub(crate) const CERTIFICATE_FIRST_USE: &str = "certificate.first_use";
    pub(crate) const RULE_ADD: &str = "rule.add";
    pub(crate) const RULE_REMOVE: &str = "rule.remove";
    pub(crate) const TOKEN_CREATE: &str = "token.create";
    pub(crate) const ENVIRONMENT_PROTECT: &str = "environment.protect";
    pub(crate) const ENVIRONMENT_UNPROTECT: &str = "environment.unprotect";
    pub(crate) const VARIABLE_READ: &str = "variable.read";
    pub(crate) const ACCESS_DENIED: &str = "access.denied";
    pub(crate) const ACCESS_ACCEPT: &str = "access.accept";
    pub(crate) const ACCESS_RESET: &str = "access.reset";
    pub(crate) const STORE_BACKUP: &str = "store.backup";
    pub(crate) const STORE_RESTORE: &str = "store.restore";
}

/// How an audited operation ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    /// The operation was done.
    Success,
    /// The caller did not hold the right key or passphrase.
    Denied,
    /// The operation failed for another reason.
    Error,
}

impl AuditOutcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }

    fn from_stored(s: &str) -> Result<Self, StoreError> {
        match s {
            "success" => Ok(Self::Success),
            "denied" => Ok(Self::Denied),
            "error" => Ok(Self::Error),
            _ => Err(StoreError::Integrity),
        }
    }
}

/// One audit log entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    /// Row id, increasing.
    pub id: i64,
    /// Unix seconds, UTC.
    pub created_at: i64,
    /// Who did it (`container`).
    pub actor: String,
    /// What was done, e.g. `recovery.rotate`.
    pub action: String,
    /// How it ended.
    pub outcome: AuditOutcome,
    /// A short text with at most key ids, or a scope and names, in it; never a value.
    pub detail: String,
}

/// Writes an entry. Use inside the transaction of the change it records.
pub(crate) fn record(
    conn: &Connection,
    action: &str,
    outcome: AuditOutcome,
    detail: &str,
) -> Result<(), StoreError> {
    record_as(conn, ACTOR_CONTAINER, action, outcome, detail)
}

/// Writes an entry for `actor`: `container`, `identity:NAME` or `anonymous`.
pub(crate) fn record_as(
    conn: &Connection,
    actor: &str,
    action: &str,
    outcome: AuditOutcome,
    detail: &str,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO audit_log (created_at, actor, action, outcome, detail) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![now(), actor, action, outcome.as_str(), detail],
    )?;
    Ok(())
}

/// Writes an entry and ignores any error: a failed attempt must still fail the same way.
pub(crate) fn record_best_effort(
    conn: &Connection,
    action: &str,
    outcome: AuditOutcome,
    detail: &str,
) {
    let _ = record(conn, action, outcome, detail);
}

/// Writes an entry for `actor` and ignores any error.
pub(crate) fn record_best_effort_as(
    conn: &Connection,
    actor: &str,
    action: &str,
    outcome: AuditOutcome,
    detail: &str,
) {
    let _ = record_as(conn, actor, action, outcome, detail);
}

/// The newest `limit` entries, newest first.
pub(crate) fn recent(conn: &Connection, limit: u32) -> Result<Vec<AuditEvent>, StoreError> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, created_at, actor, action, outcome, detail FROM audit_log \
         ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut events = Vec::new();
    for row in rows {
        let (id, created_at, actor, action, outcome, detail) = row?;
        events.push(AuditEvent {
            id,
            created_at,
            actor,
            action,
            outcome: AuditOutcome::from_stored(&outcome)?,
            detail,
        });
    }
    Ok(events)
}
