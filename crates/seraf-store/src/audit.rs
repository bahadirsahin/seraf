//! The audit log: security-relevant operations on the keystore (ADR 0016).
//!
//! Details are fixed texts that contain at most key ids, identity and
//! certificate names, serials, peer addresses and, for variables,
//! the scope, repository, environment and variable name; never passphrases,
//! keys or values. The table is unencrypted metadata.

use std::fmt::Write as _;

use rusqlite::{Connection, params};
use seraf_auth::audit::Actor;
use seraf_core::{Context, VariableName};

use crate::error::StoreError;
use crate::keystore::now;

/// Control-socket commands, i.e. the container. Runner API calls use `identity:NAME`.
pub(crate) const ACTOR_CONTAINER: &str = "container";

/// The expiry scheduler (ADR 0024): reminders and the like that nobody asked for just now.
pub(crate) const ACTOR_SYSTEM: &str = "system";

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
    pub(crate) const VARIABLE_NOTE: &str = "variable.note";
    pub(crate) const REPOSITORY_CREATE: &str = "repository.create";
    pub(crate) const ENVIRONMENT_CREATE: &str = "environment.create";
    pub(crate) const CA_CREATE: &str = "ca.create";
    pub(crate) const CA_REPLACE: &str = "ca.replace";
    pub(crate) const CA_ROTATE: &str = "ca.rotate";
    pub(crate) const CA_ACTIVATE: &str = "ca.activate";
    pub(crate) const CA_DELETE: &str = "ca.delete";
    pub(crate) const IDENTITY_CREATE: &str = "identity.create";
    pub(crate) const IDENTITY_DELETE: &str = "identity.delete";
    pub(crate) const IDENTITY_REVOKE: &str = "identity.revoke";
    pub(crate) const IDENTITY_REINSTATE: &str = "identity.reinstate";
    pub(crate) const OIDC_ISSUER_ADD: &str = "oidc.issuer.add";
    pub(crate) const OIDC_ISSUER_UPDATE: &str = "oidc.issuer.update";
    pub(crate) const OIDC_ISSUER_REMOVE: &str = "oidc.issuer.rm";
    pub(crate) const OIDC_MAP_ADD: &str = "oidc.map.add";
    pub(crate) const OIDC_MAP_REMOVE: &str = "oidc.map.rm";
    pub(crate) const OIDC_TRUST_ADD: &str = "oidc.trust.add";
    pub(crate) const OIDC_TRUST_REMOVE: &str = "oidc.trust.rm";
    pub(crate) const OIDC_DENIED: &str = "oidc.denied";
    pub(crate) const OIDC_RENAME_SEEN: &str = "oidc.rename-seen";
    pub(crate) const OIDC_KEYS_REFRESH: &str = "oidc.keys.refresh";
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
    pub(crate) const VARIABLE_ENABLE: &str = "variable.enable";
    pub(crate) const VARIABLE_DISABLE: &str = "variable.disable";
    pub(crate) const VARIABLE_EXPIRY: &str = "variable.expiry";
    pub(crate) const VARIABLE_WITHHELD: &str = "variable.withheld";
    pub(crate) const VARIABLE_REMINDER: &str = "variable.reminder";
    pub(crate) const VARIABLE_EXPIRED: &str = "variable.expired";
    pub(crate) const WEBHOOK_SET: &str = "webhook.set";
    pub(crate) const WEBHOOK_ENABLE: &str = "webhook.enable";
    pub(crate) const WEBHOOK_DISABLE: &str = "webhook.disable";
    pub(crate) const WEBHOOK_CLEAR: &str = "webhook.clear";
    pub(crate) const WEBHOOK_ROTATE: &str = "webhook.rotate";
    pub(crate) const WEBHOOK_TEST: &str = "webhook.test";
    pub(crate) const WEBHOOK_DELIVERY: &str = "webhook.delivery";
    pub(crate) const ACCESS_DENIED: &str = "access.denied";
    pub(crate) const ACCESS_ACCEPT: &str = "access.accept";
    pub(crate) const ACCESS_RESET: &str = "access.reset";
    pub(crate) const ACCESS_REFUSED: &str = "access.refused";
    pub(crate) const ACCESS_OIDC_REMOVE: &str = "access.oidc_remove";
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
    /// The variable the entry is about, as `variable:<global|repository|environment>:<repository
    /// slug>:<environment name>:<name>`; `None` for everything else.
    pub subject: Option<String>,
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
    record_full(conn, now(), actor, action, outcome, detail, None)
}

/// Writes an entry about one variable; `subject` is its [`subject`] text.
pub(crate) fn record_subject_as(
    conn: &Connection,
    actor: &str,
    action: &str,
    outcome: AuditOutcome,
    detail: &str,
    subject: &str,
) -> Result<(), StoreError> {
    record_full(conn, now(), actor, action, outcome, detail, Some(subject))
}

/// Writes an entry with every column given.
pub(crate) fn record_full(
    conn: &Connection,
    at: i64,
    actor: &str,
    action: &str,
    outcome: AuditOutcome,
    detail: &str,
    subject: Option<&str>,
) -> Result<(), StoreError> {
    #[cfg(any(test, feature = "test-util"))]
    crate::probe::count_audit_insert();
    match subject {
        Some(subject) => conn.execute(
            "INSERT INTO audit_log (created_at, actor, action, outcome, detail, subject) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![at, actor, action, outcome.as_str(), detail, subject],
        )?,
        // Without a subject the column is not named, so this also works on a restored
        // database that has not been migrated yet (restore writes its entry before that).
        None => conn.execute(
            "INSERT INTO audit_log (created_at, actor, action, outcome, detail) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![at, actor, action, outcome.as_str(), detail],
        )?,
    };
    Ok(())
}

/// The audit subject of a variable: `variable:<scope>:<repository>:<environment>:<name>`.
/// Slugs, environment names and variable names cannot contain `:`.
pub(crate) fn subject(
    scope: seraf_core::Scope,
    repository: &str,
    environment: &str,
    name: &str,
) -> String {
    let scope = match scope {
        seraf_core::Scope::Global => "global",
        seraf_core::Scope::Repository => "repository",
        seraf_core::Scope::Environment => "environment",
    };
    format!("variable:{scope}:{repository}:{environment}:{name}")
}

/// The detail of the `variable.read` entry of one answer, written as the secured values are
/// read: one string, however long the list is.
pub(crate) struct SecuredRead {
    detail: String,
    count: usize,
    /// The variable, while there is exactly one.
    only: Option<(seraf_core::Scope, VariableName)>,
}

impl SecuredRead {
    pub(crate) fn new(ctx: &Context) -> Self {
        Self {
            detail: format!("{ctx}; "),
            count: 0,
            only: None,
        }
    }

    /// Adds one secured value of the answer.
    pub(crate) fn add(&mut self, name: &VariableName, scope: seraf_core::Scope, version: u32) {
        if self.count > 0 {
            self.detail.push_str(", ");
        }
        // Writing into a `String` cannot fail.
        let _ = write!(self.detail, "{name} ({scope:?}, version {version})");
        self.only = (self.count == 0).then(|| (scope, name.clone()));
        self.count += 1;
    }

    /// The detail so far and, if exactly one value was added, its variable; `None` if no
    /// value was added: then there is nothing to record.
    pub(crate) fn into_parts(self) -> Option<(String, Option<(seraf_core::Scope, VariableName)>)> {
        (self.count > 0).then_some((self.detail, self.only))
    }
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
        "SELECT id, created_at, actor, action, outcome, detail, subject FROM audit_log \
         ORDER BY id DESC LIMIT ?1",
    )?;
    collect(stmt.query_map([limit], row_tuple)?)
}

/// The most `exclude_actions` honoured by [`for_subject`].
const MAX_EXCLUDED_ACTIONS: usize = 16;

/// The SQL of [`for_subject`] with `n` excluded actions.
fn subject_sql(n: usize) -> String {
    let excluded = if n == 0 {
        String::new()
    } else {
        let marks = vec!["?"; n].join(",");
        format!(" AND action NOT IN ({marks})")
    };
    format!(
        "SELECT id, created_at, actor, action, outcome, detail, subject FROM audit_log \
         WHERE subject = ?{excluded} ORDER BY id DESC LIMIT ?"
    )
}

/// The newest `limit` entries about `subject` without the `exclude_actions`, newest first.
pub(crate) fn for_subject(
    conn: &Connection,
    subject: &str,
    exclude_actions: &[&str],
    limit: u32,
) -> Result<Vec<AuditEvent>, StoreError> {
    let excluded = exclude_actions
        .get(..MAX_EXCLUDED_ACTIONS)
        .unwrap_or(exclude_actions);
    let mut stmt = conn.prepare_cached(&subject_sql(excluded.len()))?;
    let mut params: Vec<&dyn rusqlite::ToSql> = vec![&subject];
    params.extend(excluded.iter().map(|a| a as &dyn rusqlite::ToSql));
    params.push(&limit);
    collect(stmt.query_map(params.as_slice(), row_tuple)?)
}

type Row7 = (i64, i64, String, String, String, String, Option<String>);

fn row_tuple(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row7> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn collect(
    rows: impl Iterator<Item = rusqlite::Result<Row7>>,
) -> Result<Vec<AuditEvent>, StoreError> {
    let mut events = Vec::new();
    for row in rows {
        let (id, created_at, actor, action, outcome, detail, subject) = row?;
        events.push(AuditEvent {
            id,
            created_at,
            actor,
            action,
            outcome: AuditOutcome::from_stored(&outcome)?,
            detail,
            subject,
        });
    }
    Ok(events)
}

/// Why an [`AuditDetail`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuditDetailError {
    /// More than [`AuditDetail::MAX_PAIRS`] pairs.
    #[error("too many audit detail pairs")]
    TooManyPairs,
    /// A key that is not 1 to 32 characters of `a-z` and `_`.
    #[error("invalid audit detail key")]
    InvalidKey,
    /// A value that is empty, longer than 128 bytes, or has a character other than
    /// printable ASCII without space and `=`.
    #[error("invalid audit detail value")]
    InvalidValue,
}

/// Extra `key=value` pairs the caller adds to the detail of the audit rows a write makes,
/// e.g. which session of a user made the change. They follow the store's own detail,
/// each after a space.
///
/// Never put a secret, token or password in it: the audit log is readable by admins and
/// copied into backups.
///
/// Keys are 1 to 32 characters of `a-z` and `_`; values are 1 to 128 bytes of printable
/// ASCII without space and `=`; at most [`AuditDetail::MAX_PAIRS`] pairs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditDetail {
    /// The text to append, with a leading space before each pair.
    text: String,
    pairs: usize,
}

impl AuditDetail {
    /// The most pairs one detail may hold.
    pub const MAX_PAIRS: usize = 4;
    /// The longest key, in bytes.
    pub const MAX_KEY_BYTES: usize = 32;
    /// The longest value, in bytes.
    pub const MAX_VALUE_BYTES: usize = 128;

    /// Builds a detail from `pairs`.
    ///
    /// # Errors
    ///
    /// [`AuditDetailError`] for a bad key or value or too many pairs.
    pub fn new<'a>(
        pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, AuditDetailError> {
        let mut out = Self::default();
        for (key, value) in pairs {
            if out.pairs == Self::MAX_PAIRS {
                return Err(AuditDetailError::TooManyPairs);
            }
            if key.is_empty()
                || key.len() > Self::MAX_KEY_BYTES
                || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            {
                return Err(AuditDetailError::InvalidKey);
            }
            if value.is_empty()
                || value.len() > Self::MAX_VALUE_BYTES
                || !value.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
            {
                return Err(AuditDetailError::InvalidValue);
            }
            out.text.push(' ');
            out.text.push_str(key);
            out.text.push('=');
            out.text.push_str(value);
            out.pairs += 1;
        }
        Ok(out)
    }
}

/// Who makes a change, for the actor-aware writes (`*_as`): an [`Actor`] and optionally an
/// [`AuditDetail`]. A bare `&Actor` converts into it with no detail.
#[derive(Clone, Debug)]
pub struct Acting<'a> {
    actor: std::borrow::Cow<'a, Actor>,
    detail: Option<AuditDetail>,
}

impl<'a> Acting<'a> {
    /// `actor`, with `detail` appended to the detail of every audit row the write makes.
    #[must_use]
    pub const fn with_detail(actor: &'a Actor, detail: AuditDetail) -> Self {
        Self {
            actor: std::borrow::Cow::Borrowed(actor),
            detail: Some(detail),
        }
    }

    /// The same actor and detail, owned, so that it can move to another thread.
    #[must_use]
    pub fn into_owned(self) -> Acting<'static> {
        Acting {
            actor: std::borrow::Cow::Owned(self.actor.into_owned()),
            detail: self.detail,
        }
    }

    /// The actor as written to the audit row.
    pub(crate) fn actor_text(&self) -> String {
        self.actor.to_string()
    }

    /// Whether the change comes from the container (the control socket), not from a signed-in
    /// user: only the container may allow internal webhook targets (ADR 0024).
    pub(crate) fn is_container(&self) -> bool {
        matches!(*self.actor, Actor::Container)
    }

    /// The text to append to a detail: empty, or ` key=value` pairs.
    pub(crate) fn suffix(&self) -> String {
        self.detail
            .as_ref()
            .map_or_else(String::new, |d| d.text.clone())
    }
}

impl<'a> From<&'a Actor> for Acting<'a> {
    fn from(actor: &'a Actor) -> Self {
        Self {
            actor: std::borrow::Cow::Borrowed(actor),
            detail: None,
        }
    }
}
