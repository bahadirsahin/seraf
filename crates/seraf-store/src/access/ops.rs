//! The access operations on [`Store`]: administration, CA storage, the integrity
//! commands and everything the runner API does. See ADR 0019.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use seraf_core::{
    Context, EnvironmentName, IdentityId, IdentityKind, IdentityName, RepositorySlug, VariableName,
};
use subtle::ConstantTimeEq;

use super::ca::{CaInvariant, ca_certificate_fingerprint, check_ca_set};
use super::integrity::{AccessKey, Table, ca_mac, set_mac};
use super::oidc::{self, JobTokenRefusal, proof::OidcProof};
use super::policy::{Decision, decide};
use super::refusal::{self, Finding, Note, NoteKind, SavePoint, Unusable};
use super::snapshot::{
    AccessData, AccessSnapshot, CaRow, CertRow, FINGERPRINT_BYTES, IdentityRow, IntegrityRead,
    IntegrityReport, LifecycleKey, LifecycleRow, MAX_ACCESS_ROWS, MAX_LISTED_ROWS,
    MAX_REPLACED_CERTIFICATES, RuleRow, TokenRow, TokenVerifier, WARN_ACCESS_ROWS,
    count_unreadable, each_lifecycle, hex, load, load_window, read_cas_for_reset,
    read_integrity_state, rewrite_all_macs, rule_key, total_rows, write_diff, write_integrity,
};
use super::snapshot::{FileProblem, Loaded};
use super::{
    AccessError, AccessState, AuthFailure, CaKey, CaRecord, CaState, CertificateState,
    CertificateStatus, Credential, DenyReason, GRACE_SECS, IdentityInfo, IdentityStatus,
    LAST_SEEN_SECS, NewCertificate, PERSONAL_LIFETIME_SECS, PresentedCertificate, Principal,
    PrincipalStatus, ProtectedEnvironmentInfo, RETENTION_SECS, ResetOutcome, Rule, RuleChange,
    RuleInfo, Standing, StoredTokenRecord, TokenKey, TokenRefusal, derive_token_key,
};
use seraf_auth::audit::Actor;

use crate::audit::{self, ACTOR_SYSTEM, Acting, AuditOutcome, SecuredRead, action};
use crate::crypto::{MasterKey, open_value, seal_value};
use crate::error::StoreError;
use crate::file_check;
use crate::keystore::now as wall_clock;
use crate::store::Store;
use crate::variables::{
    Gate, TargetName, Variable, VariableInfo, named_variable_exists, resolve_each_in, resolve_in,
    resolve_info_each_in, subject_in_context,
};

mod ca_replace;
mod ca_rollover;
#[cfg(test)]
mod job_refusals;
pub(crate) mod lifecycle_ops;
mod oidc_ops;
mod oidc_removal;
mod oidc_token;
#[cfg(test)]
mod reference;
pub use oidc_removal::{OidcPlannedRow, OidcRemoval, OidcRemovalOutcome, OidcRemovalPlan};
pub(crate) use oidc_token::OidcMark;

/// A throttled audit entry is written at most this often per identity and reason.
const THROTTLE_SECS: i64 = 60;

/// A stored generation above this is not used as a floor for the next one: 2^53, the largest
/// whole number every client of the control protocol reads exactly.
const MAX_COUNTABLE_GENERATION: u64 = 1 << 53;

/// The most lifecycle rows of variables that are stored, whose own row cannot be trusted, that
/// a reset writes back disabled. Above it the reset is refused.
pub(crate) const MAX_RESET_UNREADABLE: u64 = 10_000;

/// What a change builder decided.
enum Step<T> {
    /// Write this.
    Change(Done<T>),
    /// Nothing to write; answer with this.
    Nothing(T),
}

impl<T> From<Done<T>> for Step<T> {
    fn from(done: Done<T>) -> Self {
        Self::Change(done)
    }
}

/// What a change did, for its audit entry.
struct Done<T> {
    value: T,
    actor: String,
    action: &'static str,
    outcome: AuditOutcome,
    detail: String,
    /// The caller's audit detail pairs; written after the generation.
    suffix: String,
    /// The variable the entry is about, as its audit subject; `None` for other entries.
    subject: Option<String>,
}

const CONTAINER: &str = "container";

fn identity_actor(name: &IdentityName) -> String {
    format!("identity:{name}")
}

fn peer_detail(peer: SocketAddr, serial: Option<&[u8; 16]>) -> String {
    match serial {
        Some(s) => format!("peer {peer}; serial {}", hex(s)),
        None => format!("peer {peer}"),
    }
}

/// Who asked, for the log and the audit log: the peer and the serial of the certificate, or the
/// peer and the issuer, subject, `jti`, run and fingerprint of the job token.
fn who_detail(principal: &Principal, peer: SocketAddr) -> String {
    match &principal.credential {
        Credential::Certificate { serial, .. } => peer_detail(peer, Some(serial)),
        Credential::Token(t) => format!("{}; peer {peer}", t.detail()),
    }
}

/// The encryption context of a CA key: `lp8("ca-key") | ca_id (u32)`.
pub(super) fn ca_key_context(ca_id: u32) -> Vec<u8> {
    let mut ctx = vec![6];
    ctx.extend_from_slice(b"ca-key");
    ctx.extend_from_slice(&ca_id.to_be_bytes());
    ctx
}

/// Writes the first CA and access generation 1 inside the transaction that creates the
/// keystore. The CA must be active; nothing is written if it is not valid.
pub(crate) fn write_initial_ca(
    tx: &Transaction<'_>,
    mk: &MasterKey,
    record: &CaRecord,
    key: &CaKey,
) -> Result<(), StoreError> {
    if record.ca_id == 0
        || record.state != CaState::Active
        || record.cert_der.is_empty()
        || record.cert_der.len() > 16_384
        || key.as_bytes().is_empty()
    {
        return Err(StoreError::Integrity);
    }
    let access_key = AccessKey::derive(mk)?;
    let mut data = AccessData::default();
    data.cas.insert(
        record.ca_id,
        CaRow {
            ca_id: record.ca_id,
            state: record.state,
            cert_der: record.cert_der.clone(),
            key_blob: seal_value(mk, &ca_key_context(record.ca_id), key.as_bytes())?,
            created_at: record.created_at,
        },
    );
    let set = set_mac(&access_key, 1, &data.macs(&access_key)?)?;
    write_diff(tx, &AccessData::default(), &data, &access_key)?;
    write_integrity(tx, 1, &set, wall_clock())?;
    audit::record_as(
        tx,
        CONTAINER,
        action::CA_CREATE,
        AuditOutcome::Success,
        &format!("ca {}; generation 1", record.ca_id),
    )?;
    Ok(())
}

/// Deletes certificate and token records long after they expired.
pub(super) fn prune(data: &mut AccessData, now: i64) {
    data.certs
        .retain(|_, c| c.not_after.saturating_add(RETENTION_SECS) >= now);
    data.tokens
        .retain(|_, t| t.expires_at.saturating_add(RETENTION_SECS) >= now);
}

/// Deletes the retired CA once no certificate record names it (ADR 0023). Returns its number
/// if it was deleted. It runs at every change of the access data, so the row goes at the
/// first change after the last record that names it is pruned. Only a CA that was already
/// retired before the change is deleted: the change that retires it never deletes it. A set
/// that breaks a rule of the CA set is left as it is, so that a damaged set is never tidied
/// away unseen.
fn prune_retired_ca(data: &mut AccessData, before: &AccessData) -> Option<u32> {
    if check_ca_set(&before.cas).is_err() {
        return None;
    }
    let id = before
        .cas
        .values()
        .find(|c| c.state == CaState::Retired)
        .map(|c| c.ca_id)
        .filter(|id| data.cas.contains_key(id))?;
    if data.certs.values().any(|c| c.ca_id == id) {
        return None;
    }
    data.cas.remove(&id);
    Some(id)
}

/// What a reset leaves of the lifecycle rows.
struct LifecycleReset {
    rows: BTreeMap<LifecycleKey, LifecycleRow>,
    /// Variables whose row was kept as it was, as audit subjects.
    kept: Vec<String>,
    /// Variables whose row is now disabled, as audit subjects.
    disabled: Vec<String>,
    /// Rows that were deleted because they could not be trusted and no stored variable was found
    /// for them, or because they were extra copies of a key: the first [`MAX_LISTED_ROWS`], as
    /// audit subjects.
    removed: Vec<String>,
    /// How many rows were deleted, also those not listed.
    removed_total: usize,
    /// Whether nothing proves which rows there were, so that a deleted one went unseen.
    unproven: bool,
    /// The disabled rows (a subset of `disabled`) of a variable that is not stored at the row's
    /// own scope: they only keep a broader variable with the name from being served there.
    unstored: Vec<String>,
}

/// What `reset` does with the lifecycle rows (ADR 0024). The row MAC has no generation, so
/// a row that passes its own MAC may still be an older copy that someone put back (enabled
/// again, a later or no expiry). Reset therefore fails closed:
///
/// - Only if there is no verified copy (a fresh unseal) and the set MAC verifies with no row
///   failed is every row authentic as of the current generation and kept as it is. With a
///   saved refusal (ADR 0029) the set MAC alone does not vouch for the rows, since a
///   complete older copy has a valid one: they are kept only if the data is exactly the
///   generation and the set MAC the file records, and never if the file cannot be used.
/// - Otherwise, with a verified copy at hand (the one held while the check has failed, or the
///   copy in memory while it has not), a row that is the same as in that copy
///   is kept; any other row is disabled (its expiry kept), and a row the copy had that the
///   database lacks comes back disabled.
/// - Otherwise (no verified copy and a failed set MAC), every row that passes is disabled with
///   its expiry kept.
/// - A row that failed its MAC, or cannot be read into a typed row, and whose key is a possible
///   variable name: if the verified copy has the key, it becomes a disabled row (its expiry from
///   the copy). Otherwise, if a variable with that name is stored at the row's scope or at a
///   broader one that would be served in its place (whether or not its value can be opened), it
///   becomes a disabled row with no expiry, and counts against [`MAX_RESET_UNREADABLE`]. If
///   there is none, the row is deleted, and before that the tables a variable is looked up in
///   must pass `integrity_check`, or the reset is refused with nothing changed. A row whose key is not a possible variable
///   name is deleted. A row of a variable that is stored is never dropped, because a variable
///   without a row is enabled.
///
/// An admin enables the disabled rows after looking at them. A row that was deleted cannot always be
/// told from one that never existed when there is no verified copy: the notice says so.
///
/// The rows are read one at a time, so that a table far over its limit is read in the memory of
/// the rows that are kept. Collecting stops when more than [`MAX_RESET_UNREADABLE`] rows of the
/// second kind, or more rows than [`MAX_ACCESS_ROWS`], would be written back: the reset is then
/// refused with [`AccessError::ResetWouldDropSettings`] and nothing is changed. The order the
/// rows are read in can only decide between a refusal and the same result.
#[allow(clippy::too_many_lines)] // one pass over the rows, with one arm for each kind of row
fn reset_lifecycle(
    tx: &Transaction<'_>,
    set_mac_ok: bool,
    key: &AccessKey,
    verified: Option<&AccessSnapshot>,
    set_may_vouch: bool,
    now: i64,
) -> Result<LifecycleReset, AccessError> {
    let mut failed = 0_usize;
    // Only whether there is one that failed matters here, so the scan stops at the first.
    each_lifecycle(tx, key, |row| {
        failed += usize::from(row.row.is_none());
        if failed > 0 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })?;
    // With a verified copy at hand, always compare against it: a consistent older copy of
    // every table and the integrity row has a valid set MAC too.
    let set_ok = verified.is_none() && set_mac_ok && failed == 0 && set_may_vouch;
    let mut out = LifecycleReset {
        rows: BTreeMap::new(),
        kept: Vec::new(),
        disabled: Vec::new(),
        removed: Vec::new(),
        removed_total: 0,
        unproven: !set_ok && verified.is_none(),
        unstored: Vec::new(),
    };
    // The expiry of a disabled row comes from the verified copy when it has the key (the row
    // in the database may be the attacker's), else from the row that passed its check.
    let disabled_row = |k: LifecycleKey, from: Option<&LifecycleRow>| {
        let from = verified.and_then(|v| v.data.lifecycle.get(&k)).or(from);
        LifecycleRow {
            enabled: false,
            expires_at: from.and_then(|r| r.expires_at),
            remind_mask: from.map_or(0, |r| r.remind_mask),
            updated_at: now,
            key: k,
        }
    };
    let cap = usize::try_from(MAX_ACCESS_ROWS).unwrap_or(usize::MAX);
    let mut stored_unreadable = 0_u64;
    let mut refused = false;
    let mut lookup_error: Option<StoreError> = None;
    let mut unstored = 0_u64;
    each_lifecycle(tx, key, |stored| {
        if refused || lookup_error.is_some() {
            return ControlFlow::Break(());
        }
        let Some(k) = stored.key else {
            out.removed_total += 1;
            if out.removed.len() < MAX_LISTED_ROWS {
                out.removed.push(stored.subject);
            }
            return ControlFlow::Continue(());
        };
        // The same key twice (possible with a damaged index): one row is written, and it is
        // disabled, whichever of the two came first. If the row that passes its check is the
        // second, its expiry and reminders are taken over as well, so that the result is the
        // same in either order.
        if let Some(existing) = out.rows.get_mut(&k) {
            if let Some(row) = &stored.row
                && verified.is_none_or(|v| !v.data.lifecycle.contains_key(&k))
            {
                existing.expires_at = match (existing.expires_at, row.expires_at) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                existing.remind_mask |= row.remind_mask;
            }
            if existing.enabled {
                existing.enabled = false;
                let subject = k.subject();
                out.kept.retain(|s| *s != subject);
                out.disabled.push(subject);
            }
            out.removed_total += 1;
            if out.removed.len() < MAX_LISTED_ROWS {
                out.removed.push(stored.subject);
            }
            return ControlFlow::Continue(());
        }
        match stored.row {
            Some(row)
                if set_ok || verified.is_some_and(|v| v.data.lifecycle.get(&k) == Some(&row)) =>
            {
                out.rows.insert(k, row);
                out.kept.push(stored.subject);
            }
            Some(row) => {
                out.rows.insert(k.clone(), disabled_row(k, Some(&row)));
                out.disabled.push(stored.subject);
            }
            // A row that cannot be trusted. The verified copy has the variable's row: disabled.
            None if verified.is_some_and(|v| v.data.lifecycle.contains_key(&k)) => {
                out.rows.insert(k.clone(), disabled_row(k, None));
                out.disabled.push(stored.subject);
            }
            None => match variable_may_exist(tx, &k) {
                // A variable that is stored keeps a disabled row: without one it is enabled.
                Ok(true) => {
                    stored_unreadable += 1;
                    if stored_unreadable > MAX_RESET_UNREADABLE {
                        refused = true;
                        return ControlFlow::Break(());
                    }
                    out.rows.insert(k.clone(), disabled_row(k, None));
                    out.disabled.push(stored.subject);
                }
                Ok(false) => {
                    unstored += 1;
                    out.removed_total += 1;
                    if out.removed.len() < MAX_LISTED_ROWS {
                        out.removed.push(stored.subject);
                    }
                }
                Err(e) => lookup_error = Some(e),
            },
        }
        if out.rows.len() > cap {
            refused = true;
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    })?;
    if let Some(e) = lookup_error {
        return Err(e.into());
    }
    if refused {
        return Err(AccessError::ResetWouldDropSettings);
    }
    // A row was deleted because no variable was found for it. A damaged index can hide a
    // variable from that lookup while it is still served, so the tables and their indexes
    // must agree before anything is deleted.
    if unstored > 0 {
        check_variable_tables(tx)?;
    }
    // A row the last verified copy had and the database lacks was deleted: it comes back
    // disabled, with its expiry.
    if let Some(v) = verified {
        for (k, old) in &v.data.lifecycle {
            if !out.rows.contains_key(k) {
                out.disabled.push(k.subject());
                out.rows
                    .insert(k.clone(), disabled_row(k.clone(), Some(old)));
            }
        }
        if out.rows.len() > cap {
            return Err(AccessError::ResetWouldDropSettings);
        }
    }
    // For the note only: a disabled row whose variable is not stored at the row's own scope.
    // A lookup that fails counts as "stored".
    let disabled: HashSet<&str> = out.disabled.iter().map(String::as_str).collect();
    let unstored: Vec<String> = out
        .rows
        .iter()
        .filter(|(_, row)| !row.enabled)
        .map(|(k, _)| k)
        .filter(|k| disabled.contains(k.subject().as_str()) && !stored_at_own_scope(tx, k))
        .map(LifecycleKey::subject)
        .collect();
    out.unstored = unstored;
    Ok(out)
}

/// Whether the variable a lifecycle key names is stored at the key's own scope. Anything that
/// cannot be looked up counts as stored.
fn stored_at_own_scope(conn: &Connection, k: &LifecycleKey) -> bool {
    let Ok(name) = VariableName::new(&k.name) else {
        return true;
    };
    let Ok(targets) = targets_of(k) else {
        return true;
    };
    targets
        .first()
        .is_none_or(|t| named_variable_exists(conn, t, &name).unwrap_or(true))
}

/// Whether the name a lifecycle key holds back may be served from somewhere: stored at the
/// row's own scope, or at a broader scope that would be served in its place (ADR 0024: a row
/// withholds its name whether or not its own variable still exists, so that a broader variable
/// with the same name is not served instead). An environment row looks at the environment,
/// its repository and the global scope; a repository row at the repository and the global
/// scope; a global row at the global scope. `false` only when every lookup says that there is
/// no such repository, environment or variable. Anything a lookup cannot read counts as
/// "may exist"; a failure of the database itself is returned.
fn variable_may_exist(conn: &Connection, k: &LifecycleKey) -> Result<bool, StoreError> {
    let Ok(name) = VariableName::new(&k.name) else {
        return Ok(true);
    };
    let Ok(targets) = targets_of(k) else {
        return Ok(true);
    };
    for target in targets {
        match named_variable_exists(conn, &target, &name) {
            Ok(false) => {}
            Err(StoreError::Database(rusqlite::Error::SqliteFailure(e, _)))
                if !matches!(
                    e.code,
                    rusqlite::ErrorCode::ConstraintViolation | rusqlite::ErrorCode::TypeMismatch
                ) =>
            {
                return Err(StoreError::Database(rusqlite::Error::SqliteFailure(
                    e, None,
                )));
            }
            Ok(true) | Err(_) => return Ok(true),
        }
    }
    Ok(false)
}

/// The scopes a name held back by `k` could be served from instead, the most specific first.
fn targets_of(k: &LifecycleKey) -> Result<Vec<TargetName>, ()> {
    let slug = || RepositorySlug::new(&k.repository).map_err(|_| ());
    let env = || EnvironmentName::new(&k.environment).map_err(|_| ());
    match k.scope {
        1 => Ok(vec![TargetName::Global]),
        2 => Ok(vec![TargetName::Repository(slug()?), TargetName::Global]),
        3 => Ok(vec![
            TargetName::Environment(slug()?, env()?),
            TargetName::Repository(slug()?),
            TargetName::Global,
        ]),
        _ => Err(()),
    }
}

/// The tables a variable is looked up in, with their indexes and constraints, must agree before
/// a reset deletes a row because no variable was found for it. A table that does not answer
/// `ok` refuses the reset with nothing changed, in the words of a damaged database file.
fn check_variable_tables(conn: &Connection) -> Result<(), AccessError> {
    for table in ["repositories", "environments", "variables"] {
        let mut stmt = conn.prepare(&format!("PRAGMA integrity_check('{table}')"))?;
        let answers = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .take(2)
            .collect::<Result<Vec<_>, _>>()?;
        if answers != ["ok"] {
            return Err(StoreError::Database(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
                Some("its tables or indexes do not agree".to_owned()),
            ))
            .into());
        }
    }
    Ok(())
}

/// The operator form of a fingerprint: 32 hex characters, either case.
fn parse_fingerprint(text: &str) -> Result<[u8; FINGERPRINT_BYTES], AccessError> {
    let text = text.trim();
    if text.len() != FINGERPRINT_BYTES * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AccessError::InvalidFingerprint);
    }
    let mut out = [0_u8; FINGERPRINT_BYTES];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| AccessError::InvalidFingerprint)?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| AccessError::InvalidFingerprint)?;
    }
    Ok(out)
}

fn rules_of(data: &AccessData, identity: IdentityId) -> Vec<Rule> {
    data.rules
        .range((identity, 0, String::new(), String::new())..)
        .take_while(|(k, _)| k.0 == identity)
        .map(|(_, r)| r.rule.clone())
        .collect()
}

fn current_cert(data: &AccessData, identity: IdentityId) -> Option<&CertRow> {
    data.certs
        .values()
        .find(|c| c.identity_id == identity && c.state == CertificateState::Current)
}

/// Whether a certificate record is accepted now.
fn evaluate(
    data: &AccessData,
    cert: &CertRow,
    identity: &IdentityRow,
    now: i64,
) -> Result<Standing, AuthFailure> {
    // A certificate never stands for a job identity, whatever the rows say.
    if !identity.kind.has_certificate() {
        return Err(AuthFailure::UnknownCertificate {
            recorded_mismatch: true,
        });
    }
    if identity.status != IdentityStatus::Active {
        return Err(AuthFailure::Revoked);
    }
    if identity.expires_at.is_some_and(|e| e <= now) {
        return Err(AuthFailure::IdentityExpired);
    }
    match cert.state {
        CertificateState::Revoked => Err(AuthFailure::Revoked),
        CertificateState::Replaced => Err(AuthFailure::Superseded),
        CertificateState::Current => Ok(Standing::Current),
        CertificateState::Previous => match current_cert(data, cert.identity_id) {
            Some(cur)
                if cur
                    .first_used_at
                    .is_none_or(|t| now < t.saturating_add(GRACE_SECS)) =>
            {
                Ok(Standing::PreviousInGrace)
            }
            _ => Err(AuthFailure::Superseded),
        },
    }
}

fn to_info(
    data: &AccessData,
    row: &IdentityRow,
    last_seen_at: Option<i64>,
    verified: bool,
) -> IdentityInfo {
    to_info_with(row, current_cert(data, row.id), last_seen_at, verified)
}

/// [`to_info`] with the current certificate looked up already.
fn to_info_with(
    row: &IdentityRow,
    current: Option<&CertRow>,
    last_seen_at: Option<i64>,
    verified: bool,
) -> IdentityInfo {
    IdentityInfo {
        id: row.id,
        name: row.name.clone(),
        kind: row.kind,
        status: row.status,
        expires_at: row.expires_at,
        created_at: row.created_at,
        enrolled_at: row.enrolled_at,
        last_seen_at,
        certificate_not_after: current.map(|c| c.not_after),
        certificate_serial: current.map(|c| c.serial),
        verified,
    }
}

/// When the identity was last seen. A cell that cannot be read as a time is unknown.
fn last_seen(conn: &Connection, id: IdentityId) -> Result<Option<i64>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT CASE WHEN octet_length(last_seen_at) <= 32 THEN last_seen_at END \
             FROM identities WHERE id = ?1",
            [id.to_bytes().as_slice()],
            |r| Ok(r.get_ref(0)?.as_i64().ok()),
        )
        .optional()?
        .flatten())
}

fn find_identity<'a>(
    data: &'a AccessData,
    name: &IdentityName,
) -> Result<&'a IdentityRow, AccessError> {
    data.identities
        .values()
        .find(|i| &i.name == name)
        .ok_or(AccessError::NoSuchIdentity)
}

/// Keeps at most [`MAX_REPLACED_CERTIFICATES`] replaced certificate rows of an identity: the
/// ones that expire last. The others are deleted in the same change. A current, previous or
/// revoked row is never deleted here. A certificate of the identity that has no row any more is
/// told from an unknown one in `authenticate`.
fn trim_replaced(data: &mut AccessData, identity: IdentityId) {
    let mut replaced: Vec<(i64, [u8; 16])> = data
        .certs
        .values()
        .filter(|c| c.identity_id == identity && c.state == CertificateState::Replaced)
        .map(|c| (c.not_after, c.serial))
        .collect();
    let keep = MAX_REPLACED_CERTIFICATES;
    if replaced.len() <= keep {
        return;
    }
    replaced.sort_unstable();
    let drop = replaced.len() - keep;
    for (_, serial) in replaced.into_iter().take(drop) {
        data.certs.remove(&serial);
    }
}

fn revoke_all_certs(data: &mut AccessData, identity: IdentityId, now: i64) {
    for cert in data.certs.values_mut() {
        if cert.identity_id == identity && cert.state != CertificateState::Revoked {
            cert.state = CertificateState::Revoked;
            cert.revoked_at = Some(now);
        }
    }
}

/// `latest` is the end of the identity's life, for a personal identity: its certificate
/// may not outlive it.
fn check_new_certificate(
    data: &AccessData,
    new: &NewCertificate,
    latest: Option<i64>,
) -> Result<(), AccessError> {
    // Only the active CA signs (ADR 0023).
    if !data
        .cas
        .get(&new.ca_id)
        .is_some_and(|c| c.state == CaState::Active)
    {
        return Err(AccessError::CaInvariant(CaInvariant::NotActive));
    }
    if data.certs.contains_key(&new.serial)
        || new.not_after <= new.issued_at
        || latest.is_some_and(|l| new.not_after > l)
    {
        return Err(AccessError::Store(StoreError::Integrity));
    }
    Ok(())
}

fn new_cert_row(identity: IdentityId, new: &NewCertificate) -> CertRow {
    CertRow {
        serial: new.serial,
        identity_id: identity,
        ca_id: new.ca_id,
        state: CertificateState::Current,
        issued_at: new.issued_at,
        not_after: new.not_after,
        first_used_at: None,
        revoked_at: None,
    }
}

impl Store {
    // ---- plumbing ----

    /// The verified copy, or why there is none.
    pub(super) fn ready(&self) -> Result<Arc<AccessSnapshot>, AccessError> {
        match &*self
            .access
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            AccessState::Ready(s) => Ok(Arc::clone(s)),
            AccessState::Failed { .. } => Err(AccessError::AccessIntegrity),
            AccessState::Sealed => Err(AccessError::Sealed),
        }
    }

    /// For a backup made while unsealed: the verified copy its data must equal, `None` while
    /// the state is sealed.
    ///
    /// # Errors
    ///
    /// [`StoreError::BackupAccessUnverified`] while the access data has failed its check.
    pub(crate) fn backup_baseline(
        &self,
        mk: &MasterKey,
        conn: &Connection,
    ) -> Result<Option<Arc<AccessSnapshot>>, StoreError> {
        self.compare_with_file(mk, conn)?;
        // If the file was replaced, the open one still holds the right data and may be its
        // only copy. The backup is compared with the data verified last like any other.
        if self.open_files.problem()?.is_some()
            && let Some(last) = self.last_verified()
        {
            return Ok(Some(last));
        }
        match self.ready() {
            Ok(snap) => Ok(Some(snap)),
            Err(AccessError::AccessIntegrity) => Err(StoreError::BackupAccessUnverified),
            Err(_) => Ok(None),
        }
    }

    /// Compares the access data in the file with the verified copy, and refuses it from now
    /// on if the file holds other data, cannot be read, or is no longer the file that was
    /// opened. Returns whether the data is in use afterwards. Reads the file, not SQLite's
    /// cache, so the caller must not be in a transaction. Does nothing if the data is
    /// already refused.
    ///
    /// # Errors
    ///
    /// An error that says nothing about the data, for example an I/O error.
    pub(crate) fn compare_with_file(
        &self,
        mk: &MasterKey,
        conn: &Connection,
    ) -> Result<bool, StoreError> {
        let Ok(snap) = self.ready() else {
            return Ok(false);
        };
        if let Some(problem) = self.open_files.problem()? {
            tracing::error!("{problem}");
            self.fail_from_database(mk, conn, &snap);
            // See `Store::seal`: nothing of this database may be left in the log.
            crate::store::checkpoint(conn);
            return Ok(false);
        }
        file_check::read_from_disk(conn)?;
        let key = AccessKey::derive(mk)?;
        match load(conn, &key) {
            Ok(loaded) if loaded.report.is_snapshot(&snap) => Ok(true),
            Ok(_) => {
                self.fail_from_database(mk, conn, &snap);
                Ok(false)
            }
            Err(e) if file_check::is_transient(&e) => Err(e),
            Err(e) => {
                tracing::error!("{}", FileProblem::Unreadable(e.detail()));
                self.fail_from_database(mk, conn, &snap);
                Ok(false)
            }
        }
    }

    /// For `status`: compares the access data with the database file now, so that it never
    /// says "verified" from memory alone. Returns whether the data in use is the data in the
    /// file; nothing to compare (sealed, or refused already) is `true`.
    ///
    /// # Errors
    ///
    /// An error that says nothing about the data, for example an I/O error.
    pub fn check_access_file(&self) -> Result<bool, StoreError> {
        match self.with_unsealed(|mk, conn| {
            Ok(self.ready().is_err() || self.compare_with_file(mk, conn)?)
        }) {
            Err(StoreError::Sealed | StoreError::NotInitialized) => Ok(true),
            other => other,
        }
    }

    /// At seal: the last look at the file before a restart may read it. A seal is never held
    /// up by an error.
    pub(crate) fn compare_before_seal(&self, mk: &MasterKey) {
        if let Err(e) = self.with_conn_raw(|conn| self.compare_with_file(mk, conn)) {
            tracing::error!(
                "could not compare the access data with the database file before the seal ({e}): check the data volume, and after the next unseal run `serafd access verify` and compare the generation with the highest one in this log"
            );
        }
    }

    /// At seal: tries once more to save a finding that is not in its file (it could not be
    /// written, or the file was deleted), and says so in the log if that fails too. A seal
    /// is never held up by it.
    pub(crate) fn save_refusal_before_seal(&self) {
        self.with_conn_raw(|_| {
            self.retry_refusal_save();
            self.retry_refusal_delete();
        });
        if let Some(note) = self.failed_note()
            && let (Some(path), Some(error)) = (&note.path, note.save_error())
        {
            tracing::error!(
                "the refusal of the access data could not be saved in {} ({error}): after a restart this server will use this data; free disk space or repair the data volume before it restarts",
                path.display()
            );
        }
    }

    /// Stops using the access data after a backup found the database different from `snap`.
    pub(crate) fn refuse_after_backup(
        &self,
        mk: &MasterKey,
        conn: &Connection,
        snap: &Arc<AccessSnapshot>,
    ) {
        // Not again for data that is refused already.
        if self.ready().is_ok() {
            self.fail_from_database(mk, conn, snap);
        }
    }

    /// After a failed rekey: stops using the access data if the database no longer matches
    /// the verified copy (the rekey found that and refused). Runs outside the rolled-back
    /// transaction; the caller holds the connection lock.
    pub(crate) fn refuse_if_changed(&self, mk: &MasterKey, conn: &Connection) {
        if let Ok(snap) = self.ready()
            && snap.generation != 0
            && match read_integrity_state(conn) {
                Ok(IntegrityRead::Row(generation, mac)) => {
                    (generation, mac) != (snap.generation, snap.set_mac)
                }
                Ok(IntegrityRead::Missing | IntegrityRead::Unreadable) => true,
                Err(_) => false,
            }
        {
            self.fail_from_database(mk, conn, &snap);
        }
    }

    /// The copy that was verified last, while the access data is in the failed state and
    /// this process held one.
    pub(super) fn last_verified(&self) -> Option<Arc<AccessSnapshot>> {
        match &*self
            .access
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            AccessState::Failed { last, .. } => last.clone(),
            _ => None,
        }
    }

    /// What the failed state knows about the saved refusal, if the state is failed.
    pub(super) fn failed_note(&self) -> Option<Note> {
        match &*self
            .access
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            AccessState::Failed { note, .. } => Some(note.clone()),
            _ => None,
        }
    }

    /// Changes what the failed state knows about the file, if the state is failed.
    fn set_note_kind(&self, kind: NoteKind) {
        if let AccessState::Failed { note, .. } = &mut *self
            .access
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            note.kind = kind;
        }
    }

    /// Notes whether an unusable file that had disappeared could be made again.
    fn set_rewrite_error(&self, error: Option<String>) {
        if let AccessState::Failed { note, .. } = &mut *self
            .access
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            note.rewrite_error = error;
        }
    }

    /// The step of a save, where a test may inject a fault.
    #[cfg(any(test, feature = "test-util"))]
    fn refusal_save_hook(&self, point: SavePoint) -> std::io::Result<()> {
        self.refusal_fault_hits(|fault| fault.hits(point))
    }

    #[cfg(not(any(test, feature = "test-util")))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn refusal_save_hook(&self, _point: SavePoint) -> std::io::Result<()> {
        Ok(())
    }

    /// Stops the process after a commit, where a test asked for it. Tests only.
    #[cfg(any(test, feature = "test-util"))]
    fn refusal_commit_hook(&self, fault: refusal::RefusalFault) -> std::io::Result<()> {
        self.refusal_fault_hits(|f| f == fault)
    }

    /// Writes the saved refusal again if it could not be written, or if its file was deleted
    /// or changed. Called by `access verify` and at seal, never by a runner call, so a
    /// request can neither write the file twice nor loop on a full disk. Callers hold the
    /// connection lock.
    pub(crate) fn retry_refusal_save(&self) {
        let Some(Note {
            path: Some(path),
            kind,
            unusable_bytes,
            ..
        }) = self.failed_note()
        else {
            return;
        };
        let (bytes, unsaved) = match kind {
            NoteKind::Unsaved { bytes, .. } => (bytes, true),
            NoteKind::Saved { bytes, .. } => (bytes, false),
            NoteKind::Unusable(_) => {
                // Its presence is what counts, so it comes back even if it was empty.
                let error = matches!(refusal::read_bytes(&path), Ok(None))
                    .then(|| {
                        refusal::save(&path, &unusable_bytes, &|p| self.refusal_save_hook(p)).err()
                    })
                    .flatten();
                self.set_rewrite_error(error.map(|e| e.to_string()));
                return;
            }
            NoteKind::None => return,
        };
        // A file that someone deleted or changed is written again: a damaged one still refuses,
        // but after a restart there would be nothing left to compare the CAs with.
        if !unsaved && refusal::read_bytes(&path).is_ok_and(|b| b.as_ref() == Some(&bytes)) {
            return;
        }
        let result = refusal::save(&path, &bytes, &|p| self.refusal_save_hook(p));
        self.record_save(&path, &bytes, result, false);
    }

    /// Notes in the failed state whether the save worked, and says so in the log.
    fn record_save(
        &self,
        path: &std::path::Path,
        bytes: &[u8],
        result: std::io::Result<()>,
        first: bool,
    ) {
        let finding = self.failed_note().and_then(|n| n.finding().cloned());
        let Some(finding) = finding else { return };
        match result {
            Ok(()) => {
                self.set_note_kind(NoteKind::Saved {
                    finding,
                    bytes: bytes.to_vec(),
                });
                if !first {
                    tracing::info!(
                        "the refusal of the access data is now saved in {}",
                        path.display()
                    );
                }
            }
            Err(e) => self.set_note_kind(NoteKind::Unsaved {
                finding,
                bytes: bytes.to_vec(),
                error: e.to_string(),
            }),
        }
    }

    /// Deletes the saved refusal after the access data was accepted or reset. A file that
    /// cannot be deleted leaves a warning for [`Store::take_refusal_file_warning`]: the data
    /// is accepted, and the server will refuse it again after the next unseal.
    fn delete_refusal(&self, note: Option<&Note>) {
        let Some(path) = note.and_then(|n| n.path.as_ref()) else {
            return;
        };
        if let Err(e) = refusal::remove(path) {
            let text = format!(
                "warning: {} could not be deleted ({e}), so the server will refuse this data again after the next unseal. Repair the data volume; if it happens, run `serafd access verify` and then `serafd access accept` again",
                path.display()
            );
            tracing::error!("{text}");
            *self
                .refusal_file_warning
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(text);
            self.set_pending_delete(Some(path.clone()));
        }
    }

    fn set_pending_delete(&self, path: Option<std::path::PathBuf>) {
        *self
            .refusal_pending_delete
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = path;
    }

    /// Deletes the file that the last `accept` or `reset` could not delete, as long as the
    /// data it accepted is still in use. Called by `access verify`, `access reset` and at
    /// seal. Callers hold the connection lock.
    fn retry_refusal_delete(&self) {
        if self.ready().is_err() {
            return;
        }
        let pending = self
            .refusal_pending_delete
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if pending.is_some_and(|path| refusal::remove(&path).is_ok()) {
            self.set_pending_delete(None);
        }
    }

    /// The warning that the last `accept` or `reset` could not delete the saved refusal,
    /// once. The caller adds it to its answer.
    pub fn take_refusal_file_warning(&self) -> Option<String> {
        self.refusal_file_warning
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// The OIDC rows of `loaded` with the proofs applied: the one call that decides what is
    /// proven current, with what this process holds and what the saved refusal says, read
    /// together (ADR 0029, ADR 0027).
    pub(super) fn oidc_assess(&self, loaded: &Loaded) -> oidc::proof::Assessment {
        use oidc::proof::Held;
        let state = self
            .access
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (held, note) = match &*state {
            AccessState::Failed {
                reference: Some(reference),
                note,
                ..
            } => (Held::Removal(Arc::clone(reference)), Some(note)),
            AccessState::Failed {
                last: Some(last),
                note,
                ..
            } => (Held::Verified(Arc::clone(last)), Some(note)),
            AccessState::Failed { note, .. } => (Held::Nothing, Some(note)),
            AccessState::Ready(s) => (Held::Verified(Arc::clone(s)), None),
            AccessState::Sealed => (Held::Nothing, None),
        };
        oidc::proof::assess(loaded, &held, note)
    }

    pub(super) fn set_state(&self, state: AccessState) {
        *self
            .access
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
    }

    /// Whether an entry for `identity` and `reason` was written less than a minute ago;
    /// if not, notes that one is written now.
    fn throttled(&self, identity: IdentityId, reason: &'static str, now: i64) -> bool {
        let mut map = self
            .throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match map.get(&(identity, reason)) {
            Some(&t) if now >= t && now - t < THROTTLE_SECS => true,
            _ => {
                map.insert((identity, reason), now);
                false
            }
        }
    }

    /// Applies one change to the access data: the new rows, the new generation and the
    /// audit entry commit together, then the verified copy is swapped.
    ///
    /// Everything runs under the connection lock, so changes are serialized, and the
    /// database's integrity row must still match the copy in memory.
    fn change<T, S: Into<Step<T>>>(
        &self,
        mk: &MasterKey,
        conn: &mut Connection,
        now: i64,
        build: impl FnOnce(&mut AccessData) -> Result<S, AccessError>,
    ) -> Result<T, AccessError> {
        self.change_with(mk, conn, now, build, |_| Ok(()))
    }

    /// [`Store::change`] with more SQL in the same transaction. `extra` runs after the rows,
    /// the generation, the set MAC and the audit entry are written and before the commit; if
    /// it fails, nothing is written. A change that builds [`Step::Nothing`] does not run it.
    /// Variable writes use this so that a value and its lifecycle row commit together.
    fn change_with<T, S: Into<Step<T>>>(
        &self,
        mk: &MasterKey,
        conn: &mut Connection,
        now: i64,
        build: impl FnOnce(&mut AccessData) -> Result<S, AccessError>,
        extra: impl FnOnce(&Transaction<'_>) -> Result<(), AccessError>,
    ) -> Result<T, AccessError> {
        let snap = self.ready()?;
        // A change written to a file that was replaced would be lost at the next restart.
        if self.open_files.problem()?.is_some() {
            self.compare_with_file(mk, conn)?;
            return Err(AccessError::AccessIntegrity);
        }
        let key = AccessKey::derive(mk)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expected = (snap.generation != 0).then_some((snap.generation, snap.set_mac));
        // An integrity row that cannot be read is not the row of the verified copy.
        let stored = match read_integrity_state(&tx)? {
            IntegrityRead::Missing => Some(None),
            IntegrityRead::Row(generation, mac) => Some(Some((generation, mac))),
            IntegrityRead::Unreadable => None,
        };
        if stored != Some(expected) {
            drop(tx);
            self.fail_from_database(mk, conn, &snap);
            return Err(AccessError::AccessIntegrity);
        }
        let mut data = snap.data.clone();
        let done = match build(&mut data)?.into() {
            Step::Change(done) => done,
            Step::Nothing(value) => return Ok(value),
        };
        prune(&mut data, now);
        let deleted_ca = prune_retired_ca(&mut data, &snap.data);
        // No change may store what a load would refuse: a rule of the job-token data that the
        // change breaks, and the verified copy did not, is refused before anything is written.
        let broken_before = oidc::check_links(&snap.data);
        if let Some(new) = oidc::check_links(&data)
            .into_iter()
            .find(|v| broken_before.binary_search(v).is_err())
        {
            return Err(AccessError::OidcLink(new.rule));
        }
        // A change that adds rows when the access data is full is refused; one that does not add
        // any (a deletion, a tidying up, a renewal in place) always works.
        let (rows_before, rows_after) = (total_rows(&snap.data), total_rows(&data));
        if rows_after > rows_before && rows_after > MAX_ACCESS_ROWS {
            return Err(AccessError::Store(StoreError::AccessFull {
                rows: rows_after,
                max: MAX_ACCESS_ROWS,
            }));
        }
        let generation = snap.generation + 1;
        let set = set_mac(&key, generation, &data.macs(&key)?)?;
        write_diff(&tx, &snap.data, &data, &key)?;
        write_integrity(&tx, generation, &set, now)?;
        let detail = format!("{}; generation {generation}{}", done.detail, done.suffix);
        if let Some(ca_id) = deleted_ca {
            audit::record_as(
                &tx,
                CONTAINER,
                action::CA_DELETE,
                AuditOutcome::Success,
                &format!(
                    "ca {ca_id} deleted: it is retired and no certificate record names it; generation {generation}"
                ),
            )?;
        }
        match &done.subject {
            Some(subject) => audit::record_subject_as(
                &tx,
                &done.actor,
                done.action,
                done.outcome,
                &detail,
                subject,
            )?,
            None => audit::record_as(&tx, &done.actor, done.action, done.outcome, &detail)?,
        }
        extra(&tx)?;
        tx.commit()?;
        self.set_state(AccessState::Ready(Arc::new(AccessSnapshot {
            data,
            generation,
            set_mac: set,
        })));
        tracing::info!("access data changed, generation {generation}");
        if rows_before < WARN_ACCESS_ROWS && rows_after >= WARN_ACCESS_ROWS {
            tracing::warn!("{}", super::fullness_text(rows_after));
        }
        Ok(done.value)
    }

    /// Re-reads the database after the integrity row no longer matched the copy in
    /// memory, and stops using the access data.
    ///
    /// The failed state is set first, so that nothing the save does or fails to do can
    /// leave the data in use. Then the finding is saved beside the database (ADR 0029), the
    /// log says so, and one best-effort audit entry is written. A failed save keeps the
    /// bytes and the error for a retry by `access verify` or at seal. Callers hold the
    /// connection lock, and only a verified state gets here, so this runs once per change
    /// to the failed state.
    pub(super) fn fail_from_database(
        &self,
        mk: &MasterKey,
        conn: &Connection,
        snap: &Arc<AccessSnapshot>,
    ) {
        // From here on the file is a new finding's, not one left behind by an accept.
        self.set_pending_delete(None);
        let Ok(key) = AccessKey::derive(mk) else {
            self.set_state(AccessState::Failed {
                report: IntegrityReport::unreadable(),
                last: Some(Arc::clone(snap)),
                note: Note::none(),
                reference: None,
            });
            return;
        };
        let report = match load(conn, &key) {
            Ok(mut loaded) => {
                let (total, lines) = loaded.data.differences(&snap.data, 0, MAX_LISTED_ROWS);
                loaded.report.differences_total = Some(total);
                loaded.report.differences_from_memory = Some(lines);
                // This process holds the copy it verified: that, not the database, proves rows.
                let assessed = oidc::proof::assess(
                    &loaded,
                    &oidc::proof::Held::Verified(Arc::clone(snap)),
                    None,
                );
                loaded.report.oidc_rows = assessed.rows;
                loaded.report.oidc_proof = assessed.proof;
                if loaded.report.is_ok() {
                    // The rows verify, but not the ones the copy in memory holds.
                    loaded.report.set_mac_ok = false;
                }
                loaded.report
            }
            Err(_) => IntegrityReport::unreadable(),
        };
        let generation_in_database = report.generation;
        let path = self.open_files.db_path().map(refusal::path_for);
        let built = Finding::of(&key, mk.id(), wall_clock(), snap)
            .and_then(|finding| finding.encode(&key).map(|bytes| (finding, bytes)));
        // If the finding cannot be built (it always can), an empty file still refuses.
        let (bytes, kind) = match built {
            Ok((finding, bytes)) => (
                bytes.clone(),
                path.is_some().then(|| NoteKind::Unsaved {
                    finding,
                    bytes,
                    error: "not written yet".to_owned(),
                }),
            ),
            Err(_) => (
                Vec::new(),
                path.is_some()
                    .then_some(NoteKind::Unusable(Unusable::Damaged)),
            ),
        };
        let kind = kind.unwrap_or(NoteKind::None);
        let pending = matches!(kind, NoteKind::Unsaved { .. });
        self.set_state(AccessState::Failed {
            report,
            last: Some(Arc::clone(snap)),
            note: Note {
                path: path.clone(),
                kind,
                unusable_bytes: Vec::new(),
                rewrite_error: None,
            },
            // A reference exists only after a removal, and a removal needs the failed state.
            reference: None,
        });
        let mut save_error = None;
        if let Some(path) = &path {
            let result = refusal::save(path, &bytes, &|p| self.refusal_save_hook(p));
            if let Err(e) = &result {
                save_error = Some(e.to_string());
            }
            if pending {
                self.record_save(path, &bytes, result, true);
            } else {
                self.set_rewrite_error(save_error.clone());
            }
        }
        let verified = snap.generation;
        match (&path, &save_error) {
            (Some(path), None) => tracing::error!(
                "access data changed behind the server's back: the runner API refuses every call; generation {verified} was verified last; this is saved in {}, so a restart does not clear it; run serafd access verify",
                path.display()
            ),
            (Some(_), Some(error)) => tracing::error!(
                "access data changed behind the server's back: the runner API refuses every call; generation {verified} was verified last; this could not be saved ({error}): do not seal or restart the server; free disk space or repair the data volume, then run serafd access verify"
            ),
            (None, _) => tracing::error!(
                "access data changed behind the server's back: the runner API refuses every call; generation {verified} was verified last; run serafd access verify"
            ),
        }
        audit::record_best_effort_as(
            conn,
            ACTOR_SYSTEM,
            action::ACCESS_REFUSED,
            AuditOutcome::Error,
            &format!(
                "the access data is not the data this server verified last: generation {} in the database, generation {verified} verified last",
                generation_in_database.map_or_else(|| "none".to_owned(), |g| g.to_string())
            ),
        );
    }

    /// A change made by `actor`. The builder answers `Ok(Ok(..))` with
    /// the result, the action and the audit detail, or `Ok(Err(..))` with the result if
    /// there is nothing to write.
    fn container_change<'a, T>(
        &self,
        actor: impl Into<Acting<'a>>,
        build: impl FnOnce(
            &mut AccessData,
            i64,
        ) -> Result<Result<(T, &'static str, String), T>, AccessError>,
    ) -> Result<T, AccessError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            let now = wall_clock();
            self.change(mk, conn, now, |data| {
                Ok(match build(data, now)? {
                    Ok((value, action, detail)) => Step::Change(Done {
                        value,
                        actor: actor.clone(),
                        action,
                        outcome: AuditOutcome::Success,
                        detail,
                        suffix: suffix.clone(),
                        subject: None,
                    }),
                    Err(value) => Step::Nothing(value),
                })
            })
        })
    }

    // ---- CA and keys ----

    /// Stores the first CA: the certificate in plain text, the key as an encrypted value
    /// bound to the CA's number. Only an active CA is stored this way: a next CA is made by
    /// [`Store::ca_rotate`], and a retired one by [`Store::ca_activate`].
    ///
    /// # Errors
    ///
    /// [`AccessError::CaExists`] if the number is taken or another CA is active,
    /// [`AccessError::CaUseRotate`] for a next CA, and the
    /// usual refusals while sealed or after a failed integrity check.
    pub fn put_ca(&self, record: &CaRecord, key: &CaKey) -> Result<(), AccessError> {
        if record.ca_id == 0
            || record.cert_der.is_empty()
            || record.cert_der.len() > 16_384
            || key.as_bytes().is_empty()
        {
            return Err(AccessError::Store(StoreError::Integrity));
        }
        self.with_unsealed_as(|mk, conn| {
            let blob = seal_value(mk, &ca_key_context(record.ca_id), key.as_bytes())?;
            let now = wall_clock();
            self.change(mk, conn, now, |data| {
                if data.cas.contains_key(&record.ca_id)
                    || (record.state == CaState::Active
                        && data.cas.values().any(|c| c.state == CaState::Active))
                {
                    return Err(AccessError::CaExists);
                }
                // Only a rotate makes a next CA (it sets the readiness anchor and checks the
                // plan), and only an activation makes a retired one.
                match record.state {
                    CaState::Retired => {
                        return Err(AccessError::CaInvariant(CaInvariant::KeyState));
                    }
                    CaState::Next => return Err(AccessError::CaUseRotate),
                    CaState::Active => {}
                }
                data.cas.insert(
                    record.ca_id,
                    CaRow {
                        ca_id: record.ca_id,
                        state: record.state,
                        cert_der: record.cert_der.clone(),
                        key_blob: blob,
                        created_at: record.created_at,
                    },
                );
                Ok(Done {
                    suffix: String::new(),
                    value: (),
                    actor: CONTAINER.to_owned(),
                    action: action::CA_CREATE,
                    outcome: AuditOutcome::Success,
                    detail: format!("ca {}", record.ca_id),
                    subject: None,
                })
            })
        })
    }

    /// The active and the next CA with their decrypted keys, by number. A retired CA
    /// holds no key and is not listed: its certificate is in [`Store::ca_records`].
    ///
    /// # Errors
    ///
    /// The usual refusals, [`AccessError::CaSetDamaged`] if the stored CAs break a rule of
    /// the CA set, and [`StoreError::Integrity`] if a key does not decrypt for its CA
    /// number.
    pub fn cas(&self) -> Result<Vec<(CaRecord, CaKey)>, AccessError> {
        self.with_unsealed_as(|mk, _conn| {
            let snap = self.ready()?;
            check_ca_set(&snap.data.cas).map_err(AccessError::CaSetDamaged)?;
            snap.data
                .cas
                .values()
                .filter(|row| row.state != CaState::Retired)
                .map(|row| {
                    let plain = open_value(mk, &ca_key_context(row.ca_id), &row.key_blob)?;
                    Ok((
                        CaRecord {
                            ca_id: row.ca_id,
                            state: row.state,
                            cert_der: row.cert_der.clone(),
                            created_at: row.created_at,
                        },
                        CaKey::new(plain.to_vec()),
                    ))
                })
                .collect()
        })
    }

    /// Every stored CA without its key: nothing is decrypted.
    ///
    /// # Errors
    ///
    /// The usual refusals while sealed or after a failed integrity check.
    pub fn ca_records(&self) -> Result<Vec<CaRecord>, AccessError> {
        self.with_unsealed_as(|_mk, _conn| {
            let snap = self.ready()?;
            Ok(snap
                .data
                .cas
                .values()
                .map(|row| CaRecord {
                    ca_id: row.ca_id,
                    state: row.state,
                    cert_der: row.cert_der.clone(),
                    created_at: row.created_at,
                })
                .collect())
        })
    }

    /// The key enrollment-token verifiers are derived under (ADR 0018).
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] unless unsealed.
    pub fn enrollment_token_key(&self) -> Result<TokenKey, AccessError> {
        self.with_unsealed_as(|mk, _| Ok(derive_token_key(mk)?))
    }

    // ---- integrity ----

    /// Re-reads the database and checks every row MAC and the set MAC, and that it is still
    /// the data this server verified.
    ///
    /// The report is never ok while the server refuses the access data, even if the database
    /// verifies on its own: that is what a complete older copy does. If the generation or the
    /// set MAC is not the one this server verified, and the server has not noticed yet, it
    /// refuses the access data from now on, as it would at the next change.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] unless unsealed, or a database error.
    pub fn verify_access(&self) -> Result<IntegrityReport, StoreError> {
        self.verify_access_from(0)
    }

    /// [`Store::verify_access`] for a page of the lists: the failed rows, then the job-token
    /// rows, then the differences from the verified copy, as one list of which the first
    /// `start` entries are skipped. The report lists up to [`MAX_LISTED_ROWS`] of the failed
    /// rows and of the differences from there; the counts are always complete.
    ///
    /// # Errors
    ///
    /// As [`Store::verify_access`].
    pub fn verify_access_from(&self, start: usize) -> Result<IntegrityReport, StoreError> {
        self.with_unsealed(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            if !self.compare_with_file(mk, conn)? {
                file_check::read_from_disk(conn)?;
            }
            let problem = self.open_files.problem()?;
            let (mut loaded, unreadable) = match load_window(conn, &key, start, MAX_LISTED_ROWS) {
                Ok(loaded) => (loaded, None),
                Err(e) if file_check::is_transient(&e) => return Err(e),
                Err(e) => (
                    Loaded {
                        data: AccessData::default(),
                        report: IntegrityReport::unreadable(),
                        failed: Vec::new(),
                        has_unreadable_rows: true,
                        moment: None,
                        stored_integrity: None,
                    },
                    Some(FileProblem::Unreadable(e.detail())),
                ),
            };
            loaded.report.file_problem = problem.or(unreadable);
            // The one place besides seal where a finding that could not be saved is tried again.
            self.retry_refusal_save();
            self.retry_refusal_delete();
            let (refused, verified, note) = match &*self
                .access
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                AccessState::Ready(s) => (false, Some(Arc::clone(s)), None),
                AccessState::Failed { last, note, .. } => (true, last.clone(), Some(note.clone())),
                AccessState::Sealed => (true, None, None),
            };
            loaded.report.refused = refused;
            // The differences come after the failed rows and the job-token rows in the list.
            let before = loaded.report.failed_total + loaded.report.oidc_rows.len();
            if let Some(v) = verified {
                let (total, lines) =
                    loaded
                        .data
                        .differences(&v.data, start.saturating_sub(before), MAX_LISTED_ROWS);
                loaded.report.differences_total = Some(total);
                loaded.report.differences_from_memory = Some(lines);
            }
            loaded.report.refusal =
                note.and_then(|n| n.facts(Some((&loaded.report, &loaded.data, &key))));
            // The proofs of the OIDC rows: what this process holds and what the saved refusal
            // says (ADR 0029).
            let assessed = self.oidc_assess(&loaded);
            loaded.report.oidc_rows = assessed.rows;
            loaded.report.oidc_proof = assessed.proof;
            Ok(loaded.report)
        })
    }

    pub(super) fn memory_generation(&self) -> u64 {
        match &*self
            .access
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            AccessState::Ready(s) => s.generation,
            _ => 0,
        }
    }

    /// Accepts the access data as it is in the database, after the operator reviewed
    /// `reviewed_generation` (0 if there is no integrity row) and the rows with this
    /// `fingerprint` (from [`IntegrityReport::fingerprint`]): every row gets a new MAC
    /// and the generation increases. Returns the new generation.
    ///
    /// The fingerprint is recomputed inside the transaction, so rows changed after
    /// the review are refused.
    ///
    /// # Errors
    ///
    /// [`AccessError::NothingToAccept`] unless the check has failed,
    /// [`AccessError::GenerationMismatch`] if the database is at another generation,
    /// [`AccessError::InvalidFingerprint`] / [`AccessError::FingerprintMismatch`], and
    /// [`StoreError::Integrity`] if some row cannot be read at all (use `reset_access`).
    #[allow(clippy::too_many_lines)] // one transaction: the checks, the lookup of the rows and the write
    pub fn accept_access_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        reviewed_generation: u64,
        fingerprint: &str,
    ) -> Result<u64, AccessError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        let reviewed_fingerprint = parse_fingerprint(fingerprint)?;
        self.with_unsealed_as(|mk, conn| {
            // It would write to a file that a restart does not read, and delete the saved
            // refusal that still guards the one at the path.
            self.open_files.check()?;
            file_check::read_from_disk(conn)?;
            let key = AccessKey::derive(mk)?;
            let now = wall_clock();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (last, note) = match &*self
                .access
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                AccessState::Failed { last, note, .. } => (last.clone(), note.clone()),
                _ => return Err(AccessError::NothingToAccept),
            };
            let loaded = load(&tx, &key)?;
            // Nothing is accepted that was not read.
            if let Some(limit) = loaded.report.over_limit {
                return Err(AccessError::AccessOverLimit(limit));
            }
            let current = loaded.report.generation.unwrap_or(0);
            if current != reviewed_generation {
                return Err(AccessError::GenerationMismatch { current });
            }
            let actual = &loaded.report.fingerprint_mac[..FINGERPRINT_BYTES];
            if !bool::from(actual.ct_eq(reviewed_fingerprint.as_slice())) {
                return Err(AccessError::FingerprintMismatch);
            }
            // OIDC rows are never accepted while one has failed, differs from the copy this
            // process verified, or is in doubt: like a CA row, such a row would let an outsider
            // in without any certificate. A row of another table that breaks a link rule (a
            // certificate of a job identity) is refused with them.
            if !oidc::check_links(&loaded.data).is_empty() {
                return Err(AccessError::OidcRowsFailed);
            }
            // Assessed again here, inside the transaction: a row is taken only if it is current
            // by the first proof that applies (the reference of a removal, the verified copy,
            // the stored set, the restore evidence).
            self.oidc_assess(&loaded).gate()?;
            if loaded.has_unreadable_rows {
                let rows = Table::ALL
                    .iter()
                    .zip(loaded.report.unreadable)
                    .filter(|(t, _)| {
                        !matches!(
                            t,
                            Table::OidcIssuers | Table::OidcRepositories | Table::OidcTrust
                        )
                    })
                    .map(|(_, n)| n)
                    .sum::<u32>()
                    + u32::from(loaded.report.integrity_unreadable);
                return Err(AccessError::RowsUnreadable { rows: rows.max(1) });
            }
            // CA rows are never accepted: a failed row, or one that differs from the last
            // verified set, goes through `access reset` or `ca replace` (ADR 0023).
            if loaded.report.ca_failed {
                return Err(AccessError::CaRowsFailed);
            }
            // Any CA row that was added, removed or changed since the data was verified last
            // (even with a valid MAC) is refused: against the copy this process holds, or
            // after a restart against the row MACs in the saved refusal. With a file that
            // cannot be used there is nothing to compare with.
            let cas_unchanged = match (&last, note.finding()) {
                (Some(last), _) => last.data.cas == loaded.data.cas,
                (None, Some(finding)) => finding.same_cas(&key, &loaded.data),
                (None, None) => true,
            };
            if !cas_unchanged {
                return Err(AccessError::CaRowsChanged);
            }
            check_ca_set(&loaded.data.cas).map_err(AccessError::CaSetDamaged)?;
            // Above the generation verified last too (in memory, or in the saved refusal), so
            // that accepting an older copy never repeats a generation.
            let verified_generation = last
                .as_ref()
                .map(|v| v.generation)
                .or_else(|| note.finding().map(|f| f.generation));
            let generation = current
                .max(verified_generation.unwrap_or(0))
                .checked_add(1)
                .ok_or(AccessError::AccessIntegrity)?;
            let set = set_mac(&key, generation, &loaded.data.macs(&key)?)?;
            rewrite_all_macs(&tx, &loaded.data, &key)?;
            write_integrity(&tx, generation, &set, now)?;
            let mut below = verified_generation
                .filter(|v| reviewed_generation < *v)
                .map_or_else(String::new, |v| {
                    format!(
                        "; the accepted generation is below generation {v}, which this server verified last"
                    )
                });
            if matches!(note.kind, NoteKind::Unusable(_)) {
                below.push_str("; the saved finding could not be used");
            }
            audit::record_as(
                &tx,
                &actor,
                action::ACCESS_ACCEPT,
                AuditOutcome::Success,
                &format!(
                    "accepted the data of generation {reviewed_generation} with fingerprint {}; generation {generation}{below}{suffix}",
                    loaded.report.fingerprint()
                ),
            )?;
            // With job-token rows and a usable finding, the file first names the data about to be
            // accepted (ADR 0029, amendment). Saved before the commit: if saving fails, nothing
            // is accepted.
            self.save_accepting(&note, &loaded, generation, &set, &key)?;
            #[cfg(any(test, feature = "test-util"))]
            self.refusal_commit_hook(refusal::RefusalFault::BeforeAcceptCommit)
                .map_err(StoreError::from)?;
            tx.commit()?;
            // The commit comes first and the delete second: a crash in between leaves the
            // file, so the server refuses once more and the operator accepts again.
            #[cfg(any(test, feature = "test-util"))]
            self.refusal_commit_hook(refusal::RefusalFault::AfterAcceptCommit)
                .map_err(StoreError::from)?;
            self.delete_refusal(Some(&note));
            self.set_state(AccessState::Ready(Arc::new(AccessSnapshot {
                data: loaded.data,
                generation,
                set_mac: set,
            })));
            tracing::info!("access data changed, generation {generation}");
            Ok(generation)
        })
    }

    /// The finding with its entries for an `accept` that is about to write generation
    /// `generation` with `set_mac`: the data stored now, only if its stored set MAC matches the
    /// stored rows (and unless it is the finding's own data, which proves itself), and the data
    /// about to be accepted. `None` if there are no job-token rows or the note holds no usable
    /// finding: then the file stays as it is.
    ///
    /// The condition on the data stored now is needed because an entry makes the rows of that
    /// data count as current. A generation and set MAC in the integrity row that do not match
    /// the stored rows prove nothing about them: someone may have written only that row back
    /// from an older copy. Naming it would let those rows count after a restart. So the entry is
    /// written only if the stored set MAC matches the stored rows, as `load` decides from the
    /// database alone (`oidc_proof`; `assess` does not change it, it returns its own result).
    fn finding_with_entries(
        note: &Note,
        loaded: &Loaded,
        generation: u64,
        set_mac: &super::integrity::Mac,
    ) -> Option<Finding> {
        let finding = note.finding()?;
        if loaded.data.oidc_len() == 0 {
            return None;
        }
        let mut entries = Vec::new();
        if let Some((g, m)) = loaded.stored_integrity
            && loaded.report.oidc_proof == OidcProof::StoredSet
            && !finding.is_finding_data(g, &m)
        {
            entries.push((g, m));
        }
        entries.push((generation, *set_mac));
        Some(finding.with_accepting(entries))
    }

    /// Saves the finding with its entries before `accept` commits, so that after a crash the
    /// stored data is named by the file, so that a second `accept` works. Nothing to do without
    /// job-token rows or a usable finding. The note takes over the new bytes, so that a
    /// write-back at verify or seal does not lose the entry if the commit fails or its result is
    /// not known.
    fn save_accepting(
        &self,
        note: &Note,
        loaded: &Loaded,
        generation: u64,
        set_mac: &super::integrity::Mac,
        key: &AccessKey,
    ) -> Result<(), StoreError> {
        let (Some(next), Some(path)) = (
            Self::finding_with_entries(note, loaded, generation, set_mac),
            note.path.as_ref(),
        ) else {
            return Ok(());
        };
        let bytes = next.encode(key)?;
        // The file that is there is never truncated: a crash or a full disk here must not lose
        // the finding and with it the proof of the rows.
        let result = refusal::replace(path, &bytes, &|p| self.refusal_save_hook(p));
        // An error after the rename leaves the new file at the path: the note then holds what
        // is there, so that a write-back at verify or seal does not undo it.
        if result.is_ok() || refusal::read_bytes(path).is_ok_and(|b| b.as_ref() == Some(&bytes)) {
            self.set_note_kind(NoteKind::Saved {
                finding: next,
                bytes,
            });
        }
        Ok(result?)
    }

    /// [`Store::accept_access_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::accept_access_as`].
    pub fn accept_access(
        &self,
        reviewed_generation: u64,
        fingerprint: &str,
    ) -> Result<u64, AccessError> {
        self.accept_access_as(&Actor::Container, reviewed_generation, fingerprint)
    }

    /// Deletes all identities, rules, protections, certificate and token records, and the OIDC
    /// issuers, repository mappings and trust policies (an older issuer row can carry a retired
    /// pinned key or audience). The variables are kept, and so are the CAs whose row check passed (with new
    /// MACs); a CA that failed its check is deleted, and the outcome says to create a
    /// new one.
    ///
    /// # Errors
    ///
    /// The usual refusals while sealed, or a database error.
    #[allow(clippy::too_many_lines)] // one transaction: the tables, the lifecycle rows, the CAs, the MACs and the audit entry
    pub fn reset_access_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
    ) -> Result<ResetOutcome, AccessError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            // It would write to a file that a restart does not read, and delete the saved
            // refusal that still guards the one at the path.
            self.open_files.check()?;
            file_check::read_from_disk(conn)?;
            let key = AccessKey::derive(mk)?;
            // The deletes must not depend on a link between rows, and the setting does nothing
            // inside a transaction: it is off before the transaction starts and on again after
            // it, whatever the outcome.
            let was_on: bool = conn.pragma_query_value(None, "foreign_keys", |r| r.get(0))?;
            conn.pragma_update(None, "foreign_keys", "OFF")?;
            let result = self.reset_in_transaction(conn, &key, &actor, &suffix);
            if was_on {
                let restored = conn.pragma_update(None, "foreign_keys", "ON");
                if result.is_ok() {
                    restored?;
                }
            }
            result
        })
    }

    /// The transaction of [`Store::reset_access_as`].
    #[allow(clippy::too_many_lines)] // one transaction: the tables, the lifecycle rows, the CAs, the MACs and the audit entry
    fn reset_in_transaction(
        &self,
        conn: &mut Connection,
        key: &AccessKey,
        actor: &str,
        suffix: &str,
    ) -> Result<ResetOutcome, AccessError> {
        let now = wall_clock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Read without keeping what cannot be trusted, and so also over the limit on rows.
        let loaded = load(&tx, key)?;
        let integrity = read_integrity_state(&tx)?;
        let unreadable = count_unreadable(&tx, key)?;
        let protected_deleted = u64::try_from(tx.query_row(
            "SELECT count(*) FROM protected_environments NOT INDEXED",
            [],
            |r| r.get::<_, i64>(0),
        )?)
        .unwrap_or(0);
        // The copy to compare with: the one held while the check has failed, or else the
        // copy in memory (a consistent older set written back while the process was
        // running verifies on its own, but is not the copy this process verified).
        let verified = self.last_verified().or_else(|| self.ready().ok());
        // What the saved refusal says, if the state is failed (ADR 0029).
        let note = self.failed_note();
        let finding = note.as_ref().and_then(|n| n.finding());
        let file_unusable = note
            .as_ref()
            .is_some_and(|n| matches!(n.kind, NoteKind::Unusable(_)));
        // With a saved refusal and no verified copy in memory, the stored set may vouch
        // for the rows only if the data is exactly the data the file records.
        // Data that failed at unseal and has a matching set now was changed since, so it
        // does not vouch for itself either.
        let set_may_vouch = match (&note, finding) {
            (Some(_), Some(finding)) => finding.is_verified_data(&loaded.report),
            (Some(_), None) => false,
            (None, _) => true,
        };
        // The generation of the database, if it can be read and is a number that a count
        // could reach. A generation read from a database whose set MAC failed is not trusted
        // when a verified copy exists.
        let stored_generation = match integrity {
            IntegrityRead::Row(g, _) if g <= MAX_COUNTABLE_GENERATION => Some(g),
            _ => None,
        };
        let current = if verified.is_some() && !loaded.report.set_mac_ok {
            0
        } else {
            stored_generation.unwrap_or(0)
        };
        // Above the database's, the memory's and the verified generation, so a
        // rolled-back database cannot make a generation repeat.
        let floor = current
            .max(self.memory_generation())
            .max(verified.as_ref().map_or(0, |v| v.generation))
            .max(finding.map_or(0, |f| f.generation));
        let generation_unknown = floor == 0 && !matches!(integrity, IntegrityRead::Missing);
        let generation = floor.checked_add(1).ok_or(AccessError::AccessIntegrity)?;
        let lifecycle_result = reset_lifecycle(
            &tx,
            loaded.report.set_mac_ok,
            key,
            verified.as_deref(),
            set_may_vouch,
            now,
        )?;
        // The CAs: only a row that passes its check and that the copy to compare with agrees
        // with is kept. A table with more rows than it may have keeps none.
        let cas = read_cas_for_reset(&tx, key)?;
        let mut dropped_ids: Vec<u32> = cas.failed_ids.clone();
        let mut dropped_total = cas.failed;
        let mut kept: BTreeMap<u32, CaRow> = BTreeMap::new();
        for (id, row) in cas.passing {
            let agrees = if let Some(last) = verified.as_deref() {
                last.data.cas.get(&id) == Some(&row)
            } else if let Some(finding) = finding {
                // After a restart: a CA whose row MAC is not in the saved refusal may be an
                // older copy or a replaced one.
                ca_mac(key, &row).is_ok_and(|mac| finding.has_ca(id, &mac))
            } else {
                // Nothing to compare with: no CA can be told from an older copy.
                !file_unusable
            };
            if agrees {
                kept.insert(id, row);
            } else {
                dropped_total += 1;
                dropped_ids.push(id);
            }
        }
        // What is left must still be a valid CA set (for example, not a next CA without
        // an active one); otherwise drop every CA, and `serafd ca init` starts over.
        if cas.excess > 0 || check_ca_set(&kept).is_err() {
            dropped_total += kept.len() + cas.excess;
            dropped_ids.extend(kept.keys().copied());
            kept.clear();
        }
        // What is written back is the lifecycle rows and the CAs kept: more than the access data
        // may hold is refused, and nothing is changed.
        if u64::try_from(lifecycle_result.rows.len() + kept.len()).unwrap_or(u64::MAX)
            > MAX_ACCESS_ROWS
        {
            return Err(AccessError::ResetWouldDropSettings);
        }
        dropped_ids.sort_unstable();
        dropped_ids.dedup();
        dropped_ids.truncate(MAX_LISTED_ROWS);
        let cas_unproven =
            note.is_some() && verified.is_none() && finding.is_none() && !kept.is_empty();
        let LifecycleReset {
            rows: lifecycle,
            kept: lifecycle_kept,
            disabled: lifecycle_disabled,
            removed: lifecycle_removed,
            removed_total: lifecycle_removed_total,
            unproven: lifecycle_unproven,
            unstored: lifecycle_unstored,
        } = lifecycle_result;
        // Everything is deleted, whatever it holds: with the links off, a delete needs neither
        // the rows nor an index to be right.
        for table in Table::ALL {
            tx.execute(&format!("DELETE FROM {}", table.name()), [])?;
        }
        tx.execute("DELETE FROM access_integrity", [])?;
        let data = AccessData {
            cas: kept,
            lifecycle,
            ..AccessData::default()
        };
        write_diff(&tx, &AccessData::default(), &data, key)?;
        let set = set_mac(key, generation, &data.macs(key)?)?;
        write_integrity(&tx, generation, &set, now)?;
        let unreadable_by_table: Vec<(Table, u32)> = Table::ALL
            .iter()
            .zip(unreadable)
            .filter(|(_, n)| *n > 0)
            .map(|(t, n)| (*t, n))
            .collect();
        let unreadable_total: u32 = unreadable_by_table.iter().map(|(_, n)| n).sum();
        let by_table = unreadable_by_table
            .iter()
            .map(|(t, n)| format!("{}: {n}", t.name()))
            .collect::<Vec<_>>()
            .join(", ");
        let unreadable_text = if unreadable_total > 0 {
            format!("; {unreadable_total} row(s) could not be read ({by_table})")
        } else {
            String::new()
        };
        audit::record_as(
            &tx,
            actor,
            action::ACCESS_RESET,
            AuditOutcome::Success,
            &format!(
                "deleted all identities, rules, protections, certificates, tokens, and OIDC issuers, repository mappings and trust policies, and {dropped_total} CA(s) that failed their check{unreadable_text}; kept {} lifecycle row(s), disabled {} and removed {}; generation {generation}{suffix}",
                lifecycle_kept.len(),
                lifecycle_disabled.len(),
                lifecycle_removed_total
            ),
        )?;
        tx.commit()?;
        // Commit first, delete second, as in `accept`.
        #[cfg(any(test, feature = "test-util"))]
        let _ = self.refusal_commit_hook(refusal::RefusalFault::AfterResetCommit);
        self.delete_refusal(note.as_ref());
        self.set_state(AccessState::Ready(Arc::new(AccessSnapshot {
            data,
            generation,
            set_mac: set,
        })));
        // A file that an earlier accept could not delete.
        self.retry_refusal_delete();
        tracing::info!("access data changed, generation {generation}");
        let outcome = ResetOutcome {
            generation,
            dropped_cas: dropped_ids,
            dropped_cas_total: dropped_total,
            lifecycle_kept,
            lifecycle_disabled,
            lifecycle_unstored,
            lifecycle_removed,
            lifecycle_removed_total,
            lifecycle_unproven,
            cas_unproven,
            unreadable: unreadable_by_table,
            protected_deleted,
            generation_unknown,
        };
        if let Some(notice) = outcome.notice() {
            tracing::warn!("{notice}");
        }
        *self
            .reset_lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = outcome.name_lines();
        Ok(outcome)
    }

    /// A page of the lines the last reset listed: from line `start`, as many whole lines as fit
    /// in `budget` bytes (the first always), and where the next page starts, `None` on the
    /// last. Every name is on some page, so no name is ever left out.
    #[must_use]
    pub fn reset_names_page(&self, start: usize, budget: usize) -> (String, Option<usize>) {
        let lines = self
            .reset_lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = String::new();
        let mut at = start;
        while let Some(line) = lines.get(at) {
            if at > start && out.len() + line.len() > budget {
                return (out, Some(at));
            }
            out.push_str(line);
            at += 1;
        }
        (out, None)
    }

    /// [`Store::reset_access_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::reset_access_as`].
    pub fn reset_access(&self) -> Result<ResetOutcome, AccessError> {
        self.reset_access_as(&Actor::Container)
    }

    // ---- administration ----

    /// Creates an identity with no rules.
    ///
    /// # Errors
    ///
    /// [`AccessError::IdentityExists`] if the name is taken.
    pub fn create_identity_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
        kind: IdentityKind,
    ) -> Result<IdentityInfo, AccessError> {
        // Nothing can store a job identity yet: its table support comes with its own migration.
        if !kind.has_certificate() {
            return Err(AccessError::JobIdentity);
        }
        let id = IdentityId::generate().map_err(|_| AccessError::Store(StoreError::Random))?;
        self.container_change(actor, |data, now| {
            if data.identities.values().any(|i| &i.name == name) {
                return Err(AccessError::IdentityExists);
            }
            let row = IdentityRow {
                id,
                kind,
                name: name.clone(),
                status: IdentityStatus::Pending,
                expires_at: None,
                created_at: now,
                enrolled_at: None,
            };
            let info = to_info(data, &row, None, true);
            data.identities.insert(id, row);
            Ok(Ok((
                info,
                action::IDENTITY_CREATE,
                format!("identity {name} ({kind}) id {id}"),
            )))
        })
    }

    /// [`Store::create_identity_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::create_identity_as`].
    pub fn create_identity(
        &self,
        name: &IdentityName,
        kind: IdentityKind,
    ) -> Result<IdentityInfo, AccessError> {
        self.create_identity_as(&Actor::Container, name, kind)
    }

    /// The keys of the rows of `loaded` that failed or differ from the copy verified last; with no
    /// such copy, or a set MAC that does not match, every row.
    pub(super) fn review_marks(&self, loaded: &Loaded) -> HashSet<(Table, String)> {
        let mut bad: HashSet<(Table, String)> = loaded.failed.iter().cloned().collect();
        match self.last_verified() {
            Some(last) if loaded.report.set_mac_ok => {
                bad.extend(loaded.data.differing_rows(&last.data));
            }
            _ => bad.extend(loaded.data.differing_rows(&AccessData::default())),
        }
        bad
    }

    /// The access data to show an operator: the verified copy, or after a failed check
    /// the rows as they are in the database with the keys of those that failed or differ
    /// from the copy verified last.
    fn data_for_review(
        &self,
        mk: &MasterKey,
        conn: &Connection,
    ) -> Result<(AccessData, HashSet<(Table, String)>), AccessError> {
        match self.ready() {
            Ok(snap) => Ok((snap.data.clone(), HashSet::new())),
            Err(AccessError::AccessIntegrity) => {
                let loaded = load(conn, &AccessKey::derive(mk)?)?;
                let bad = self.review_marks(&loaded);
                Ok((loaded.data, bad))
            }
            Err(e) => Err(e),
        }
    }

    /// Lists the identities, by name. Works after a failed integrity check too; rows
    /// that failed their check are marked `verified: false`.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] unless unsealed.
    pub fn list_identities(&self) -> Result<Vec<IdentityInfo>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            // A cell that cannot be read as a time, or an id that is not 16 bytes, is skipped.
            let seen: HashMap<[u8; 16], Option<i64>> = {
                let mut stmt = conn.prepare(
                    "SELECT CASE WHEN octet_length(id) <= 16 THEN id END, \
                            CASE WHEN octet_length(last_seen_at) <= 32 THEN last_seen_at END \
                     FROM identities",
                )?;
                let mut rows = stmt.query([])?;
                let mut map = HashMap::new();
                while let Some(r) = rows.next()? {
                    let id = r
                        .get_ref(0)?
                        .as_blob()
                        .ok()
                        .and_then(|b| <[u8; 16]>::try_from(b).ok());
                    if let Some(id) = id {
                        map.insert(id, r.get_ref(1)?.as_i64().ok());
                    }
                }
                map
            };
            let (data, bad) = self.data_for_review(mk, conn)?;
            // One pass over the certificates, not one for every identity.
            let mut current: HashMap<[u8; 16], &CertRow> = HashMap::new();
            for cert in data.certs.values() {
                if cert.state == CertificateState::Current {
                    current.entry(cert.identity_id.to_bytes()).or_insert(cert);
                }
            }
            let mut out: Vec<IdentityInfo> = data
                .identities
                .values()
                .map(|row| {
                    let key = row.id.to_bytes();
                    to_info_with(
                        row,
                        current.get(&key).copied(),
                        seen.get(&key).copied().flatten(),
                        !bad.contains(&(Table::Identities, row.id.to_string())),
                    )
                })
                .collect();
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        })
    }

    /// Revokes an identity: its certificates and unused tokens stop working, its rules
    /// stay. Enrolling again with a new token brings it back.
    ///
    /// # Errors
    ///
    /// [`AccessError::NoSuchIdentity`].
    pub fn revoke_identity_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
    ) -> Result<(), AccessError> {
        self.container_change(actor, |data, now| {
            let id = find_identity(data, name)?.id;
            revoke_identity_in(data, id, now);
            Ok(Ok((
                (),
                action::IDENTITY_REVOKE,
                format!("identity {name}"),
            )))
        })
    }

    /// [`Store::revoke_identity_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::revoke_identity_as`].
    pub fn revoke_identity(&self, name: &IdentityName) -> Result<(), AccessError> {
        self.revoke_identity_as(&Actor::Container, name)
    }

    /// Deletes an identity with its rules, certificates and tokens.
    ///
    /// # Errors
    ///
    /// [`AccessError::NoSuchIdentity`].
    pub fn delete_identity_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
    ) -> Result<(), AccessError> {
        self.container_change(actor, |data, _| {
            let id = find_identity(data, name)?.id;
            // The policies of a job identity go with it, and the entry names them.
            let policies: Vec<String> = data
                .trust
                .values()
                .filter(|t| t.identity_id == id)
                .map(|t| t.id.to_string())
                .collect();
            data.trust.retain(|_, t| t.identity_id != id);
            data.tokens.retain(|_, t| t.identity_id != id);
            data.certs.retain(|_, c| c.identity_id != id);
            data.rules.retain(|k, _| k.0 != id);
            data.identities.remove(&id);
            let detail = if policies.is_empty() {
                format!("identity {name}")
            } else {
                format!(
                    "identity {name}; policies removed with it: [{}]",
                    policies.join(",")
                )
            };
            Ok(Ok(((), action::IDENTITY_DELETE, detail)))
        })
    }

    /// [`Store::delete_identity_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::delete_identity_as`].
    pub fn delete_identity(&self, name: &IdentityName) -> Result<(), AccessError> {
        self.delete_identity_as(&Actor::Container, name)
    }

    /// Deletes an identity only if the name still belongs to `expected` and the identity has
    /// no rules and no certificates; tokens go with it. One transaction, so a rollback of a
    /// just-created identity can never remove another one or one that already has access.
    ///
    /// # Errors
    ///
    /// [`AccessError::NoSuchIdentity`]; [`AccessError::IdentityInUse`] if the name now maps to
    /// another identity, or the identity has a rule or a certificate (nothing is deleted).
    pub fn delete_identity_if_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
        expected: IdentityId,
    ) -> Result<(), AccessError> {
        self.container_change(actor, |data, _| {
            let id = find_identity(data, name)?.id;
            if id != expected
                || data.rules.keys().any(|k| k.0 == id)
                || data.certs.values().any(|c| c.identity_id == id)
                || data.trust.values().any(|t| t.identity_id == id)
            {
                return Err(AccessError::IdentityInUse);
            }
            data.tokens.retain(|_, t| t.identity_id != id);
            data.identities.remove(&id);
            Ok(Ok((
                (),
                action::IDENTITY_DELETE,
                format!("identity {name}"),
            )))
        })
    }

    /// [`Store::delete_identity_if_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::delete_identity_if_as`].
    pub fn delete_identity_if(
        &self,
        name: &IdentityName,
        expected: IdentityId,
    ) -> Result<(), AccessError> {
        self.delete_identity_if_as(&Actor::Container, name, expected)
    }

    /// Adds a rule, or changes `allow_protected` of an existing one.
    ///
    /// # Errors
    ///
    /// [`AccessError::NoSuchIdentity`].
    pub fn add_rule_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
        rule: &Rule,
    ) -> Result<RuleChange, AccessError> {
        self.container_change(actor, |data, now| {
            let id = find_identity(data, name)?.id;
            let key = rule_key(id, rule);
            let change = match data.rules.get(&key) {
                Some(r) if &r.rule == rule => return Ok(Err(RuleChange::Unchanged)),
                Some(_) => RuleChange::Updated,
                None => RuleChange::Added,
            };
            data.rules.insert(
                key,
                RuleRow {
                    identity_id: id,
                    rule: rule.clone(),
                    created_at: now,
                },
            );
            Ok(Ok((
                change,
                action::RULE_ADD,
                format!("identity {name}: {rule}"),
            )))
        })
    }

    /// [`Store::add_rule_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::add_rule_as`].
    pub fn add_rule(&self, name: &IdentityName, rule: &Rule) -> Result<RuleChange, AccessError> {
        self.add_rule_as(&Actor::Container, name, rule)
    }

    /// Removes a rule (the `allow_protected` flag is not part of its identity). Returns
    /// whether it existed.
    ///
    /// # Errors
    ///
    /// [`AccessError::NoSuchIdentity`].
    pub fn remove_rule_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
        rule: &Rule,
    ) -> Result<bool, AccessError> {
        self.container_change(actor, |data, _| {
            let id = find_identity(data, name)?.id;
            if data.rules.remove(&rule_key(id, rule)).is_none() {
                return Ok(Err(false));
            }
            Ok(Ok((
                true,
                action::RULE_REMOVE,
                format!("identity {name}: {rule}"),
            )))
        })
    }

    /// [`Store::remove_rule_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::remove_rule_as`].
    pub fn remove_rule(&self, name: &IdentityName, rule: &Rule) -> Result<bool, AccessError> {
        self.remove_rule_as(&Actor::Container, name, rule)
    }

    /// The rules of one identity, or of all, sorted by identity name and rule. Works
    /// after a failed integrity check too, from the database; rows that failed their
    /// check are marked `verified: false`.
    ///
    /// # Errors
    ///
    /// [`AccessError::NoSuchIdentity`] for an unknown name.
    pub fn list_rules(&self, name: Option<&IdentityName>) -> Result<Vec<RuleInfo>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let (data, bad) = self.data_for_review(mk, conn)?;
            let only = name.map(|n| find_identity(&data, n)).transpose()?;
            let mut out: Vec<RuleInfo> = data
                .rules
                .iter()
                .filter(|(_, r)| only.is_none_or(|i| i.id == r.identity_id))
                .filter_map(|(k, r)| {
                    data.identities.get(&r.identity_id).map(|i| RuleInfo {
                        identity: i.name.clone(),
                        rule: r.rule.clone(),
                        verified: !bad.contains(&(
                            Table::AccessRules,
                            format!("{} {} {} {}", k.0, k.1, k.2, k.3),
                        )) && !bad.contains(&(Table::Identities, i.id.to_string())),
                    })
                })
                .collect();
            out.sort_by(|a, b| (&a.identity, &a.rule).cmp(&(&b.identity, &b.rule)));
            Ok(out)
        })
    }

    /// Marks an environment as protected or not, by name: it need not exist yet.
    /// Returns whether anything changed. [`Store::protect_environment_as`] also returns the
    /// policies that no longer reach the environment.
    ///
    /// # Errors
    ///
    /// The usual refusals.
    pub fn set_environment_protected_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        repository: &RepositorySlug,
        environment: &EnvironmentName,
        protected: bool,
    ) -> Result<bool, AccessError> {
        Ok(self
            .protect_environment_as(actor, repository, environment, protected)?
            .changed)
    }

    /// [`Store::set_environment_protected_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::set_environment_protected_as`].
    pub fn set_environment_protected(
        &self,
        repository: &RepositorySlug,
        environment: &EnvironmentName,
        protected: bool,
    ) -> Result<bool, AccessError> {
        self.set_environment_protected_as(&Actor::Container, repository, environment, protected)
    }

    /// The protected environments, sorted. Works after a failed integrity check too,
    /// from the database; rows that failed their check are marked `verified: false`.
    ///
    /// # Errors
    ///
    /// The usual refusals.
    pub fn list_protected_environments(
        &self,
    ) -> Result<Vec<ProtectedEnvironmentInfo>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let (data, bad) = self.data_for_review(mk, conn)?;
            data.protected
                .values()
                .map(|p| {
                    Ok(ProtectedEnvironmentInfo {
                        repository: RepositorySlug::new(p.repository.as_str())
                            .map_err(|_| StoreError::Integrity)?,
                        environment: EnvironmentName::new(p.environment.as_str())
                            .map_err(|_| StoreError::Integrity)?,
                        verified: !bad.contains(&(
                            Table::ProtectedEnvironments,
                            format!("{}/{}", p.repository, p.environment),
                        )),
                    })
                })
                .collect()
        })
    }

    /// Stores a token for an identity and drops its unused tokens: a new token
    /// replaces an unused one. The store sees only the verifier, never the token.
    ///
    /// # Errors
    ///
    /// [`AccessError::NoSuchIdentity`]; [`StoreError::Integrity`] if the kind is not the
    /// identity's or the id is taken.
    #[allow(clippy::too_many_arguments)]
    pub fn put_enrollment_token_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
        id: [u8; 10],
        verifier: &[u8; 32],
        kind: IdentityKind,
        created_at: i64,
        expires_at: i64,
    ) -> Result<IdentityInfo, AccessError> {
        self.put_token(
            actor, name, None, id, verifier, kind, created_at, expires_at,
        )
    }

    /// [`Store::put_enrollment_token_as`] as the container. Kept until the M6 API cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::put_enrollment_token_as`].
    pub fn put_enrollment_token(
        &self,
        name: &IdentityName,
        id: [u8; 10],
        verifier: &[u8; 32],
        kind: IdentityKind,
        created_at: i64,
        expires_at: i64,
    ) -> Result<IdentityInfo, AccessError> {
        self.put_enrollment_token_as(
            &Actor::Container,
            name,
            id,
            verifier,
            kind,
            created_at,
            expires_at,
        )
    }

    /// As [`Store::put_enrollment_token`], for the identity `expected` only: if `name` now
    /// belongs to another identity (it was deleted and created again), nothing is stored.
    ///
    /// # Errors
    ///
    /// As [`Store::put_enrollment_token`]; [`AccessError::NoSuchIdentity`] if `name` is not
    /// `expected` any more.
    #[allow(clippy::too_many_arguments)]
    pub fn put_enrollment_token_for_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
        expected: IdentityId,
        id: [u8; 10],
        verifier: &[u8; 32],
        kind: IdentityKind,
        created_at: i64,
        expires_at: i64,
    ) -> Result<IdentityInfo, AccessError> {
        self.put_token(
            actor,
            name,
            Some(expected),
            id,
            verifier,
            kind,
            created_at,
            expires_at,
        )
    }

    /// [`Store::put_enrollment_token_for_as`] as the container. Kept until the M6 API
    /// cleanup.
    ///
    /// # Errors
    ///
    /// As [`Store::put_enrollment_token_for_as`].
    #[allow(clippy::too_many_arguments)]
    pub fn put_enrollment_token_for(
        &self,
        name: &IdentityName,
        expected: IdentityId,
        id: [u8; 10],
        verifier: &[u8; 32],
        kind: IdentityKind,
        created_at: i64,
        expires_at: i64,
    ) -> Result<IdentityInfo, AccessError> {
        self.put_enrollment_token_for_as(
            &Actor::Container,
            name,
            expected,
            id,
            verifier,
            kind,
            created_at,
            expires_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn put_token<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
        expected: Option<IdentityId>,
        id: [u8; 10],
        verifier: &[u8; 32],
        kind: IdentityKind,
        created_at: i64,
        expires_at: i64,
    ) -> Result<IdentityInfo, AccessError> {
        if !kind.has_certificate() {
            return Err(AccessError::JobIdentity);
        }
        let actor: Acting<'_> = actor.into();
        let created_by = actor.actor_text();
        self.container_change(actor, |data, _| {
            let identity = find_identity(data, name)?.clone();
            if expected.is_some_and(|e| e != identity.id) {
                return Err(AccessError::NoSuchIdentity);
            }
            if !identity.kind.has_certificate() {
                return Err(AccessError::JobIdentity);
            }
            if identity.kind != kind || data.tokens.contains_key(&id) || expires_at <= created_at {
                return Err(AccessError::Store(StoreError::Integrity));
            }
            data.tokens
                .retain(|_, t| t.identity_id != identity.id || t.used_at.is_some());
            data.tokens.insert(
                id,
                TokenRow {
                    id,
                    identity_id: identity.id,
                    kind,
                    verifier: TokenVerifier::new(*verifier),
                    created_at,
                    expires_at,
                    used_at: None,
                    created_by,
                },
            );
            let info = to_info(data, &identity, None, true);
            Ok(Ok((
                info,
                action::TOKEN_CREATE,
                format!("token {} for identity {name}", hex(&id)),
            )))
        })
        .and_then(|info| {
            // Only `last_seen_at` is read from the database; it is outside the MAC.
            let seen =
                self.with_unsealed_as(|_, conn| Ok::<_, AccessError>(last_seen(conn, info.id)?))?;
            Ok(IdentityInfo {
                last_seen_at: seen,
                ..info
            })
        })
    }

    // ---- runner API ----

    /// Authenticates a certificate the server verified and parsed: it checks the
    /// server's record of it, per request.
    ///
    /// # Errors
    ///
    /// [`AccessError::Unauthenticated`] with the reason, or [`AccessError::AccessIntegrity`]
    /// / [`AccessError::Sealed`].
    pub fn authenticate(
        &self,
        cert: &PresentedCertificate,
        now: i64,
        peer: SocketAddr,
    ) -> Result<Principal, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let snap = self.ready()?;
            let unknown = |recorded_mismatch| {
                AccessError::Unauthenticated(AuthFailure::UnknownCertificate { recorded_mismatch })
            };
            let Some(record) = snap.data.certs.get(&cert.serial) else {
                // No row for it: one of ours that was deleted to keep the number of replaced
                // certificates down is a replaced one, not an unknown one.
                return Err(self.no_row_for(&snap, cert, now, peer, conn).unwrap_or_else(|| unknown(false)));
            };
            let identity = snap.data.identities.get(&record.identity_id);
            let consistent = record.identity_id == cert.identity
                && record.not_after == cert.not_after
                && identity.is_some_and(|i| i.kind == cert.kind);
            let (true, Some(identity)) = (consistent, identity) else {
                tracing::error!(
                    "certificate {} is recorded for another identity or expiry than it names: run `serafd access verify`",
                    hex(&cert.serial)
                );
                return Err(unknown(true));
            };
            // The certificate must come from the CA its record names: a certificate from
            // another CA that carries this serial is refused like an unknown one.
            let issued_by_record_ca = snap.data.cas.get(&record.ca_id).is_some_and(|ca| {
                bool::from(ca_certificate_fingerprint(&ca.cert_der).ct_eq(&cert.issuer_fingerprint))
            });
            if !issued_by_record_ca {
                tracing::error!(
                    "certificate {} was not issued by the CA its record names (ca {}): run `serafd access verify`; if the CA key leaked, run `serafd rekey`, then `serafd ca replace`",
                    hex(&cert.serial),
                    record.ca_id
                );
                return Err(unknown(true));
            }
            let standing = match evaluate(&snap.data, record, identity, now) {
                Ok(s) => s,
                Err(failure) => {
                    self.note_refusal(conn, identity, &cert.serial, failure, now, peer);
                    return Err(AccessError::Unauthenticated(failure));
                }
            };
            if standing == Standing::Current && record.first_used_at.is_none() {
                self.change(mk, conn, now, |data| {
                    if let Some(c) = data.certs.get_mut(&cert.serial) {
                        c.first_used_at = Some(now);
                    }
                    Ok(Done {
 suffix: String::new(),
                        value: (),
                        actor: identity_actor(&identity.name),
                        action: action::CERTIFICATE_FIRST_USE,
                        outcome: AuditOutcome::Success,
                        detail: peer_detail(peer, Some(&cert.serial)), subject: None,
                    })
                })?;
            }
            conn.execute(
                "UPDATE identities SET last_seen_at = ?2 WHERE id = ?1 \
                 AND (last_seen_at IS NULL OR last_seen_at < ?2 - ?3)",
                rusqlite::params![identity.id.to_bytes().as_slice(), now, LAST_SEEN_SECS],
            )?;
            Ok(Principal {
                identity: identity.id,
                name: identity.name.clone(),
                kind: identity.kind,
                credential: Credential::Certificate {
                    serial: cert.serial,
                    standing,
                },
            })
        })
    }

    /// The refusal for a certificate without a row that one of our CAs signed for an identity
    /// of the same kind, which has at least [`MAX_REPLACED_CERTIFICATES`] replaced or revoked
    /// rows that expire no earlier: the oldest replaced rows are deleted to keep their number
    /// down, so such a certificate was one of them. It is refused as a replaced one is, and
    /// the same entry is written. A certificate that expires after all those rows stays an
    /// unknown one.
    fn no_row_for(
        &self,
        snap: &AccessSnapshot,
        cert: &PresentedCertificate,
        now: i64,
        peer: SocketAddr,
        conn: &Connection,
    ) -> Option<AccessError> {
        let ours = snap.data.cas.values().any(|ca| {
            bool::from(ca_certificate_fingerprint(&ca.cert_der).ct_eq(&cert.issuer_fingerprint))
        });
        let identity = snap
            .data
            .identities
            .get(&cert.identity)
            .filter(|i| i.kind == cert.kind)?;
        let older = snap
            .data
            .certs
            .values()
            .filter(|c| {
                c.identity_id == identity.id
                    && matches!(
                        c.state,
                        CertificateState::Replaced | CertificateState::Revoked
                    )
                    && c.not_after >= cert.not_after
            })
            .take(MAX_REPLACED_CERTIFICATES)
            .count();
        if !ours || older < MAX_REPLACED_CERTIFICATES {
            return None;
        }
        let pseudo = CertRow {
            serial: cert.serial,
            identity_id: identity.id,
            ca_id: 0,
            state: CertificateState::Replaced,
            issued_at: 0,
            not_after: cert.not_after,
            first_used_at: None,
            revoked_at: None,
        };
        let failure = evaluate(&snap.data, &pseudo, identity, now).err()?;
        self.note_refusal(conn, identity, &cert.serial, failure, now, peer);
        Some(AccessError::Unauthenticated(failure))
    }

    /// Logs a refusal and, for a replaced certificate, writes the throttled audit entry.
    fn note_refusal(
        &self,
        conn: &Connection,
        identity: &IdentityRow,
        serial: &[u8; 16],
        failure: AuthFailure,
        now: i64,
        peer: SocketAddr,
    ) {
        match failure {
            AuthFailure::Superseded => {
                tracing::warn!(
                    "replaced certificate {} of identity {} used from {peer} after its grace period: if no job was running from before the renewal, the key may be copied; revoke with `serafd identity revoke {}` and enroll the machine again",
                    hex(serial),
                    identity.name,
                    identity.name
                );
                if !self.throttled(identity.id, action::CERTIFICATE_REUSE, now) {
                    audit::record_best_effort_as(
                        conn,
                        &identity_actor(&identity.name),
                        action::CERTIFICATE_REUSE,
                        AuditOutcome::Denied,
                        &peer_detail(peer, Some(serial)),
                    );
                }
            }
            AuthFailure::Revoked => tracing::info!(
                "refused revoked certificate {} of identity {} from {peer}: if this machine should have access, create a token with `serafd token create {}`",
                hex(serial),
                identity.name,
                identity.name
            ),
            _ => {}
        }
    }

    /// Re-checks a principal against the current verified copy.
    fn recheck<'a>(
        snap: &'a AccessSnapshot,
        principal: &Principal,
        now: i64,
    ) -> Result<(&'a CertRow, &'a IdentityRow, Standing), AccessError> {
        // A job token may only read: every call that is not a read comes through here.
        let Credential::Certificate { serial, .. } = &principal.credential else {
            return Err(AccessError::TokenRefused(JobTokenRefusal::ReadOnly));
        };
        let unknown = AccessError::Unauthenticated(AuthFailure::UnknownCertificate {
            recorded_mismatch: false,
        });
        let cert = snap.data.certs.get(serial).ok_or(unknown)?;
        let identity = snap
            .data
            .identities
            .get(&cert.identity_id)
            .filter(|i| i.id == principal.identity)
            .ok_or(AccessError::Unauthenticated(
                AuthFailure::UnknownCertificate {
                    recorded_mismatch: true,
                },
            ))?;
        let standing =
            evaluate(&snap.data, cert, identity, now).map_err(AccessError::Unauthenticated)?;
        Ok((cert, identity, standing))
    }

    /// Looks up a token and its identity. The caller checks the secret against the
    /// verifier.
    ///
    /// # Errors
    ///
    /// [`AccessError::AccessIntegrity`] / [`AccessError::Sealed`].
    pub fn enrollment_token(
        &self,
        id: [u8; 10],
    ) -> Result<Option<(StoredTokenRecord, IdentityInfo)>, AccessError> {
        self.with_unsealed_as(|_, conn| {
            let snap = self.ready()?;
            let Some(t) = snap.data.tokens.get(&id) else {
                return Ok(None);
            };
            let Some(identity) = snap.data.identities.get(&t.identity_id) else {
                return Ok(None);
            };
            let info = to_info(&snap.data, identity, last_seen(conn, identity.id)?, true);
            Ok(Some((
                StoredTokenRecord {
                    id: t.id,
                    identity_id: t.identity_id,
                    kind: t.kind,
                    verifier: t.verifier.clone(),
                    created_at: t.created_at,
                    expires_at: t.expires_at,
                    used_at: t.used_at,
                    created_by: t.created_by.clone(),
                },
                info,
            )))
        })
    }

    /// Completes an enrollment in one change: the token is used, the identity's earlier
    /// certificates are revoked, the new one is recorded as current and the identity
    /// becomes active. A personal identity expires 30 days after this. If another request
    /// used the token first, nothing is recorded.
    ///
    /// # Errors
    ///
    /// [`AccessError::EnrollmentRefused`] for an unknown, used or expired token.
    pub fn complete_enrollment(
        &self,
        token_id: [u8; 10],
        new: &NewCertificate,
        now: i64,
        peer: SocketAddr,
    ) -> Result<IdentityInfo, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let info = self.change(mk, conn, now, |data| {
                let token = data
                    .tokens
                    .get(&token_id)
                    .ok_or(AccessError::EnrollmentRefused(TokenRefusal::Unknown))?;
                if let Some(at) = token.used_at {
                    return Err(AccessError::EnrollmentRefused(TokenRefusal::AlreadyUsed {
                        at,
                    }));
                }
                if token.expires_at <= now {
                    return Err(AccessError::EnrollmentRefused(TokenRefusal::Expired {
                        at: token.expires_at,
                    }));
                }
                let identity_id = token.identity_id;
                if data
                    .identities
                    .get(&identity_id)
                    .is_some_and(|i| !i.kind.has_certificate())
                {
                    return Err(AccessError::JobIdentity);
                }
                let latest = data
                    .identities
                    .get(&identity_id)
                    .filter(|i| i.kind == IdentityKind::Personal)
                    .map(|_| now.saturating_add(PERSONAL_LIFETIME_SECS));
                check_new_certificate(data, new, latest)?;
                {
                    let identity = data
                        .identities
                        .get_mut(&identity_id)
                        .ok_or(AccessError::NoSuchIdentity)?;
                    identity.status = IdentityStatus::Active;
                    identity.enrolled_at = Some(now);
                    if identity.kind == IdentityKind::Personal {
                        identity.expires_at = Some(now.saturating_add(PERSONAL_LIFETIME_SECS));
                    }
                }
                if let Some(t) = data.tokens.get_mut(&token_id) {
                    t.used_at = Some(now);
                }
                revoke_all_certs(data, identity_id, now);
                data.certs
                    .insert(new.serial, new_cert_row(identity_id, new));
                let row = data
                    .identities
                    .get(&identity_id)
                    .ok_or(AccessError::NoSuchIdentity)?
                    .clone();
                let info = to_info(data, &row, None, true);
                Ok(Done {
                    suffix: String::new(),
                    actor: identity_actor(&row.name),
                    value: info,
                    action: action::IDENTITY_ENROLL,
                    outcome: AuditOutcome::Success,
                    detail: format!(
                        "token {}; {}",
                        hex(&token_id),
                        peer_detail(peer, Some(&new.serial))
                    ),
                    subject: None,
                })
            })?;
            let seen = last_seen(conn, info.id)?;
            Ok(IdentityInfo {
                last_seen_at: seen,
                ..info
            })
        })
    }

    /// Records a refused enrollment attempt with its exact reason (best effort).
    pub fn record_enrollment_failure(
        &self,
        token_id: Option<[u8; 10]>,
        refusal: TokenRefusal,
        peer: SocketAddr,
    ) {
        let _ = self.with_unsealed_as::<(), StoreError>(|_, conn| {
            let actor = self
                .ready()
                .ok()
                .and_then(|snap| {
                    let t = snap.data.tokens.get(&token_id?)?;
                    snap.data
                        .identities
                        .get(&t.identity_id)
                        .map(|i| identity_actor(&i.name))
                })
                .unwrap_or_else(|| "anonymous".to_owned());
            let token_ref = token_id.map_or_else(String::new, |id| format!("token {}; ", hex(&id)));
            audit::record_best_effort_as(
                conn,
                &actor,
                action::IDENTITY_ENROLL,
                AuditOutcome::Denied,
                &format!("{token_ref}{}; peer {peer}", refusal.describe()),
            );
            Ok(())
        });
    }

    /// The latest time a certificate of a personal identity may be valid, or `None` for a
    /// runner (renewal until revoked).
    ///
    /// # Errors
    ///
    /// [`AccessError::ReenrollmentRequired`] if a personal identity has less than an hour
    /// left; the usual refusals for a principal that is no longer accepted.
    pub fn renewal_cap(&self, principal: &Principal, now: i64) -> Result<Option<i64>, AccessError> {
        self.with_unsealed_as(|_, conn| {
            if let Some(refused) = self.refuse_write(conn, principal, now, None) {
                return Err(refused);
            }
            let snap = self.ready()?;
            let (_, identity, _) = Self::recheck(&snap, principal, now)?;
            match identity.kind {
                IdentityKind::Runner => return Ok(None),
                IdentityKind::Personal => {}
                IdentityKind::Job => return Err(AccessError::JobIdentity),
            }
            let expires_at = identity.expires_at.unwrap_or(now);
            if expires_at - now < GRACE_SECS {
                return Err(AccessError::ReenrollmentRequired { expires_at });
            }
            Ok(Some(expires_at))
        })
    }

    /// Records a renewal: from the current certificate, the old previous one is replaced,
    /// the presented one becomes previous and the new one current. From a previous
    /// certificate whose successor was never used, that successor is deleted and the new
    /// one becomes current; if it was used, the renewal is refused and audited.
    ///
    /// # Errors
    ///
    /// [`AccessError::Unauthenticated`] if the principal is no longer accepted or the
    /// replaced certificate was already superseded.
    pub fn record_renewal(
        &self,
        principal: &Principal,
        new: &NewCertificate,
        now: i64,
        peer: SocketAddr,
    ) -> Result<(), AccessError> {
        self.with_unsealed_as(|mk, conn| {
            if let Some(refused) = self.refuse_write(conn, principal, now, Some(peer)) {
                return Err(refused);
            }
            let snap = self.ready()?;
            let (cert, identity, standing) = match Self::recheck(&snap, principal, now) {
                Ok(found) => found,
                Err(e) => {
                    self.note_reuse(conn, principal, &e, now, peer);
                    return Err(e);
                }
            };
            if standing == Standing::PreviousInGrace
                && current_cert(&snap.data, identity.id).is_some_and(|c| c.first_used_at.is_some())
            {
                let e = AccessError::Unauthenticated(AuthFailure::Superseded);
                self.note_reuse(conn, principal, &e, now, peer);
                return Err(e);
            }
            let (identity_id, presented) = (identity.id, cert.serial);
            let latest = (identity.kind == IdentityKind::Personal)
                .then(|| identity.expires_at.unwrap_or(now));
            self.change(mk, conn, now, |data| {
                check_new_certificate(data, new, latest)?;
                match standing {
                    Standing::Current => {
                        for c in data.certs.values_mut() {
                            if c.identity_id == identity_id {
                                match c.state {
                                    CertificateState::Previous => {
                                        c.state = CertificateState::Replaced;
                                    }
                                    CertificateState::Current if c.serial == presented => {
                                        c.state = CertificateState::Previous;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    Standing::PreviousInGrace => {
                        // The successor was never used, so it was never presented and
                        // nothing depends on it: it is deleted, not kept as revoked, so
                        // that repeated retries do not add rows.
                        data.certs.retain(|_, c| {
                            c.identity_id != identity_id || c.state != CertificateState::Current
                        });
                    }
                }
                data.certs
                    .insert(new.serial, new_cert_row(identity_id, new));
                trim_replaced(data, identity_id);
                Ok(Done {
                    suffix: String::new(),
                    value: (),
                    actor: identity_actor(&principal.name),
                    action: action::CERTIFICATE_RENEW,
                    outcome: AuditOutcome::Success,
                    detail: format!(
                        "new serial {}; replaced serial {}; peer {peer}",
                        hex(&new.serial),
                        hex(&presented)
                    ),
                    subject: None,
                })
            })
        })
    }

    fn note_reuse(
        &self,
        conn: &Connection,
        principal: &Principal,
        err: &AccessError,
        now: i64,
        peer: SocketAddr,
    ) {
        if matches!(err, AccessError::Unauthenticated(AuthFailure::Superseded))
            && !self.throttled(principal.identity, action::CERTIFICATE_REUSE, now)
        {
            audit::record_best_effort_as(
                conn,
                &identity_actor(&principal.name),
                action::CERTIFICATE_REUSE,
                AuditOutcome::Denied,
                &who_detail(principal, peer),
            );
        }
    }

    /// The caller revokes itself: the identity and all its certificates, and its unused
    /// token. Enrolling again needs a new token.
    ///
    /// # Errors
    ///
    /// [`AccessError::Unauthenticated`] if the principal is no longer accepted.
    pub fn unenroll(
        &self,
        principal: &Principal,
        now: i64,
        peer: SocketAddr,
    ) -> Result<(), AccessError> {
        self.with_unsealed_as(|mk, conn| {
            if let Some(refused) = self.refuse_write(conn, principal, now, Some(peer)) {
                return Err(refused);
            }
            let snap = self.ready()?;
            Self::recheck(&snap, principal, now)?;
            self.change(mk, conn, now, |data| {
                revoke_identity_in(data, principal.identity, now);
                Ok(Done {
                    suffix: String::new(),
                    value: (),
                    actor: identity_actor(&principal.name),
                    action: action::IDENTITY_UNENROLL,
                    outcome: AuditOutcome::Success,
                    detail: who_detail(principal, peer),
                    subject: None,
                })
            })
        })
    }

    /// What `GetStatus` reports about the caller.
    ///
    /// # Errors
    ///
    /// [`AccessError::Unauthenticated`] if the principal is no longer accepted.
    pub fn principal_status(&self, principal: &Principal) -> Result<PrincipalStatus, AccessError> {
        self.with_unsealed_as(|_, conn| {
            let snap = self.ready()?;
            let now = wall_clock();
            let mut rules = rules_of(&snap.data, principal.identity);
            let (identity, certificate) = match &principal.credential {
                Credential::Certificate { .. } => {
                    let (cert, identity, _) = Self::recheck(&snap, principal, now)?;
                    let certificate = CertificateStatus {
                        serial: cert.serial,
                        state: cert.state,
                        not_after: cert.not_after,
                    };
                    (identity, Some(certificate))
                }
                Credential::Token(token) => {
                    // The decision runs again, so a policy removed, an environment protected or
                    // an identity revoked since sign-in refuses at once.
                    let identity = self.recheck_token(conn, &snap, principal, token, now, None)?;
                    // A job identity may be shared by several repositories: show only the rules
                    // that apply to this token's context.
                    rules.retain(|r| r.applies_to(&token.context));
                    (identity, None)
                }
            };
            rules.sort();
            Ok(PrincipalStatus {
                name: identity.name.clone(),
                id: identity.id,
                kind: identity.kind,
                status: identity.status,
                enrolled_at: identity.enrolled_at,
                expires_at: identity.expires_at,
                certificate,
                rules,
            })
        })
    }

    // ---- reads ----

    /// Checks the principal and the context, in that order, against one verified copy;
    /// a refused context is audited (throttled) and answered the same whatever exists.
    fn authorize(
        &self,
        conn: &Connection,
        principal: &Principal,
        ctx: &Context,
        peer: SocketAddr,
    ) -> Result<(Decision, Arc<AccessSnapshot>, i64), AccessError> {
        let snap = self.ready()?;
        let now = wall_clock();
        // Closes the gap between authenticating and reading. It comes first, so that a
        // principal that is no longer accepted learns nothing about the rules.
        match &principal.credential {
            Credential::Certificate { .. } => {
                Self::recheck(&snap, principal, now)?;
            }
            Credential::Token(token) => {
                self.recheck_token(conn, &snap, principal, token, now, Some(peer))?;
                // The claims fix the context: the caller does not choose one.
                if ctx != &token.context {
                    let reason = DenyReason::NotTheTokensContext;
                    self.note_denied(conn, principal, ctx, reason, now, peer);
                    return Err(AccessError::ContextDenied(reason));
                }
            }
        }
        let rules = rules_of(&snap.data, principal.identity);
        let protected = |repo: &RepositorySlug, env: &EnvironmentName| {
            snap.data.is_protected(repo.as_str(), env.as_str())
        };
        match decide(principal.kind, &rules, ctx, &protected) {
            Err(reason) => {
                self.note_denied(conn, principal, ctx, reason, now, peer);
                Err(AccessError::ContextDenied(reason))
            }
            Ok(decision) => Ok((decision, snap, now)),
        }
    }

    fn note_denied(
        &self,
        conn: &Connection,
        principal: &Principal,
        ctx: &Context,
        reason: DenyReason,
        now: i64,
        peer: SocketAddr,
    ) {
        if matches!(principal.credential, Credential::Token(_)) {
            self.note_token_denied(conn, principal, ctx, reason, now, peer);
            return;
        }
        tracing::warn!(
            "denied: identity {} asked for {ctx} ({}) from {peer}: if this access is intended, add a rule with `serafd rule add {} ...`",
            principal.name,
            reason.as_str(),
            principal.name
        );
        if !self.throttled(principal.identity, reason.key(), now) {
            audit::record_best_effort_as(
                conn,
                &identity_actor(&principal.name),
                action::ACCESS_DENIED,
                AuditOutcome::Denied,
                &format!(
                    "{ctx}; {}; {}",
                    reason.as_str(),
                    who_detail(principal, peer)
                ),
            );
        }
    }

    /// Writes the `variable.read` entry for the secured values in an answer. If it
    /// cannot be written the values must not be sent.
    fn audit_secured(
        conn: &Connection,
        principal: &Principal,
        ctx: &Context,
        read: SecuredRead,
        peer: SocketAddr,
    ) -> Result<(), AccessError> {
        let Some((mut detail, one)) = read.into_parts() else {
            return Ok(());
        };
        detail.push_str("; ");
        detail.push_str(&who_detail(principal, peer));
        let actor = identity_actor(&principal.name);
        // The entry names a variable only if it is about exactly one.
        let written = match one {
            Some((scope, name)) => {
                let subject =
                    subject_in_context(scope, &ctx.repository, ctx.environment.as_ref(), &name);
                audit::record_subject_as(
                    conn,
                    &actor,
                    action::VARIABLE_READ,
                    AuditOutcome::Success,
                    &detail,
                    &subject,
                )
            }
            None => audit::record_as(
                conn,
                &actor,
                action::VARIABLE_READ,
                AuditOutcome::Success,
                &detail,
            ),
        };
        // SQLite has its copy by now; the text of a long list is large.
        drop(detail);
        written.map_err(|e| {
            tracing::error!(
                "cannot write the audit entry for a secured read: the value was not sent; check free space on the volume"
            );
            AccessError::Store(e)
        })
    }

    /// Reads one variable as `principal` sees `ctx`: the current version of the winning
    /// definition, or `version` of it. `None` if it does not exist in what the identity
    /// may see.
    ///
    /// A definition that is disabled or expired, and every broader definition of the name,
    /// is not found: the answer is the same as for a missing name (ADR 0024). That is decided
    /// from metadata and the verified lifecycle rows before any value is read or decrypted, so
    /// the request does the same work either way. The refusal is queued for the audit log (see
    /// [`Store::flush_withheld`]), never written during the request.
    ///
    /// # Errors
    ///
    /// [`AccessError::ContextDenied`] before anything is looked up, and the usual refusals.
    pub fn read_variable(
        &self,
        principal: &Principal,
        ctx: &Context,
        name: &VariableName,
        version: Option<u32>,
        peer: SocketAddr,
    ) -> Result<Option<Variable>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let (decision, snap, now) = self.authorize(conn, principal, ctx, peer)?;
            let gate = Gate {
                rows: &snap.data.lifecycle,
                now,
            };
            let mut hits = Vec::new();
            let found = resolve_in(
                mk,
                conn,
                &ctx.repository,
                ctx.environment.as_ref(),
                name,
                version,
                decision.include_global,
                Some(&gate),
                &mut hits,
            )?;
            self.queue_withheld(
                principal.identity,
                &identity_actor(&principal.name),
                ctx,
                &who_detail(principal, peer),
                &hits,
                now,
            );
            if let Some(v) = &found {
                let mut read = SecuredRead::new(ctx);
                if v.secured {
                    read.add(&v.name, v.scope, v.version);
                }
                Self::audit_secured(conn, principal, ctx, read, peer)?;
            }
            Ok(found)
        })
    }

    /// Reads every variable `principal` sees in `ctx` (only `names`, if not empty).
    /// Secured values are included only if `include_secured`; a secured winner that is
    /// left out hides the name, with no fallback. Withheld names are left out as missing ones
    /// are, also when asked for by name; see [`Store::read_variable`].
    ///
    /// # Errors
    ///
    /// As [`Store::read_variable`].
    pub fn read_variables(
        &self,
        principal: &Principal,
        ctx: &Context,
        include_secured: bool,
        names: &[VariableName],
        peer: SocketAddr,
    ) -> Result<Vec<Variable>, AccessError> {
        let mut found = Vec::new();
        // Never stopped: every value is collected.
        let _ = self.read_variables_each(principal, ctx, include_secured, names, peer, |v| {
            found.push(v);
            ControlFlow::Continue(())
        })?;
        Ok(found)
    }

    /// [`Store::read_variables`], handing each variable to `each` as it is read, in order of
    /// their names, so that they do not have to be held all at once.
    ///
    /// `each` runs while the store is locked: it must not call the store, wait or block.
    ///
    /// The `variable.read` entry is written after the last variable. What `each` was given may
    /// only leave the server if this returns `Ok(ControlFlow::Continue(()))`.
    ///
    /// If `each` returns [`ControlFlow::Break`] the list is refused: it is not called again, no
    /// further value is read, no `variable.read` entry is written, and this returns
    /// `Ok(ControlFlow::Break(()))`. Withheld names are noted as for a complete list.
    ///
    /// # Errors
    ///
    /// As [`Store::read_variable`].
    pub fn read_variables_each(
        &self,
        principal: &Principal,
        ctx: &Context,
        include_secured: bool,
        names: &[VariableName],
        peer: SocketAddr,
        mut each: impl FnMut(Variable) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let (decision, snap, now) = self.authorize(conn, principal, ctx, peer)?;
            let gate = Gate {
                rows: &snap.data.lifecycle,
                now,
            };
            let mut hits = Vec::new();
            let mut read = SecuredRead::new(ctx);
            let flow = resolve_each_in(
                mk,
                conn,
                &ctx.repository,
                ctx.environment.as_ref(),
                include_secured,
                names,
                decision.include_global,
                Some(&gate),
                &mut hits,
                &mut |v| {
                    if v.secured {
                        read.add(&v.name, v.scope, v.version);
                    }
                    each(v)
                },
            )?;
            self.queue_withheld(
                principal.identity,
                &identity_actor(&principal.name),
                ctx,
                &who_detail(principal, peer),
                &hits,
                now,
            );
            if flow.is_continue() {
                Self::audit_secured(conn, principal, ctx, read, peer)?;
            }
            Ok(flow)
        })
    }

    /// The names, scopes and versions of the variables `principal` sees in `ctx`. No
    /// values are read. Withheld names are left out, as missing ones are.
    ///
    /// # Errors
    ///
    /// As [`Store::read_variable`].
    pub fn read_variable_names(
        &self,
        principal: &Principal,
        ctx: &Context,
        peer: SocketAddr,
    ) -> Result<Vec<VariableInfo>, AccessError> {
        Ok(self
            .read_variable_names_with_expiry(principal, ctx, peer)?
            .into_iter()
            .map(|(info, _)| info)
            .collect())
    }

    /// [`Store::read_variable_names`], each with the expiry of the served definition, in Unix
    /// seconds, if it has one. Nothing is reported about withheld variables, and neither the
    /// switch nor the reminders are ever returned here (ADR 0024).
    ///
    /// # Errors
    ///
    /// As [`Store::read_variable`].
    pub fn read_variable_names_with_expiry(
        &self,
        principal: &Principal,
        ctx: &Context,
        peer: SocketAddr,
    ) -> Result<Vec<(VariableInfo, Option<i64>)>, AccessError> {
        let mut found = Vec::new();
        // Never stopped: every name is collected.
        let _ = self.read_variable_names_each(principal, ctx, peer, |info, expires_at| {
            found.push((info, expires_at));
            ControlFlow::Continue(())
        })?;
        Ok(found)
    }

    /// [`Store::read_variable_names_with_expiry`], handing each variable to `each` as it is
    /// read, in order of their names.
    ///
    /// `each` runs while the store is locked: it must not call the store, wait or block. If it
    /// returns [`ControlFlow::Break`] it is not called again and this returns
    /// `Ok(ControlFlow::Break(()))`.
    ///
    /// # Errors
    ///
    /// As [`Store::read_variable`].
    pub fn read_variable_names_each(
        &self,
        principal: &Principal,
        ctx: &Context,
        peer: SocketAddr,
        mut each: impl FnMut(VariableInfo, Option<i64>) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>, AccessError> {
        self.with_unsealed_as(|_, conn| {
            let (decision, snap, now) = self.authorize(conn, principal, ctx, peer)?;
            let gate = Gate {
                rows: &snap.data.lifecycle,
                now,
            };
            Ok(resolve_info_each_in(
                conn,
                &ctx.repository,
                ctx.environment.as_ref(),
                decision.include_global,
                Some(&gate),
                &mut each,
            )?)
        })
    }
}

fn revoke_identity_in(data: &mut AccessData, id: IdentityId, now: i64) {
    if let Some(identity) = data.identities.get_mut(&id) {
        identity.status = IdentityStatus::Revoked;
    }
    revoke_all_certs(data, id, now);
    data.tokens
        .retain(|_, t| t.identity_id != id || t.used_at.is_some());
}

#[cfg(test)]
mod reset_lifecycle_tests {
    #![allow(clippy::unwrap_used)]

    use rusqlite::Connection;

    use super::*;
    use crate::access::integrity::lifecycle_mac;

    /// The same key in many rows (a table whose index lets that through): the first is kept,
    /// the rest are removed and counted, and nothing grows with the number of copies.
    #[test]
    fn the_same_key_in_many_rows_is_kept_once_and_the_rest_removed() {
        let key = AccessKey::from_bytes_for_tests([0x11; 32]);
        let mut conn = Connection::open_in_memory().unwrap();
        // No primary key: the table takes the same key twice.
        conn.execute_batch(
            "CREATE TABLE variable_lifecycle (scope INTEGER, repository TEXT, environment TEXT, \
             name TEXT, enabled INTEGER, expires_at INTEGER, remind_mask INTEGER, \
             updated_at INTEGER, mac BLOB)",
        )
        .unwrap();
        let row = LifecycleRow {
            key: LifecycleKey {
                scope: 2,
                repository: "web".to_owned(),
                environment: String::new(),
                name: "DB".to_owned(),
            },
            enabled: true,
            expires_at: Some(100),
            remind_mask: 0,
            updated_at: 1,
        };
        let mac = lifecycle_mac(&key, &row).unwrap();
        for _ in 0..50 {
            conn.execute(
                "INSERT INTO variable_lifecycle VALUES (2, 'web', '', 'DB', 1, 100, 0, 1, ?1)",
                [mac.as_slice()],
            )
            .unwrap();
        }
        let tx = conn.transaction().unwrap();
        let out = reset_lifecycle(&tx, true, &key, None, true, 5).unwrap();
        assert_eq!(out.rows.len(), 1);
        assert_eq!(out.kept.len() + out.disabled.len(), 1);
        assert_eq!(out.removed_total, 49);
    }

    /// The same key twice with one row that passes and one that does not (a table whose index
    /// lets that through): the expiry and the reminders of the row that passes are kept,
    /// whichever of the two is read first.
    #[test]
    fn the_row_that_passes_gives_its_expiry_in_either_order() {
        let key = AccessKey::from_bytes_for_tests([0x11; 32]);
        let row = LifecycleRow {
            key: LifecycleKey {
                scope: 2,
                repository: "web".to_owned(),
                environment: String::new(),
                name: "DB".to_owned(),
            },
            enabled: false,
            expires_at: Some(100),
            remind_mask: 1,
            updated_at: 1,
        };
        let good = lifecycle_mac(&key, &row).unwrap();
        for good_first in [true, false] {
            let mut conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(
                "CREATE TABLE variable_lifecycle (scope INTEGER, repository TEXT, environment TEXT, \
                 name TEXT, enabled INTEGER, expires_at INTEGER, remind_mask INTEGER, \
                 updated_at INTEGER, mac BLOB);
                 CREATE TABLE repositories (id INTEGER PRIMARY KEY, slug TEXT);
                 CREATE TABLE environments (id INTEGER PRIMARY KEY, repository_id INTEGER, name TEXT);
                 CREATE TABLE variables (id INTEGER PRIMARY KEY, scope INTEGER, repository_id INTEGER, \
                 environment_id INTEGER, name TEXT);
                 INSERT INTO repositories VALUES (1, 'web');
                 INSERT INTO variables VALUES (1, 2, 1, NULL, 'DB');",
            )
            .unwrap();
            let insert = |conn: &Connection, mask: &[u8], expires: i64| {
                conn.execute(
                    "INSERT INTO variable_lifecycle VALUES (2, 'web', '', 'DB', 0, ?2, 1, 1, ?1)",
                    rusqlite::params![mask, expires],
                )
                .unwrap();
            };
            if good_first {
                insert(&conn, good.as_slice(), 100);
                insert(&conn, &[0; 32], 100);
            } else {
                // The row that does not pass has other cells, so that nothing but the order
                // differs between the two runs.
                conn.execute(
                    "INSERT INTO variable_lifecycle VALUES (2, 'web', '', 'DB', 0, NULL, 0, 1, zeroblob(32))",
                    [],
                )
                .unwrap();
                insert(&conn, good.as_slice(), 100);
            }
            let tx = conn.transaction().unwrap();
            let out = reset_lifecycle(&tx, true, &key, None, true, 5).unwrap();
            assert_eq!(out.rows.len(), 1, "good_first {good_first}");
            let only = out.rows.values().next().unwrap();
            assert!(!only.enabled, "good_first {good_first}");
            assert_eq!(only.expires_at, Some(100), "good_first {good_first}");
            assert_eq!(only.remind_mask, 1, "good_first {good_first}");
        }
    }
}
