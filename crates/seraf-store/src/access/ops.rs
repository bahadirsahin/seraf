//! The access operations on [`Store`]: administration, CA storage, the integrity
//! commands and everything the runner API does. See ADR 0019.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use seraf_core::{
    Context, EnvironmentName, IdentityId, IdentityKind, IdentityName, RepositorySlug, VariableName,
};
use subtle::ConstantTimeEq;

use super::ca::{CaInvariant, ca_certificate_fingerprint, check_ca_set};
use super::integrity::{AccessKey, Table, set_mac};
use super::policy::{Decision, decide};
use super::snapshot::{
    AccessData, AccessSnapshot, CaRow, CertRow, FINGERPRINT_BYTES, IdentityRow, IntegrityReport,
    ProtectedRow, RuleRow, TokenRow, TokenVerifier, hex, load, read_integrity, rewrite_all_macs,
    rule_key, write_diff, write_integrity,
};
use super::{
    AccessError, AccessState, AuthFailure, CaKey, CaRecord, CaState, CertificateState, DenyReason,
    GRACE_SECS, IdentityInfo, IdentityStatus, LAST_SEEN_SECS, NewCertificate,
    PERSONAL_LIFETIME_SECS, PresentedCertificate, Principal, PrincipalStatus,
    ProtectedEnvironmentInfo, RETENTION_SECS, ResetOutcome, Rule, RuleChange, RuleInfo, Standing,
    StoredTokenRecord, TokenKey, TokenRefusal, derive_token_key,
};
use seraf_auth::audit::Actor;

use crate::audit::{self, Acting, AuditOutcome, action};
use crate::crypto::{MasterKey, open_value, seal_value};
use crate::error::StoreError;
use crate::keystore::now as wall_clock;
use crate::store::Store;
use crate::variables::{Variable, VariableInfo, resolve_all_in, resolve_in, resolve_info_in};

mod ca_replace;

/// A throttled audit entry is written at most this often per identity and reason.
const THROTTLE_SECS: i64 = 60;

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
    let current = current_cert(data, row.id);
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

fn last_seen(conn: &Connection, id: IdentityId) -> Result<Option<i64>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT last_seen_at FROM identities WHERE id = ?1",
            [id.to_bytes().as_slice()],
            |r| r.get(0),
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
            AccessState::Failed(..) => Err(AccessError::AccessIntegrity),
            AccessState::Sealed => Err(AccessError::Sealed),
        }
    }

    /// The copy that was verified last, while the access data is in the failed state and
    /// this process held one.
    fn last_verified(&self) -> Option<Arc<AccessSnapshot>> {
        match &*self
            .access
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            AccessState::Failed(_, last) => last.clone(),
            _ => None,
        }
    }

    fn set_state(&self, state: AccessState) {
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
        let snap = self.ready()?;
        let key = AccessKey::derive(mk)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expected = (snap.generation != 0).then_some((snap.generation, snap.set_mac));
        if read_integrity(&tx)? != expected {
            drop(tx);
            self.fail_from_database(conn, &key, &snap);
            return Err(AccessError::AccessIntegrity);
        }
        let mut data = snap.data.clone();
        let done = match build(&mut data)?.into() {
            Step::Change(done) => done,
            Step::Nothing(value) => return Ok(value),
        };
        prune(&mut data, now);
        let generation = snap.generation + 1;
        let set = set_mac(&key, generation, &data.macs(&key)?)?;
        write_diff(&tx, &snap.data, &data, &key)?;
        write_integrity(&tx, generation, &set, now)?;
        audit::record_as(
            &tx,
            &done.actor,
            done.action,
            done.outcome,
            &format!("{}; generation {generation}{}", done.detail, done.suffix),
        )?;
        tx.commit()?;
        self.set_state(AccessState::Ready(Arc::new(AccessSnapshot {
            data,
            generation,
            set_mac: set,
        })));
        tracing::info!("access data changed, generation {generation}");
        Ok(done.value)
    }

    /// Re-reads the database after the integrity row no longer matched the copy in
    /// memory, and stops using the access data.
    pub(super) fn fail_from_database(
        &self,
        conn: &Connection,
        key: &AccessKey,
        snap: &Arc<AccessSnapshot>,
    ) {
        let report = match load(conn, key) {
            Ok(mut loaded) => {
                loaded.report.differences_from_memory = Some(loaded.data.differences(&snap.data));
                if loaded.report.is_ok() {
                    // The rows verify, but not the ones the copy in memory holds.
                    loaded.report.set_mac_ok = false;
                }
                loaded.report
            }
            Err(_) => IntegrityReport::unreadable(),
        };
        tracing::error!(
            "access data changed behind the server's back (set MAC {}): the runner API refuses every call; run `serafd access verify`",
            if report.set_mac_ok {
                "matches"
            } else {
                "does not match"
            }
        );
        self.set_state(AccessState::Failed(report, Some(Arc::clone(snap))));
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
                    }),
                    Err(value) => Step::Nothing(value),
                })
            })
        })
    }

    // ---- CA and keys ----

    /// Stores a CA: the certificate in plain text, the key as an encrypted value bound
    /// to the CA's number.
    ///
    /// # Errors
    ///
    /// [`AccessError::CaExists`] if the number is taken or another CA is active, and the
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
                // A retired CA holds no key, and only the rollover makes one. The first
                // CA of a set is active, and there is at most one next CA.
                match record.state {
                    CaState::Retired => {
                        return Err(AccessError::CaInvariant(CaInvariant::KeyState));
                    }
                    CaState::Next if data.cas.values().any(|c| c.state == CaState::Retired) => {
                        return Err(AccessError::CaInvariant(CaInvariant::RetiredExists));
                    }
                    CaState::Next if data.cas.values().any(|c| c.state == CaState::Next) => {
                        return Err(AccessError::CaInvariant(CaInvariant::SecondNext));
                    }
                    CaState::Next if !data.cas.values().any(|c| c.state == CaState::Active) => {
                        return Err(AccessError::CaInvariant(CaInvariant::NoActive));
                    }
                    _ => {}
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

    /// Re-reads the database and checks every row MAC and the set MAC.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] unless unsealed, or a database error.
    pub fn verify_access(&self) -> Result<IntegrityReport, StoreError> {
        self.with_unsealed(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            let mut loaded = load(conn, &key)?;
            if let AccessState::Ready(s) = &*self
                .access
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                loaded.report.differences_from_memory = Some(loaded.data.differences(&s.data));
            }
            Ok(loaded.report)
        })
    }

    fn memory_generation(&self) -> u64 {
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
            let key = AccessKey::derive(mk)?;
            let now = wall_clock();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !matches!(
                &*self
                    .access
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                AccessState::Failed(..)
            ) {
                return Err(AccessError::NothingToAccept);
            }
            let loaded = load(&tx, &key)?;
            let current = loaded.report.generation.unwrap_or(0);
            if current != reviewed_generation {
                return Err(AccessError::GenerationMismatch { current });
            }
            let actual = &loaded.report.fingerprint_mac[..FINGERPRINT_BYTES];
            if !bool::from(actual.ct_eq(reviewed_fingerprint.as_slice())) {
                return Err(AccessError::FingerprintMismatch);
            }
            if loaded.has_unreadable_rows {
                return Err(AccessError::Store(StoreError::Integrity));
            }
            // CA rows are never accepted: a failed row, or one that differs from the last
            // verified set, goes through `access reset` or `ca replace` (ADR 0023).
            let ca_row_failed = loaded
                .report
                .failed_rows
                .iter()
                .any(|(t, _)| *t == Table::CertificateAuthorities);
            if ca_row_failed {
                return Err(AccessError::CaRowsFailed);
            }
            // While this process holds the copy that was verified last, any CA row that was
            // added, removed or changed since (even with a valid MAC) is refused.
            if self
                .last_verified()
                .is_some_and(|last| last.data.cas != loaded.data.cas)
            {
                return Err(AccessError::CaRowsChanged);
            }
            check_ca_set(&loaded.data.cas).map_err(AccessError::CaSetDamaged)?;
            let generation = current.max(self.memory_generation()) + 1;
            let set = set_mac(&key, generation, &loaded.data.macs(&key)?)?;
            rewrite_all_macs(&tx, &loaded.data, &key)?;
            write_integrity(&tx, generation, &set, now)?;
            audit::record_as(
                &tx,
                &actor,
                action::ACCESS_ACCEPT,
                AuditOutcome::Success,
                &format!(
                    "accepted the data of generation {reviewed_generation} with fingerprint {}; generation {generation}{suffix}",
                    loaded.report.fingerprint()
                ),
            )?;
            tx.commit()?;
            self.set_state(AccessState::Ready(Arc::new(AccessSnapshot {
                data: loaded.data,
                generation,
                set_mac: set,
            })));
            tracing::info!("access data changed, generation {generation}");
            Ok(generation)
        })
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

    /// Deletes all identities, rules, protections, and certificate and token records.
    /// The variables are kept, and so are the CAs whose row check passed (with new
    /// MACs); a CA that failed its check is deleted, and the outcome says to create a
    /// new one.
    ///
    /// # Errors
    ///
    /// The usual refusals while sealed, or a database error.
    pub fn reset_access_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
    ) -> Result<ResetOutcome, AccessError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            let now = wall_clock();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let loaded = load(&tx, &key)?;
            let current = loaded.report.generation.unwrap_or(0);
            let generation = current.max(self.memory_generation()) + 1;
            for table in [
                Table::EnrollmentTokens,
                Table::Certificates,
                Table::AccessRules,
                Table::ProtectedEnvironments,
                Table::Identities,
            ] {
                tx.execute(&format!("DELETE FROM {}", table.name()), [])?;
            }
            let mut failed_cas: HashSet<String> = loaded
                .report
                .failed_rows
                .iter()
                .filter(|(t, _)| *t == Table::CertificateAuthorities)
                .map(|(_, k)| k.clone())
                .collect();
            // CA rows that differ from the last verified copy are dropped like failed ones.
            if let Some(last) = self.last_verified() {
                for (id, row) in &loaded.data.cas {
                    if last.data.cas.get(id) != Some(row) {
                        failed_cas.insert(format!("ca {id}"));
                    }
                }
            }
            let (mut kept, mut dropped): (BTreeMap<u32, CaRow>, BTreeMap<u32, CaRow>) = loaded
                .data
                .cas
                .into_iter()
                .partition(|(id, _)| !failed_cas.contains(&format!("ca {id}")));
            // What is left must still be a valid CA set (for example, not a next CA without
            // an active one); otherwise drop every CA, and `serafd ca init` starts over.
            if check_ca_set(&kept).is_err() {
                dropped.append(&mut kept);
            }
            // Rows that could not be read into a typed row are not in `loaded.data`.
            let stored: Vec<i64> = {
                let mut stmt = tx.prepare("SELECT ca_id FROM certificate_authorities")?;
                let ids = stmt.query_map([], |r| r.get(0))?;
                ids.collect::<Result<_, _>>()?
            };
            let mut dropped_cas: Vec<u32> = dropped.keys().copied().collect();
            for id in stored {
                if !u32::try_from(id).is_ok_and(|id| kept.contains_key(&id)) {
                    tx.execute("DELETE FROM certificate_authorities WHERE ca_id = ?1", [id])?;
                    if let Ok(id) = u32::try_from(id)
                        && !dropped_cas.contains(&id)
                    {
                        dropped_cas.push(id);
                    }
                }
            }
            dropped_cas.sort_unstable();
            let data = AccessData {
                cas: kept,
                ..AccessData::default()
            };
            rewrite_all_macs(&tx, &data, &key)?;
            let set = set_mac(&key, generation, &data.macs(&key)?)?;
            write_integrity(&tx, generation, &set, now)?;
            audit::record_as(
                &tx,
                &actor,
                action::ACCESS_RESET,
                AuditOutcome::Success,
                &format!(
                    "deleted all identities, rules, protections, certificates and tokens, and {} CA(s) that failed their check; generation {generation}{suffix}",
                    dropped_cas.len()
                ),
            )?;
            tx.commit()?;
            self.set_state(AccessState::Ready(Arc::new(AccessSnapshot {
                data,
                generation,
                set_mac: set,
            })));
            tracing::info!("access data changed, generation {generation}");
            let outcome = ResetOutcome {
                generation,
                dropped_cas,
            };
            if let Some(notice) = outcome.notice() {
                tracing::warn!("{notice}");
            }
            Ok(outcome)
        })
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

    /// The access data to show an operator: the verified copy, or after a failed check
    /// the rows as they are in the database with the keys of those that failed.
    fn data_for_review(
        &self,
        mk: &MasterKey,
        conn: &Connection,
    ) -> Result<(AccessData, HashSet<(Table, String)>), AccessError> {
        match self.ready() {
            Ok(snap) => Ok((snap.data.clone(), HashSet::new())),
            Err(AccessError::AccessIntegrity) => {
                let loaded = load(conn, &AccessKey::derive(mk)?)?;
                let bad = loaded.report.failed_rows.into_iter().collect();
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
            let seen: HashMap<[u8; 16], Option<i64>> = {
                let mut stmt = conn.prepare("SELECT id, last_seen_at FROM identities")?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<i64>>(1)?))
                })?;
                let mut map = HashMap::new();
                for row in rows {
                    let (id, at) = row?;
                    if let Ok(id) = <[u8; 16]>::try_from(id.as_slice()) {
                        map.insert(id, at);
                    }
                }
                map
            };
            let (data, bad) = self.data_for_review(mk, conn)?;
            let mut out: Vec<IdentityInfo> = data
                .identities
                .values()
                .map(|row| {
                    let at = seen.get(&row.id.to_bytes()).copied().flatten();
                    to_info(
                        &data,
                        row,
                        at,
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
            data.tokens.retain(|_, t| t.identity_id != id);
            data.certs.retain(|_, c| c.identity_id != id);
            data.rules.retain(|k, _| k.0 != id);
            data.identities.remove(&id);
            Ok(Ok((
                (),
                action::IDENTITY_DELETE,
                format!("identity {name}"),
            )))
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
                        )),
                    })
                })
                .collect();
            out.sort_by(|a, b| (&a.identity, &a.rule).cmp(&(&b.identity, &b.rule)));
            Ok(out)
        })
    }

    /// Marks an environment as protected or not, by name: it need not exist yet.
    /// Returns whether anything changed.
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
        self.container_change(actor, |data, now| {
            let key = (repository.to_string(), environment.to_string());
            if data.protected.contains_key(&key) == protected {
                return Ok(Err(false));
            }
            if protected {
                data.protected.insert(
                    key.clone(),
                    ProtectedRow {
                        repository: key.0,
                        environment: key.1,
                        created_at: now,
                    },
                );
            } else {
                data.protected.remove(&key);
            }
            let act = if protected {
                action::ENVIRONMENT_PROTECT
            } else {
                action::ENVIRONMENT_UNPROTECT
            };
            Ok(Ok((true, act, format!("{repository}/{environment}"))))
        })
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
        let actor: Acting<'_> = actor.into();
        let created_by = actor.actor_text();
        self.container_change(actor, |data, _| {
            let identity = find_identity(data, name)?.clone();
            if expected.is_some_and(|e| e != identity.id) {
                return Err(AccessError::NoSuchIdentity);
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
            let record = snap.data.certs.get(&cert.serial).ok_or_else(|| unknown(false))?;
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
                        detail: peer_detail(peer, Some(&cert.serial)),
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
                serial: cert.serial,
                standing,
            })
        })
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
        let unknown = AccessError::Unauthenticated(AuthFailure::UnknownCertificate {
            recorded_mismatch: false,
        });
        let cert = snap.data.certs.get(&principal.serial).ok_or(unknown)?;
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
        self.with_unsealed_as(|_, _| {
            let snap = self.ready()?;
            let (_, identity, _) = Self::recheck(&snap, principal, now)?;
            if identity.kind == IdentityKind::Runner {
                return Ok(None);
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
                &peer_detail(peer, Some(&principal.serial)),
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
                    detail: peer_detail(peer, Some(&principal.serial)),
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
        self.with_unsealed_as(|_, _| {
            let snap = self.ready()?;
            let (cert, identity, _) = Self::recheck(&snap, principal, wall_clock())?;
            let mut rules = rules_of(&snap.data, identity.id);
            rules.sort();
            Ok(PrincipalStatus {
                name: identity.name.clone(),
                id: identity.id,
                kind: identity.kind,
                status: identity.status,
                enrolled_at: identity.enrolled_at,
                expires_at: identity.expires_at,
                serial: cert.serial,
                certificate_state: cert.state,
                certificate_not_after: cert.not_after,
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
    ) -> Result<Decision, AccessError> {
        let snap = self.ready()?;
        let now = wall_clock();
        // Closes the gap between authenticating and reading. It comes first, so that a
        // principal that is no longer accepted learns nothing about the rules.
        Self::recheck(&snap, principal, now)?;
        let rules = rules_of(&snap.data, principal.identity);
        let protected = |repo: &RepositorySlug, env: &EnvironmentName| {
            snap.data.is_protected(repo.as_str(), env.as_str())
        };
        match decide(principal.kind, &rules, ctx, &protected) {
            Err(reason) => {
                self.note_denied(conn, principal, ctx, reason, now, peer);
                Err(AccessError::ContextDenied(reason))
            }
            Ok(decision) => Ok(decision),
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
                    peer_detail(peer, Some(&principal.serial))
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
        values: &[&Variable],
        peer: SocketAddr,
    ) -> Result<(), AccessError> {
        let secured: Vec<String> = values
            .iter()
            .filter(|v| v.secured)
            .map(|v| format!("{} ({:?}, version {})", v.name, v.scope, v.version))
            .collect();
        if secured.is_empty() {
            return Ok(());
        }
        audit::record_as(
            conn,
            &identity_actor(&principal.name),
            action::VARIABLE_READ,
            AuditOutcome::Success,
            &format!(
                "{ctx}; {}; {}",
                secured.join(", "),
                peer_detail(peer, Some(&principal.serial))
            ),
        )
        .map_err(|e| {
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
            let decision = self.authorize(conn, principal, ctx, peer)?;
            let found = resolve_in(
                mk,
                conn,
                &ctx.repository,
                ctx.environment.as_ref(),
                name,
                version,
                decision.include_global,
            )?;
            if let Some(v) = &found {
                Self::audit_secured(conn, principal, ctx, &[v], peer)?;
            }
            Ok(found)
        })
    }

    /// Reads every variable `principal` sees in `ctx` (only `names`, if not empty).
    /// Secured values are included only if `include_secured`; a secured winner that is
    /// left out hides the name, with no fallback.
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
        self.with_unsealed_as(|mk, conn| {
            let decision = self.authorize(conn, principal, ctx, peer)?;
            let found = resolve_all_in(
                mk,
                conn,
                &ctx.repository,
                ctx.environment.as_ref(),
                include_secured,
                names,
                decision.include_global,
            )?;
            let refs: Vec<&Variable> = found.iter().collect();
            Self::audit_secured(conn, principal, ctx, &refs, peer)?;
            Ok(found)
        })
    }

    /// The names, scopes and versions of the variables `principal` sees in `ctx`. No
    /// values are read.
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
        self.with_unsealed_as(|_, conn| {
            let decision = self.authorize(conn, principal, ctx, peer)?;
            Ok(resolve_info_in(
                conn,
                &ctx.repository,
                ctx.environment.as_ref(),
                decision.include_global,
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
