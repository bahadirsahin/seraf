//! Job tokens at the store (ADR 0027): finding the issuer of a verified token, signing a
//! principal in, and checking it again at every read.
//!
//! **One decision.** Sign-in and every later read call `decide_token` against the verified copy
//! in memory. A read compares the identity, the policy and the context with those of sign-in, so
//! a policy that was removed or replaced, an environment that was just protected, an issuer that
//! was switched off or changed, an identity that was revoked: each refuses at the next read.
//!
//! **What the caller learns.** One error, [`AccessError::TokenRefused`], whose text names no
//! repository, environment, policy or identity. The exact reason goes to the log and, once a
//! minute per issuer and reason, to the audit log as `oidc.denied`. No counter ever refuses a
//! token: the limit only bounds what is written.
//!
//! **What is written for a good token.** `identities.last_seen_at`, with the same statement as for
//! a certificate (so a database error there is an error for the request, as it is for a
//! certificate), and the name a token gave the repository (`oidc_repositories.seen_name`, outside
//! the MAC, never matched on): that write can fail and is only logged, it never refuses a
//! request.
//!
//! **One issuer value.** The [`TokenIssuer`] that verifies a token must be the one that signs it
//! in: never look the issuer up a second time between the two, or a change in between would
//! verify against one row and decide against another.

use std::net::SocketAddr;
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension};
use seraf_oidc::VerifiedToken;

use super::{
    AccessError, AccessSnapshot, Credential, IdentityRow, LAST_SEEN_SECS, Principal, Store,
    StoreError, action, audit, identity_actor,
};
use crate::access::oidc::decide::{decide_token, preset_usable, short};
use crate::access::oidc::token_auth::{self, TokenCredential, cut_on_boundary, token_detail};
use crate::access::oidc::{IssuerRow, JobTokenRefusal, RepositoryRow, TokenIssuer};
use crate::audit::AuditOutcome;

/// The seen name of a repository is written at most this often, unless it changed.
const SEEN_NAME_SECS: i64 = 3600;
/// The longest seen name, in bytes: the limit of its column.
const SEEN_NAME_BYTES: usize = 1024;
/// What the throttle knows about one issuer and one key: when the last entry was written, how
/// many were left out since, and whether the log said so already for this stretch.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct OidcMark {
    last: i64,
    left_out: u32,
    warned: bool,
    /// The log said already that a count could not be written. A write that works clears it, and
    /// so does a new entry written for the mark (the gate starts the mark afresh): so at most about
    /// one such warning a minute per mark.
    write_warned: bool,
    seen: bool,
    kind: MarkKind,
}

impl OidcMark {
    /// Adds a count that could not be written back to what was counted meanwhile. It saturates.
    fn put_back(&mut self, count: u32) {
        self.left_out = self.left_out.saturating_add(count);
    }

    /// A mark with this count, for tests.
    #[cfg(test)]
    pub(crate) fn counting_for_tests(left_out: u32) -> Self {
        Self {
            left_out,
            ..Self::default()
        }
    }

    /// Calls [`OidcMark::put_back`], for tests.
    #[cfg(test)]
    pub(crate) fn put_back_for_tests(&mut self, count: u32) -> u32 {
        self.put_back(count);
        self.left_out
    }
}

/// Which entries a mark is for: the id in the key is an issuer for the first two and an identity
/// for the last.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum MarkKind {
    /// `oidc.denied`.
    #[default]
    Denied,
    /// `oidc.rename-seen`.
    Rename,
    /// `access.denied` of a token principal.
    AccessDenied,
}

/// What the throttle decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// Write the entry; `left_out` were left out since the entry before.
    Write { left_out: u32 },
    /// Leave it out; `first` is true for the first one since the last written entry, which
    /// writes one log line.
    Skip { first: bool },
}

/// The throttle key of the rename entry: written at most once a minute per issuer. A fixed
/// text: nothing from a token is ever a key.
const RENAME_KEY: &str = "oidc-rename-seen";
/// The end of an entry that follows some that the throttle left out: empty for none.
pub(super) fn left_out_text(count: u32, one: &str, many: &str) -> String {
    match count {
        0 => String::new(),
        1 => format!("; 1 more {one} left out since the entry before"),
        n => format!("; {n} more {many} left out since the entry before"),
    }
}

/// What the log says when a count of left-out entries could not be written to the audit log.
fn write_failed_text(kind: MarkKind, count: u32, name: &str, key: &str, error: &str) -> String {
    let (one, many, whose, reason) = match kind {
        MarkKind::Denied => ("refusal", "refusals", "issuer", true),
        MarkKind::Rename => ("name change", "name changes", "issuer", false),
        MarkKind::AccessDenied => ("refusal", "refusals", "job identity", true),
    };
    let (noun, verb) = if count == 1 {
        (one, "was")
    } else {
        (many, "were")
    };
    let reason = if reason {
        format!(" (reason {key})")
    } else {
        String::new()
    };
    format!(
        "could not write to the audit log that {count} more {noun} of {whose} {name} {verb} left out{reason}: {error}"
    )
}

impl Store {
    /// The throttle of the job-token entries: at most one entry a minute per issuer and key.
    /// What it leaves out is counted (saturating) and handed to the next entry that is written.
    /// A clock that went back writes at once, as the throttle of certificates does.
    pub(crate) fn oidc_gate(
        &self,
        issuer: seraf_core::IdentityId,
        key: &'static str,
        kind: MarkKind,
        now: i64,
    ) -> Gate {
        let mut map = self
            .oidc_throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mark = map.entry((issuer, key)).or_default();
        mark.kind = kind;
        if mark.seen && now >= mark.last && now - mark.last < super::THROTTLE_SECS {
            mark.left_out = mark.left_out.saturating_add(1);
            let first = !mark.warned;
            mark.warned = true;
            return Gate::Skip { first };
        }
        let left_out = mark.left_out;
        *mark = OidcMark {
            last: now,
            left_out: 0,
            warned: false,
            write_warned: false,
            seen: true,
            kind,
        };
        Gate::Write { left_out }
    }

    /// What the throttle counts as left out, for each mark with a count, for tests.
    #[cfg(test)]
    pub(crate) fn left_out_for_tests(&self) -> Vec<u32> {
        let map = self
            .oidc_throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut counts: Vec<u32> = map
            .values()
            .map(|m| m.left_out)
            .filter(|n| *n > 0)
            .collect();
        counts.sort_unstable();
        counts
    }

    /// Makes the minute of every mark `secs` older, for tests of the scheduler's flush.
    #[cfg(test)]
    pub(crate) fn age_marks_for_tests(&self, secs: i64) {
        let mut map = self
            .oidc_throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for m in map.values_mut() {
            m.last -= secs;
        }
    }

    /// Sets what the throttle counts as left out, for the test of the saturation.
    #[cfg(test)]
    pub(crate) fn set_left_out_for_tests(
        &self,
        issuer: seraf_core::IdentityId,
        key: &'static str,
        count: u32,
    ) {
        let mut map = self
            .oidc_throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.entry((issuer, key)).or_default().left_out = count;
    }

    /// The refusal of a context for a token principal: the log line and the `access.denied` entry
    /// are throttled together, once a minute per identity and reason, and what was left out is
    /// counted and said by the next entry.
    pub(super) fn note_token_denied(
        &self,
        conn: &Connection,
        principal: &Principal,
        ctx: &seraf_core::Context,
        reason: super::DenyReason,
        now: i64,
        peer: SocketAddr,
    ) {
        let left_out = match self.oidc_gate(
            principal.identity,
            reason.key(),
            MarkKind::AccessDenied,
            now,
        ) {
            Gate::Write { left_out } => left_out,
            Gate::Skip { first } => {
                if first {
                    tracing::warn!(
                        "refused requests of job identity {} for the same reason are coming faster than one a minute: some are left out of the audit log and this log",
                        principal.name
                    );
                }
                return;
            }
        };
        let advice = if reason == super::DenyReason::NotTheTokensContext {
            "the job must read the context of its own token: remove --repo, --env, SERAF_REPO and SERAF_ENV in the job, or correct them".to_owned()
        } else {
            format!(
                "if this access is intended, add a rule with `serafd rule add {} ...`",
                principal.name
            )
        };
        tracing::warn!(
            "denied: identity {} asked for {ctx} ({}) {}: {advice}{}",
            principal.name,
            reason.as_str(),
            super::who_detail(principal, peer),
            left_out_text(left_out, "refusal", "refusals"),
        );
        let detail = format!(
            "{ctx}; {}; {}{}",
            reason.as_str(),
            super::who_detail(principal, peer),
            left_out_text(left_out, "refusal", "refusals")
        );
        self.record_counted(
            conn,
            (principal.identity, reason.key(), MarkKind::AccessDenied),
            &principal.name,
            left_out,
            (
                &identity_actor(&principal.name),
                action::ACCESS_DENIED,
                AuditOutcome::Denied,
                &detail,
            ),
        );
    }

    /// Writes an entry that carries a count of left-out ones (`left_out`, taken from the mark by
    /// the gate). If the write fails, the count is put back on the mark and the log says so (the
    /// texts of the flush), once for the mark until a write works. The request is not changed.
    fn record_counted(
        &self,
        conn: &Connection,
        mark: (seraf_core::IdentityId, &'static str, MarkKind),
        name: impl std::fmt::Display,
        left_out: u32,
        entry: (&str, &str, AuditOutcome, &str),
    ) {
        let (actor, action, outcome, detail) = entry;
        let written = audit::record_as(conn, actor, action, outcome, detail);
        let mut map = self
            .oidc_throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (id, key, kind) = mark;
        match written {
            Ok(()) => {
                if let Some(m) = map.get_mut(&(id, key)) {
                    m.write_warned = false;
                }
            }
            Err(e) if left_out > 0 => {
                let mut say = true;
                if let Some(m) = map.get_mut(&(id, key)) {
                    m.put_back(left_out);
                    say = !m.write_warned;
                    m.write_warned = true;
                }
                drop(map);
                if say {
                    tracing::warn!(
                        "{}",
                        write_failed_text(kind, left_out, &name.to_string(), key, &e.to_string())
                    );
                }
            }
            Err(_) => {}
        }
    }

    /// The refusal of a call that a token may not make (everything but reads): noted as any
    /// refused token is, throttled, and returned. `None` for a certificate.
    pub(super) fn refuse_write(
        &self,
        conn: &Connection,
        principal: &Principal,
        now: i64,
        peer: Option<SocketAddr>,
    ) -> Option<AccessError> {
        let Credential::Token(credential) = &principal.credential else {
            return None;
        };
        let refusal = JobTokenRefusal::ReadOnly;
        self.note_token_refusal(
            conn,
            &credential.issuer,
            &credential.token,
            &refusal,
            now,
            peer,
        );
        Some(AccessError::TokenRefused(refusal))
    }

    /// Notes a token that was refused before the store decided anything (its form, its
    /// signature, its audience, its time claims, or no keys to check it with) for a **known**
    /// issuer: the log line and the `oidc.denied` entry, at most once a minute per issuer and
    /// `key`, with what was left out counted, exactly as [`Store::note_token_refusal`] does.
    ///
    /// `key` is a fixed word (`TokenError::code` or one of the caller's own): nothing from the
    /// token is ever a key. Of an unverified token only `fingerprint` is written, the short hash
    /// that [`seraf_oidc::UnverifiedToken::fingerprint`] gives; no claim, no `kid` and no text of
    /// the token. Best effort: a sealed store writes nothing.
    pub fn note_unverified_token_refusal(
        &self,
        issuer: &TokenIssuer,
        key: &'static str,
        fingerprint: Option<&str>,
        now: i64,
        peer: SocketAddr,
    ) {
        let row = issuer.row();
        let _ = self.with_unsealed_as::<(), StoreError>(|_, conn| {
            let left_out = match self.oidc_gate(row.id, key, MarkKind::Denied, now) {
                Gate::Write { left_out } => left_out,
                Gate::Skip { first } => {
                    if first {
                        tracing::warn!(
                            "job token refusals of issuer {} for the same reason are coming faster than one a minute: some are left out of the audit log and this log",
                            row.name
                        );
                    }
                    return Ok(());
                }
            };
            let token = fingerprint.map_or_else(String::new, |f| format!("; token {f}"));
            let more = left_out_text(left_out, "refusal", "refusals");
            let detail = format!("{key}; issuer {}; peer {peer}{token}{more}", row.name);
            tracing::warn!(
                "job token refused before the policy check: {detail}: if this job should have access, check the issuer's audience and keys with `serafd oidc issuer ls`"
            );
            self.record_counted(
                conn,
                (row.id, key, MarkKind::Denied),
                &row.name,
                left_out,
                (
                    "anonymous",
                    action::OIDC_DENIED,
                    AuditOutcome::Denied,
                    &detail,
                ),
            );
            Ok(())
        });
    }

    /// The refusal of a call that a token may not make, made by the caller's layer before any
    /// handler runs: noted as the store notes it (throttled, once a minute per issuer) and
    /// returned as [`AccessError::TokenRefused`] with [`JobTokenRefusal::ReadOnly`]. Only for a
    /// token principal; for a certificate it only returns the same error.
    pub fn refuse_token_call(
        &self,
        principal: &Principal,
        now: i64,
        peer: SocketAddr,
    ) -> AccessError {
        let _ = self.with_unsealed_as::<(), StoreError>(|_, conn| {
            let _ = self.refuse_write(conn, principal, now, Some(peer));
            Ok(())
        });
        AccessError::TokenRefused(JobTokenRefusal::ReadOnly)
    }

    /// Writes the entry `oidc.keys.refresh` for a refresh of an issuer's signing keys that
    /// failed. `code` is the fixed word of the failure. Nothing is written for an issuer that is
    /// gone, and the store being sealed or its access data failed is the error: the caller
    /// drops the entry.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] or [`AccessError::AccessIntegrity`] before anything is written.
    pub fn note_oidc_keys_refresh_failed(
        &self,
        issuer_id: [u8; 16],
        code: &str,
    ) -> Result<(), AccessError> {
        self.with_unsealed_as(|_, conn| {
            let snap = self.ready()?;
            let Some(row) = snap
                .data
                .issuers
                .values()
                .find(|i| i.id.to_bytes() == issuer_id)
            else {
                return Ok(());
            };
            audit::record_as(
                conn,
                "serafd",
                action::OIDC_KEYS_REFRESH,
                AuditOutcome::Error,
                &format!(
                    "issuer {}; refresh of the signing keys failed: {code}",
                    row.name
                ),
            )?;
            Ok(())
        })
    }

    /// The issuers whose tokens may be checked now, from the verified copy only: enabled, with a
    /// preset this version knows or none. Their ids, urls and key sources are what the key
    /// cache is configured with.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] or [`AccessError::AccessIntegrity`]: then no issuer is usable, and
    /// the caller must forget its keys.
    pub fn oidc_issuers_in_use(&self) -> Result<Vec<IssuerRow>, AccessError> {
        // The verified copy only, and no connection: this runs on every control request and
        // from the layer, which must not wait for a long database operation.
        let snap = self.ready()?;
        let mut rows: Vec<IssuerRow> = snap
            .data
            .issuers
            .values()
            .filter(|i| i.enabled && preset_usable(i.preset.as_ref()))
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(rows)
    }

    /// Writes what the throttle left out and no later entry has said yet, as entries of their own:
    /// the ones whose minute is over (`force` false: the scheduler), or all (`force` true: seal and
    /// shutdown). Each count is taken out of the map first (so none is written twice) and written
    /// outside the map's lock.
    ///
    /// A failed write never stops the caller and is never silent: it is logged. The scheduler's
    /// flush puts the count back on its mark, so that the next flush tries again, and logs it once
    /// per mark until a write works. At seal and shutdown there is no next flush: the count is only
    /// logged.
    pub(crate) fn flush_oidc_counts(&self, force: bool) {
        let now = crate::keystore::now();
        let due: Vec<(seraf_core::IdentityId, &'static str, MarkKind, u32)> = {
            let mut map = self
                .oidc_throttle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.iter_mut()
                .filter(|(_, m)| {
                    m.left_out > 0
                        && (force || now < m.last || now - m.last >= super::THROTTLE_SECS)
                })
                .map(|((id, key), m)| {
                    let count = m.left_out;
                    m.left_out = 0;
                    m.warned = false;
                    (*id, *key, m.kind, count)
                })
                .collect()
        };
        if due.is_empty() {
            return;
        }
        let snap = self.ready().ok();
        let names = |id: seraf_core::IdentityId, kind: MarkKind| -> String {
            let found = snap.as_ref().and_then(|s| match kind {
                MarkKind::AccessDenied => s.data.identities.get(&id).map(|i| i.name.to_string()),
                _ => s.data.issuers.get(&id).map(|i| i.name.to_string()),
            });
            found.unwrap_or_else(|| id.to_string())
        };
        // (id, key, kind, count, name, error text) of each write that failed.
        let mut failed: Vec<(
            seraf_core::IdentityId,
            &'static str,
            MarkKind,
            u32,
            String,
            String,
        )> = Vec::new();
        let mut written: Vec<(seraf_core::IdentityId, &'static str)> = Vec::new();
        self.with_conn_raw(|conn| {
            for (id, key, kind, count) in due {
                let name = names(id, kind);
                let (action, outcome, detail) = match kind {
                    MarkKind::Denied => (
                        action::OIDC_DENIED,
                        AuditOutcome::Denied,
                        format!(
                            "issuer {name}{}; reason {key}",
                            left_out_text(count, "refusal", "refusals")
                        ),
                    ),
                    MarkKind::Rename => (
                        action::OIDC_RENAME_SEEN,
                        AuditOutcome::Success,
                        format!(
                            "issuer {name}{}",
                            left_out_text(count, "name change", "name changes")
                        ),
                    ),
                    MarkKind::AccessDenied => (
                        action::ACCESS_DENIED,
                        AuditOutcome::Denied,
                        format!(
                            "job identity {name}{}; reason {key}",
                            left_out_text(count, "refusal", "refusals")
                        ),
                    ),
                };
                match audit::record_as(conn, "serafd", action, outcome, &detail) {
                    Ok(()) => written.push((id, key)),
                    Err(e) => failed.push((id, key, kind, count, name, e.to_string())),
                }
            }
        });
        if failed.is_empty() && written.is_empty() {
            return;
        }
        let mut map = self
            .oidc_throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for key in written {
            if let Some(m) = map.get_mut(&key) {
                m.write_warned = false;
            }
        }
        for (id, key, kind, count, name, error) in failed {
            let mut say = true;
            if !force {
                // Put the count back, for the next flush (counted again if more came meanwhile).
                if let Some(m) = map.get_mut(&(id, key)) {
                    m.put_back(count);
                    say = !m.write_warned;
                    m.write_warned = true;
                }
            }
            if say {
                tracing::warn!("{}", write_failed_text(kind, count, &name, key, &error));
            }
        }
    }

    /// The issuer that a verified token must be checked against: from the verified copy only,
    /// found by the exact url (`iss`), only if it is switched on and its preset is known or
    /// absent. `None` for any other issuer: nothing is fetched for it.
    ///
    /// The rules are built from the row with the constructors of `seraf-oidc`, so that its
    /// limits hold.
    ///
    /// Call this once per token: the value it gives must verify the token and then sign it in
    /// ([`Store::authenticate_token`]); never look the issuer up a second time in between.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] and [`AccessError::AccessIntegrity`], before anything is looked
    /// up; [`crate::OidcError::Rules`] if the row does not build (it lets no token in).
    pub fn oidc_issuer_for(&self, iss: &str) -> Result<Option<TokenIssuer>, AccessError> {
        self.with_unsealed_as(|_, _| {
            let snap = self.ready()?;
            token_auth::find_issuer(&snap.data, iss)
        })
    }

    /// Signs a job token in: decides what it may be (see `decide_token`) against the current
    /// verified copy and gives a principal that may only read variables and its own status.
    ///
    /// `issuer` must be what [`Store::oidc_issuer_for`] gave for the token's `iss`, and `token`
    /// must have been verified against its rules. **The same `TokenIssuer` value must verify the
    /// token and sign it in**: never look the issuer up again between the two, or a change in
    /// between would verify against one row and decide against another (the decision refuses
    /// the token if the rows differ, but the caller should not rely on that). If the issuer's row is no longer the one in
    /// `issuer` (the audience changed, it was switched off or removed), the token is refused.
    ///
    /// # Errors
    ///
    /// [`AccessError::TokenRefused`] with the reason, which is logged and audited but never
    /// shown to the caller; [`AccessError::Sealed`] or [`AccessError::AccessIntegrity`] before
    /// any lookup.
    pub fn authenticate_token(
        &self,
        issuer: &TokenIssuer,
        token: &VerifiedToken,
        now: i64,
        peer: SocketAddr,
    ) -> Result<Principal, AccessError> {
        self.with_unsealed_as(|_, conn| {
            let snap = self.ready()?;
            let row = issuer.shared_row();
            let matched = match decide_token(&snap.data, row, token, now) {
                Ok(matched) => matched,
                Err(refusal) => {
                    self.note_token_refusal(conn, row, token, &refusal, now, Some(peer));
                    return Err(AccessError::TokenRefused(refusal));
                }
            };
            // The decision found the identity; a data set that has none is not a good one.
            let identity = snap
                .data
                .identities
                .get(&matched.identity)
                .ok_or(AccessError::Store(StoreError::Integrity))?;
            conn.execute(
                "UPDATE identities SET last_seen_at = ?2 WHERE id = ?1 \
                 AND (last_seen_at IS NULL OR last_seen_at < ?2 - ?3)",
                rusqlite::params![identity.id.to_bytes().as_slice(), now, LAST_SEEN_SECS],
            )?;
            if let Some(mapping) = snap
                .data
                .repositories
                .get(&(row.id, token.repository().to_owned()))
            {
                self.note_seen_name(conn, row, mapping, token, identity, now);
            }
            Ok(Principal {
                identity: identity.id,
                name: identity.name.clone(),
                kind: identity.kind,
                credential: Credential::Token(TokenCredential {
                    issuer: Arc::clone(row),
                    token: Arc::new(token.clone()),
                    policy: matched.policy,
                    context: matched.context,
                }),
            })
        })
    }

    /// Decides again, for a token principal, against `snap`, and compares with sign-in: the
    /// identity, the policy and the context must be the same, and the issuer's row must still
    /// be the one the token was verified against. Gives the identity's row.
    pub(super) fn recheck_token<'a>(
        &self,
        conn: &Connection,
        snap: &'a AccessSnapshot,
        principal: &Principal,
        credential: &TokenCredential,
        now: i64,
        peer: Option<SocketAddr>,
    ) -> Result<&'a IdentityRow, AccessError> {
        let decided = decide_token(&snap.data, &credential.issuer, &credential.token, now)
            .and_then(|m| {
                let same = m.identity == principal.identity
                    && m.policy == credential.policy
                    && m.context == credential.context;
                if same {
                    Ok(m)
                } else {
                    Err(JobTokenRefusal::ChangedSinceSignIn)
                }
            });
        let refused = |refusal: JobTokenRefusal| {
            self.note_token_refusal(
                conn,
                &credential.issuer,
                &credential.token,
                &refusal,
                now,
                peer,
            );
            AccessError::TokenRefused(refusal)
        };
        let matched = decided.map_err(refused)?;
        snap.data
            .identities
            .get(&matched.identity)
            .ok_or_else(|| refused(JobTokenRefusal::ChangedSinceSignIn))
    }

    /// Logs a refused token and writes the `oidc.denied` entry, at most once a minute per issuer
    /// and reason. The key is the issuer's id and a fixed text for the reason: nothing from the
    /// token, so the map of marks stays as small as the number of issuers times reasons.
    pub(super) fn note_token_refusal(
        &self,
        conn: &Connection,
        issuer: &IssuerRow,
        token: &VerifiedToken,
        refusal: &JobTokenRefusal,
        now: i64,
        peer: Option<SocketAddr>,
    ) {
        let left_out = match self.oidc_gate(issuer.id, refusal.key(), MarkKind::Denied, now) {
            Gate::Write { left_out } => left_out,
            Gate::Skip { first } => {
                if first {
                    tracing::warn!(
                        "job token refusals of issuer {} for the same reason are coming faster than one a minute: some are left out of the audit log and this log",
                        issuer.name
                    );
                }
                return;
            }
        };
        let from = peer.map_or_else(String::new, |p| format!("; peer {p}"));
        let more = left_out_text(left_out, "refusal", "refusals");
        let detail = format!("{refusal}; {}{from}{more}", token_detail(issuer, token));
        tracing::warn!(
            "job token refused: {detail}: if this job should have access, check the trust policies of the issuer with `serafd oidc trust ls`"
        );
        self.record_counted(
            conn,
            (issuer.id, refusal.key(), MarkKind::Denied),
            &issuer.name,
            left_out,
            (
                "anonymous",
                action::OIDC_DENIED,
                AuditOutcome::Denied,
                &detail,
            ),
        );
    }

    /// Keeps the name that the token gave the repository, for people to read: written when it
    /// changed or at most hourly, as plain text cut at the column's limit on a character
    /// boundary. It is never matched on. A name that changed (not the first one) is audited as
    /// `oidc.rename-seen`, at most once a minute per issuer. A failure is logged and never
    /// refuses the request.
    fn note_seen_name(
        &self,
        conn: &Connection,
        issuer: &IssuerRow,
        mapping: &RepositoryRow,
        token: &VerifiedToken,
        identity: &IdentityRow,
        now: i64,
    ) {
        let Some(name) = token.display_name() else {
            return;
        };
        let name = cut_on_boundary(name, SEEN_NAME_BYTES);
        let keys = (issuer.id.to_bytes(), mapping.external_id.as_str());
        let read = conn
            .query_row(
                "SELECT seen_name, seen_at FROM oidc_repositories \
                 WHERE issuer_id = ?1 AND external_id = ?2",
                rusqlite::params![keys.0.as_slice(), keys.1],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0).unwrap_or(None),
                        r.get::<_, Option<i64>>(1).unwrap_or(None),
                    ))
                },
            )
            .optional();
        let (old_name, old_at) = match read {
            Ok(Some(seen)) => seen,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!("cannot read the last seen name of a repository mapping: {e}");
                return;
            }
        };
        let changed = old_name.as_deref() != Some(name);
        let stale = old_at.is_none_or(|at| now < at || now - at >= SEEN_NAME_SECS);
        if !changed && !stale {
            return;
        }
        let written = conn.execute(
            "UPDATE oidc_repositories SET seen_name = ?3, seen_at = ?4 \
             WHERE issuer_id = ?1 AND external_id = ?2",
            rusqlite::params![keys.0.as_slice(), keys.1, name, now],
        );
        if let Err(e) = written {
            tracing::warn!("cannot write the last seen name of a repository mapping: {e}");
            return;
        }
        if let Some(old) = old_name.filter(|old| old != name) {
            let left_out = match self.oidc_gate(issuer.id, RENAME_KEY, MarkKind::Rename, now) {
                Gate::Write { left_out } => left_out,
                Gate::Skip { first } => {
                    if first {
                        tracing::warn!(
                            "job token name changes of issuer {} are coming faster than one a minute: some are left out of the audit log",
                            issuer.name
                        );
                    }
                    return;
                }
            };
            let more = left_out_text(left_out, "name change", "name changes");
            let detail = format!(
                "issuer {}; repository id \"{}\" ({}); name \"{}\" is now \"{}\"{more}",
                issuer.name,
                short(&mapping.external_id),
                mapping.repository,
                short(&old),
                short(name),
            );
            self.record_counted(
                conn,
                (issuer.id, RENAME_KEY, MarkKind::Rename),
                &issuer.name,
                left_out,
                (
                    &identity_actor(&identity.name),
                    action::OIDC_RENAME_SEEN,
                    AuditOutcome::Success,
                    &detail,
                ),
            );
        }
    }
}
