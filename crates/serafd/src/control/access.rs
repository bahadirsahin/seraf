//! The access requests: identities, rules, enrollment tokens, protected environments,
//! the access data and the status record (ADR 0019, "Administration in M2").
//!
//! Every change goes through the store, which writes its audit entry with the new
//! generation in the same transaction. Nothing here echoes a token: the one request
//! that makes one, `token create`, answers with it in a zeroizing body and says only
//! its id in the message.
//!
//! Errors reach the operator through `Display` of [`AccessError`] or through the
//! messages written here, never through `{:?}`, and each one says what to do next.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::Duration;

use seraf_auth::audit::Actor;
use seraf_core::{EnvironmentName, IdentityKind, IdentityName, RepositorySlug, format_utc};
use seraf_pki::{EnrollmentToken, TokenMacKey};
use seraf_store::{
    AccessError, AccessStatus, Acting, IdentityInfo, IntegrityReport, OidcRowId, OidcRowInfo,
    OidcRowState, Pattern, RefusalKind, Rule, RuleChange, SealState, Store, StoreError, Table,
};
use tracing::error;
use zeroize::Zeroizing;

use super::protocol::{MAX_BODY, MAX_MESSAGE, Request, Response, Status, WireState};
use super::records::{
    AccessWire, CaInfo, CaWire, EnvEntry, IdentityEntry, Listener, ListenerReason, MAX_RESET_NAMES,
    PAGE_NEXT, PAGE_TOKEN, RuleEntry, RuleReply, StatusInfo, TokenReply, encode_envs,
    encode_generation, encode_identities, encode_reset_body, encode_rules,
};
use super::rows_removal;
use crate::api::ListenerStatus;
use crate::ca::{self, CaState};
use crate::logtext::one_line;

/// What `--ttl` accepts, in the words an operator reads.
pub const TTL_MESSAGE: &str = "--ttl must be between 1m and 24h: for example --ttl 30m";

/// The most failed rows the verify report lists; the rest are counted.
const MAX_REPORT_ROWS: usize = 200;

/// The bytes each list of `access verify` may take. The three lists and the rest stay below
/// [`MAX_BODY`]; a longer body would not be sent, and the operator would get no next step.
const MAX_LIST_BYTES: usize = MAX_BODY / 4;

/// The tables of the job-token rows in the order they are shown.
const OIDC_TABLES: [Table; 3] = [
    Table::OidcTrust,
    Table::OidcRepositories,
    Table::OidcIssuers,
];

/// Whether `req` is handled here.
pub(crate) const fn handles(req: &Request) -> bool {
    matches!(
        req,
        Request::Status
            | Request::IdentityAdd { .. }
            | Request::IdentityList
            | Request::IdentityRevoke(_)
            | Request::IdentityDelete(_)
            | Request::RuleAdd { .. }
            | Request::RuleDelete { .. }
            | Request::RuleList(_)
            | Request::TokenCreate { .. }
            | Request::EnvProtect { .. }
            | Request::EnvList
            | Request::AccessVerify { .. }
            | Request::AccessAccept { .. }
            | Request::AccessReset { .. }
            | Request::AccessResetNames { .. }
            | Request::AccessRemovePlan(_)
            | Request::AccessRemove { .. }
    )
}

/// Applies an access request. `server_name` is the first `--server-name` of the daemon,
/// if there is one. Any other request is a bad request.
#[cfg(test)]
pub(crate) fn handle(store: &Store, server_name: Option<&str>, req: Request) -> Response {
    handle_with(store, server_name, None, req)
}

/// [`handle`], with the state of the runner API for `status`.
pub(crate) fn handle_with(
    store: &Store,
    server_name: Option<&str>,
    api: Option<&ListenerStatus>,
    req: Request,
) -> Response {
    let state = WireState::from(store.state());
    let reply = match req {
        Request::Status => Ok(status_with(store, api)),
        Request::IdentityAdd { name, kind } => identity_add(store, &name, kind),
        Request::IdentityList => identity_list(store),
        Request::IdentityRevoke(name) => identity_revoke(store, &name),
        Request::IdentityDelete(name) => identity_delete(store, &name),
        Request::RuleAdd { identity, rule } => rule_add(store, &identity, &rule),
        Request::RuleDelete { identity, rule } => rule_delete(store, &identity, &rule),
        Request::RuleList(identity) => rule_list(store, identity.as_ref()),
        Request::TokenCreate { identity, ttl_secs } => {
            token_create(store, &Actor::Container, server_name, &identity, ttl_secs)
        }
        Request::EnvProtect {
            protect,
            repository,
            environment,
        } => env_protect(store, protect, &repository, &environment),
        Request::EnvList => env_list(store),
        Request::AccessVerify { start } => access_verify(store, start),
        Request::AccessAccept {
            generation,
            fingerprint,
        } => access_accept(store, generation, &fingerprint),
        Request::AccessReset { generation } => access_reset(store, generation),
        Request::AccessResetNames { start } => Ok(reset_names(store, start)),
        Request::AccessRemovePlan(what) => rows_removal::plan(store, &what),
        Request::AccessRemove { what, digest } => rows_removal::remove(store, &what, &digest),
        _ => Err(Response::new(
            Status::BadRequest,
            state,
            "not an access request: use the `serafd` command of the same version as the daemon",
        )),
    };
    reply.unwrap_or_else(|refusal| refusal)
}

/// An answer: `Ok` on success, `Err` for a refusal, both ready to send.
pub(crate) type Reply = Result<Response, Response>;

pub(super) fn ok(store: &Store, message: impl Into<String>) -> Response {
    Response::new(Status::Ok, WireState::from(store.state()), message)
}

/// Maps a store refusal to a response, naming the identity the operator typed where the
/// refusal is about it. The text is the error's `Display` or a fixed text that says what
/// to do next; the store's details go to the log.
pub(super) fn refuse(
    store: &Store,
    err: &AccessError,
    identity: Option<&IdentityName>,
) -> Response {
    let state = WireState::from(store.state());
    match err {
        AccessError::Sealed | AccessError::Store(StoreError::Sealed) => {
            Response::new(Status::InvalidState, state, AccessError::Sealed.to_string())
        }
        AccessError::Store(StoreError::NotInitialized) => Response::new(
            Status::InvalidState,
            state,
            "the store is not initialized: run `serafd init` first",
        ),
        AccessError::AccessIntegrity => Response::new(Status::AccessFailed, state, err.to_string()),
        AccessError::NoSuchIdentity => Response::new(
            Status::NotFound,
            state,
            match identity {
                Some(name) => format!("no identity `{name}`: see `serafd identity ls`"),
                None => err.to_string(),
            },
        ),
        AccessError::IdentityExists => Response::new(
            Status::Conflict,
            state,
            match identity {
                Some(name) => format!(
                    "identity `{name}` already exists: choose another name, or see `serafd identity ls`"
                ),
                None => err.to_string(),
            },
        ),
        AccessError::InvalidFingerprint | AccessError::JobIdentity => {
            Response::new(Status::BadRequest, state, err.to_string())
        }
        AccessError::FingerprintMismatch
        | AccessError::NothingToAccept
        | AccessError::GenerationMismatch { .. }
        | AccessError::OidcRowsFailed
        | AccessError::OidcRowsChanged
        | AccessError::OidcLink(_)
        | AccessError::OidcRemoval(_)
        | AccessError::CaRowsFailed
        | AccessError::CaRowsChanged
        | AccessError::CaSetDamaged(_)
        | AccessError::AccessOverLimit(_)
        | AccessError::RowsUnreadable { .. }
        | AccessError::ResetWouldDropSettings
        | AccessError::Store(StoreError::File(_) | StoreError::AccessFull { .. }) => {
            Response::new(Status::Conflict, state, err.to_string())
        }
        other => {
            error!("access request failed: {other}");
            Response::new(
                Status::Error,
                state,
                "the request failed: see the serafd log, check free space on the volume, then try again",
            )
        }
    }
}

fn refuse_store(store: &Store, err: StoreError) -> Response {
    refuse(store, &AccessError::from(err), None)
}

/// The identity's record, or the refusal for a missing one.
fn find_identity(store: &Store, name: &IdentityName) -> Result<IdentityInfo, Response> {
    store
        .list_identities()
        .map_err(|e| refuse(store, &e, Some(name)))?
        .into_iter()
        .find(|i| &i.name == name)
        .ok_or_else(|| refuse(store, &AccessError::NoSuchIdentity, Some(name)))
}

/// A list as a response; a body over the limit is an error, never a cut-off list.
fn list_reply(store: &Store, body: Vec<u8>, count: usize, noun: &str, plural: &str) -> Reply {
    if body.len() > MAX_BODY {
        return Err(Response::new(
            Status::Error,
            WireState::from(store.state()),
            format!("too many {plural} to list at once: remove the ones that are not needed"),
        ));
    }
    let word = if count == 1 { noun } else { plural };
    Ok(ok(store, format!("{count} {word}")).with_body(body))
}

fn encode_failure(store: &Store) -> Response {
    Response::new(
        Status::Error,
        WireState::from(store.state()),
        "cannot encode the answer: see the serafd log",
    )
}

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------

fn identity_add(store: &Store, name: &IdentityName, kind: IdentityKind) -> Reply {
    store
        .create_identity(name, kind)
        .map_err(|e| refuse(store, &e, Some(name)))?;
    Ok(ok(
        store,
        format!(
            "identity `{name}` created ({kind}): create its enrollment token with \
             `serafd token create {name}`"
        ),
    ))
}

fn identity_list(store: &Store) -> Reply {
    let infos = store
        .list_identities()
        .map_err(|e| refuse(store, &e, None))?;
    let entries: Vec<IdentityEntry> = infos
        .iter()
        .map(|i| IdentityEntry {
            name: i.name.clone(),
            kind: i.kind,
            status: i.status,
            verified: i.verified,
            expires_at: i.expires_at,
            enrolled_at: i.enrolled_at,
            last_seen_at: i.last_seen_at,
            certificate_not_after: i.certificate_not_after,
        })
        .collect();
    let body = encode_identities(&entries).map_err(|_| encode_failure(store))?;
    list_reply(store, body, entries.len(), "identity", "identities")
}

fn identity_revoke(store: &Store, name: &IdentityName) -> Reply {
    store
        .revoke_identity(name)
        .map_err(|e| refuse(store, &e, Some(name)))?;
    Ok(ok(
        store,
        format!(
            "identity `{name}` revoked: its certificates and unused token stopped working \
             and its rules stay; to bring it back, run `serafd token create {name}`"
        ),
    ))
}

fn identity_delete(store: &Store, name: &IdentityName) -> Reply {
    store
        .delete_identity(name)
        .map_err(|e| refuse(store, &e, Some(name)))?;
    Ok(ok(
        store,
        format!("identity `{name}` deleted with its rules, certificates and token"),
    ))
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// The exact environment a rule names without `--allow-protected`, if it is one.
fn exact_environment(rule: &Rule) -> Option<(&RepositorySlug, &EnvironmentName)> {
    match rule {
        Rule::Environment {
            repository: Pattern::Exact(repository),
            environment: Pattern::Exact(environment),
            allow_protected: false,
        } => Some((repository, environment)),
        _ => None,
    }
}

/// Whether a personal identity was given an exact rule to a protected environment
/// without `--allow-protected`: the rule exists but never matches (ADR 0019).
fn personal_protected(store: &Store, identity: &IdentityName, rule: &Rule) -> Option<String> {
    let (repository, environment) = exact_environment(rule)?;
    if find_identity(store, identity).ok()?.kind != IdentityKind::Personal {
        return None;
    }
    let protected = store.list_protected_environments().ok()?;
    protected
        .iter()
        .any(|p| &p.repository == repository && &p.environment == environment)
        .then(|| {
            format!(
                "rule added, but identity `{identity}` is personal and \
                 `{repository}/{environment}` is protected: it reaches that environment \
                 only with --allow-protected"
            )
        })
}

fn rule_add(store: &Store, identity: &IdentityName, rule: &Rule) -> Reply {
    let change = store
        .add_rule(identity, rule)
        .map_err(|e| refuse(store, &e, Some(identity)))?;
    let warning = match change {
        RuleChange::Unchanged => None,
        RuleChange::Added | RuleChange::Updated => personal_protected(store, identity, rule),
    };
    let message = match (&warning, change) {
        (Some(text), _) => text.clone(),
        (None, RuleChange::Added) => format!("rule added to identity `{identity}`: {rule}"),
        (None, RuleChange::Updated) => format!("rule of identity `{identity}` updated: {rule}"),
        (None, RuleChange::Unchanged) => {
            format!("identity `{identity}` already has this rule: nothing to do")
        }
    };
    let reply = RuleReply {
        change,
        warned: warning.is_some(),
    };
    Ok(ok(store, message).with_body(reply.encode()))
}

fn rule_delete(store: &Store, identity: &IdentityName, rule: &Rule) -> Reply {
    let removed = store
        .remove_rule(identity, rule)
        .map_err(|e| refuse(store, &e, Some(identity)))?;
    if removed {
        Ok(ok(
            store,
            format!("rule removed from identity `{identity}`: {rule}"),
        ))
    } else {
        Err(Response::new(
            Status::NotFound,
            WireState::from(store.state()),
            format!("identity `{identity}` has no such rule: see `serafd rule ls {identity}`"),
        ))
    }
}

fn rule_list(store: &Store, identity: Option<&IdentityName>) -> Reply {
    let infos = store
        .list_rules(identity)
        .map_err(|e| refuse(store, &e, identity))?;
    let entries: Vec<RuleEntry> = infos
        .into_iter()
        .map(|r| RuleEntry {
            identity: r.identity,
            rule: r.rule,
            verified: r.verified,
        })
        .collect();
    let body = encode_rules(&entries).map_err(|_| encode_failure(store))?;
    list_reply(store, body, entries.len(), "rule", "rules")
}

// ---------------------------------------------------------------------------
// Protected environments
// ---------------------------------------------------------------------------

fn env_protect(
    store: &Store,
    protect: bool,
    repository: &RepositorySlug,
    environment: &EnvironmentName,
) -> Reply {
    let changed = store
        .set_environment_protected(repository, environment, protect)
        .map_err(|e| refuse(store, &e, None))?;
    let name = format!("`{repository}/{environment}`");
    Ok(ok(
        store,
        match (protect, changed) {
            (true, true) => format!(
                "environment {name} is now protected: runners and personal identities reach it \
                 only with rules marked --allow-protected"
            ),
            (true, false) => format!("environment {name} is already protected: nothing to do"),
            (false, true) => format!("environment {name} is no longer protected"),
            (false, false) => {
                format!("environment {name} is not protected: nothing to do; see `serafd env ls`")
            }
        },
    ))
}

fn env_list(store: &Store) -> Reply {
    let infos = store
        .list_protected_environments()
        .map_err(|e| refuse(store, &e, None))?;
    let entries: Vec<EnvEntry> = infos
        .into_iter()
        .map(|p| EnvEntry {
            repository: p.repository,
            environment: p.environment,
            verified: p.verified,
        })
        .collect();
    let body = encode_envs(&entries).map_err(|_| encode_failure(store))?;
    list_reply(
        store,
        body,
        entries.len(),
        "protected environment",
        "protected environments",
    )
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

/// `token create`: a one-time token for an identity. The previous unused token of that
/// identity stops working.
///
/// The token exists in memory only here: in the generator's zeroizing secret, in its
/// written form and in the reply body, all zeroized on drop. The store keeps the
/// verifier and the id, the audit log the id.
pub(crate) fn token_create<'a>(
    store: &Store,
    actor: impl Into<Acting<'a>>,
    server_name: Option<&str>,
    name: &IdentityName,
    ttl_secs: u32,
) -> Reply {
    let state = WireState::from(store.state());
    let ttl = Duration::from_secs(u64::from(ttl_secs));
    if !(EnrollmentToken::MIN_TTL..=EnrollmentToken::MAX_TTL).contains(&ttl) {
        return Err(Response::new(Status::BadRequest, state, TTL_MESSAGE));
    }
    let identity = find_identity(store, name)?;
    // A job identity has no enrollment token: refuse before anything is made. "Not found",
    // because the admin UI, which also comes here, does not list job identities.
    if !identity.kind.has_certificate() {
        let text = AccessError::JobIdentity.to_string();
        return Err(Response::new(Status::NotFound, state, text));
    }
    // The pin is what the machine checks the server against: no CA, no enrollment.
    let ca_state = ca::cached(store).unwrap_or_else(|| ca::refresh(store));
    let pin = match ca_state {
        CaState::Ready(summary) => summary.pin.to_string(),
        CaState::Missing => {
            return Err(Response::new(
                Status::NotFound,
                state,
                "no CA yet: run `serafd ca init`",
            ));
        }
        CaState::Damaged(why) => return Err(Response::new(Status::Error, state, why)),
    };
    let key = store
        .enrollment_token_key()
        .map_err(|e| refuse(store, &e, Some(name)))?;
    let mac_key = TokenMacKey::from_bytes(key.as_bytes());
    let now = ca::now();
    let new = EnrollmentToken::generate(&mac_key, identity.id, identity.kind, now, ttl)
        .map_err(|_| {
            Response::new(
                Status::Error,
                state,
                "cannot create a token: the system has no random numbers; check the host, then try again",
            )
        })?;
    let created_at = ca::now_secs();
    let expires_at = i64::try_from(new.binding.expires_at.as_secs()).unwrap_or(i64::MAX);
    let id = new.token.id();
    // The reply is complete before anything is stored: a failure here leaves the
    // identity's earlier unused token working.
    let text = new.token.to_text();
    let reply = TokenReply {
        token: Zeroizing::new(text.expose_secret().to_owned()),
        expires_at,
        pin,
        server_name: server_name.unwrap_or_default().to_owned(),
    };
    let body = reply.encode().map_err(|_| encode_failure(store))?;
    // The store checks inside its transaction that the name still belongs to the identity
    // the token was made for.
    store
        .put_enrollment_token_for_as(
            actor,
            name,
            identity.id,
            id.to_bytes(),
            &new.verifier.to_bytes(),
            identity.kind,
            created_at,
            expires_at,
        )
        .map_err(|e| refuse(store, &e, Some(name)))?;
    Ok(ok(
        store,
        format!(
            "token {id} created for identity `{name}`, valid until {} UTC",
            format_utc(expires_at)
        ),
    )
    .with_secret_body(body))
}

// ---------------------------------------------------------------------------
// The access data
// ---------------------------------------------------------------------------

/// The text `access verify` prints: what the check found and, if it failed, the rows
/// to review and the next step.
#[cfg(test)]
fn report_text(report: &IntegrityReport) -> String {
    report_text_with(report, &[]).0
}

/// The first lines of the report: the generation, the rows of every table, the set MAC and what
/// the saved refusal says.
fn report_head(report: &IntegrityReport) -> String {
    let mut out = String::new();
    let _ = match report.generation {
        Some(g) => writeln!(out, "generation in the database: {g}"),
        None => writeln!(out, "generation in the database: none"),
    };
    if report.integrity_unreadable {
        let _ = writeln!(
            out,
            "the row with the generation and the set check cannot be read"
        );
    }
    let counts: Vec<String> = Table::ALL
        .iter()
        .zip(report.counts)
        .map(|(table, count)| format!("{} {count}", table.name()))
        .collect();
    let _ = writeln!(out, "rows: {}", counts.join(", "));
    let _ = writeln!(
        out,
        "set MAC: {}",
        if report.set_mac_ok {
            "matches"
        } else {
            "does not match"
        }
    );
    // What the saved refusal (ADR 0029) says; a finding that could not be saved is told in
    // the next step instead.
    if let Some(facts) = &report.refusal {
        match &facts.kind {
            RefusalKind::Finding {
                noticed_at,
                verified_generation,
                ..
            } if facts.save_error.is_none() => {
                let _ = writeln!(
                    out,
                    "saved finding: noticed on {} UTC; generation {verified_generation} was verified last",
                    format_utc(*noticed_at)
                );
            }
            RefusalKind::Unusable { reason, .. } => {
                let _ = writeln!(
                    out,
                    "saved finding: {} exists but cannot be used ({reason})",
                    facts.path
                );
            }
            RefusalKind::Finding { .. } => {}
        }
    }
    out
}

/// The lines of the failed rows the report holds, each with what is wrong with it.
fn failed_lines(report: &IntegrityReport) -> Vec<String> {
    report
        .failed_rows
        .iter()
        .enumerate()
        .map(|(i, (table, row_id))| {
            let mut line = format!("  {} {}\n", table.name(), one_line(row_id));
            if let Some(detail) = report.failed_details.get(i) {
                let _ = writeln!(line, "    {}", one_line(detail));
            }
            line
        })
        .collect()
}

/// The lines of the differences from the verified data the report holds.
fn difference_lines(report: &IntegrityReport) -> Vec<String> {
    report
        .differences_from_memory
        .iter()
        .flatten()
        .map(|line| format!("  {}\n", one_line(line)))
        .collect()
}

/// What the check says when it has no verified copy to compare with.
const NO_VERIFIED_COPY: &str = "The server has no verified copy to compare with. Rows that pass can be older copies, and deleted rows are not listed. Also check `serafd identity ls`, `serafd rule ls` and `serafd env ls`.";

/// What the check says about the rows it does not show, and why the fingerprint is missing.
fn hidden_text(hidden: usize) -> String {
    format!(
        "{hidden} more rows are not shown. Run `serafd access verify --all` to see every row. The fingerprint for `access accept` is printed only then.\n"
    )
}

/// The end of the report: whether it verifies, or the next step and the fingerprint. The
/// fingerprint is missing while rows are `hidden`, and where `access accept` cannot work.
fn report_tail(report: &IntegrityReport, hidden: bool) -> String {
    let mut out = String::new();
    if report.is_ok() {
        let _ = writeln!(out, "everything verifies");
        return out;
    }
    if report.differences_from_memory.is_none() && report.over_limit.is_none() {
        let _ = writeln!(out, "{NO_VERIFIED_COPY}");
    }
    let _ = writeln!(out, "next step: {}", report.advice_with(hidden));
    if !hidden && !report.accept_impossible_text() {
        let _ = writeln!(out, "fingerprint: {}", report.fingerprint());
    }
    out
}

/// [`report_text`] with the mappings and issuers of the rows shown listed after them. At most
/// [`MAX_REPORT_ROWS`] of each list are shown: if rows are left out, there is no fingerprint.
fn report_text_with(report: &IntegrityReport, parents: &[OidcRowId]) -> (String, bool) {
    let mut out = report_head(report);
    let mut hidden = 0_usize;
    let failed = failed_lines(report);
    if !failed.is_empty() {
        let _ = writeln!(out, "rows that failed their check:");
        let shown = fitting(&failed, MAX_LIST_BYTES);
        out.extend(failed[..shown].iter().map(String::as_str));
        hidden += report.failed_total.max(failed.len()).saturating_sub(shown);
    }
    let (oidc_text, oidc_hidden) = oidc_rows_text_counted(report, parents);
    out.push_str(&oidc_text);
    hidden += oidc_hidden;
    let differences = difference_lines(report);
    if !differences.is_empty() {
        let _ = writeln!(out, "differences from the data the server verified:");
        let shown = fitting(&differences, MAX_LIST_BYTES);
        out.extend(differences[..shown].iter().map(String::as_str));
        hidden += report
            .differences_total
            .unwrap_or(0)
            .max(differences.len())
            .saturating_sub(shown);
    }
    if hidden > 0 {
        out.push_str(&hidden_text(hidden));
    }
    // Hidden by the shown lists, or by the limits of one list the report could not fill.
    let left_out = hidden > 0 || report.hidden_by_default();
    out.push_str(&report_tail(report, left_out));
    (out, left_out)
}

/// One page of the report for `access verify --all`: the entries from `start` on, as many as
/// fit, with the head on the first page and the tail on the last. The entries are the failed
/// rows, then the job-token rows, then the differences from the verified data. The second
/// value is where the next page starts, `None` on the last page.
fn report_page(report: &IntegrityReport, start: usize) -> (String, Option<usize>) {
    let failed_total = report.failed_total;
    let rows = oidc_sorted(report);
    let differences_total = report.differences_total.unwrap_or(0);
    let total = failed_total + rows.len() + differences_total;
    let mut out = if start == 0 {
        report_head(report)
    } else {
        String::new()
    };
    let (mut count, mut bytes, mut pos) = (0_usize, 0_usize, start);
    // A page holds at most MAX_REPORT_ROWS entries and MAX_LIST_BYTES bytes; the first entry
    // always goes in, so that every page moves on.
    let mut fits = |len: usize| {
        if count >= MAX_REPORT_ROWS || (count > 0 && bytes + len > MAX_LIST_BYTES) {
            return false;
        }
        count += 1;
        bytes += len;
        true
    };
    if pos < failed_total {
        let mut section = String::new();
        for line in failed_lines(report) {
            if !fits(line.len()) {
                break;
            }
            section.push_str(&line);
            pos += 1;
        }
        if !section.is_empty() {
            let _ = writeln!(out, "rows that failed their check:");
            out.push_str(&section);
        }
    }
    let oidc_end = failed_total + rows.len();
    if pos >= failed_total && pos < oidc_end {
        let mut section = String::new();
        for row in &rows[pos - failed_total..] {
            let line = oidc_line(row);
            if !fits(line.len()) {
                break;
            }
            section.push_str(&line);
            pos += 1;
        }
        if !section.is_empty() {
            let _ = writeln!(out, "job-token rows:");
            out.push_str(&section);
        }
    }
    if pos >= oidc_end && pos < total {
        let mut section = String::new();
        for line in difference_lines(report) {
            if !fits(line.len()) {
                break;
            }
            section.push_str(&line);
            pos += 1;
        }
        if !section.is_empty() {
            let _ = writeln!(out, "differences from the data the server verified:");
            out.push_str(&section);
        }
    }
    if pos < total {
        return (out, Some(pos));
    }
    if !report.is_ok() && !rows.is_empty() {
        let _ = writeln!(out, "job-token rows: {}", report.oidc_proof.text());
    }
    out.push_str(&report_tail(report, false));
    (out, None)
}

/// A text that is the same for the same data on every page: the fingerprint and the sizes of
/// the three lists.
fn page_token(report: &IntegrityReport) -> String {
    use sha2::{Digest as _, Sha256};
    // The job-token rows in the order they are listed, with their states: a row that moved or
    // changed its state between two pages changes what the next page shows.
    let mut rows = Sha256::new();
    for row in oidc_sorted(report) {
        rows.update(format!(
            "{}|{}|{:?}\n",
            row.table.name(),
            row.safe_id,
            row.state
        ));
    }
    let rows = rows.finalize();
    let rows = rows.iter().take(16).fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    });
    format!(
        "{}-{}-{}-{}-{}-{rows}",
        report.fingerprint(),
        report.listing_token(),
        report.failed_total,
        report.oidc_rows.len(),
        report.differences_total.unwrap_or(0)
    )
}

/// How many of the first `lines` fit into `bytes`, at most [`MAX_REPORT_ROWS`].
fn fitting(lines: &[String], bytes: usize) -> usize {
    let mut used = 0;
    lines
        .iter()
        .take(MAX_REPORT_ROWS)
        .take_while(|line| {
            used += line.len();
            used <= bytes
        })
        .count()
}

/// The job-token rows in the order they are shown: the rows that are not current first, so that
/// the cap hides one of them only when more than [`MAX_REPORT_ROWS`] are not current (the
/// operator then removes what is shown and runs the check again), then policies, mappings and
/// issuers, each as the report lists them.
fn oidc_sorted(report: &IntegrityReport) -> Vec<&OidcRowInfo> {
    let mut rows: Vec<&OidcRowInfo> = OIDC_TABLES
        .iter()
        .flat_map(|table| report.oidc_rows.iter().filter(move |r| r.table == *table))
        .collect();
    // Stable: the order inside each group stays as it was.
    rows.sort_by_key(|r| r.state == OidcRowState::Current);
    rows
}

fn oidc_line(row: &OidcRowInfo) -> String {
    rows_removal::row_line(&row.safe_id, row.state, &row.detail, false)
}

/// The job-token rows in the order they are shown, each with its line. The table of every row,
/// and the lines of the first [`MAX_REPORT_ROWS`] (no more can be shown, so no more are written
/// out).
fn oidc_row_lines(report: &IntegrityReport) -> (Vec<Table>, Vec<String>) {
    let rows = oidc_sorted(report);
    let tables = rows.iter().map(|r| r.table).collect();
    let lines = rows
        .iter()
        .take(MAX_REPORT_ROWS)
        .map(|r| oidc_line(r))
        .collect();
    (tables, lines)
}

/// The most mappings and issuers listed after the rows shown, because a row shown belongs to
/// them.
const MAX_PARENT_ROWS: usize = 100;

/// The mappings and issuers of the rows that `access verify` shows, found by the store: the
/// parents are what a person names to remove many rows at once. None if everything is shown or
/// the store cannot say; the list is then as it was.
fn oidc_parents(store: &Store, report: &IntegrityReport) -> Vec<OidcRowId> {
    let rows = oidc_sorted(report);
    let lines: Vec<String> = rows
        .iter()
        .take(MAX_REPORT_ROWS)
        .map(|r| oidc_line(r))
        .collect();
    let shown = fitting(&lines, MAX_LIST_BYTES);
    if rows.len() <= shown {
        return Vec::new();
    }
    let ids: Vec<OidcRowId> = rows[..shown]
        .iter()
        .filter_map(|r| r.safe_id.parse().ok())
        .collect();
    store.oidc_row_parents(&ids).unwrap_or_default()
}

/// The job-token rows (issuers, repository mappings, trust policies) with the id that names
/// each, and how far each can be trusted. Empty if there are none. After the rows shown, the
/// mappings and issuers `parents` that are not shown themselves, at most [`MAX_PARENT_ROWS`],
/// with the same lines.
#[cfg(test)]
fn oidc_rows_text(report: &IntegrityReport, parents: &[OidcRowId]) -> String {
    oidc_rows_text_counted(report, parents).0
}

/// [`oidc_rows_text`] and how many rows it left out.
fn oidc_rows_text_counted(report: &IntegrityReport, parents: &[OidcRowId]) -> (String, usize) {
    let mut out = String::new();
    let mut left_out = 0_usize;
    if report.oidc_rows.is_empty() {
        return (out, left_out);
    }
    let _ = writeln!(out, "job-token rows:");
    let rows = oidc_sorted(report);
    let lines: Vec<String> = rows
        .iter()
        .take(MAX_REPORT_ROWS)
        .map(|r| oidc_line(r))
        .collect();
    let shown = fitting(&lines, MAX_LIST_BYTES);
    out.extend(lines[..shown].iter().map(String::as_str));
    // The parents that are not shown, in the order given.
    let mut listed: Vec<Table> = Vec::new();
    if !parents.is_empty() {
        let hidden_at: HashMap<&str, usize> = rows[shown..]
            .iter()
            .enumerate()
            .map(|(at, r)| (&*r.safe_id, shown + at))
            .collect();
        let mut used: usize = lines[..shown].iter().map(String::len).sum();
        for parent in parents {
            let Some(&at) = hidden_at.get(parent.to_string().as_str()) else {
                continue;
            };
            let line = oidc_line(rows[at]);
            used += line.len();
            if listed.len() == MAX_PARENT_ROWS || used > MAX_LIST_BYTES {
                break;
            }
            out.push_str(&line);
            listed.push(rows[at].table);
        }
    }
    // For each table, so that nothing is hidden quietly.
    for table in OIDC_TABLES {
        let hidden = rows[shown..].iter().filter(|r| r.table == table).count()
            - listed.iter().filter(|t| **t == table).count();
        if hidden > 0 {
            left_out += hidden;
            let _ = writeln!(
                out,
                "  and {hidden} more row(s) of {} not shown",
                table.name()
            );
        }
    }
    if !report.is_ok() {
        let _ = writeln!(out, "job-token rows: {}", report.oidc_proof.text());
    }
    (out, left_out)
}

/// The CA rows with their pins, so that a restored backup from before a replace can be
/// recognised by its old pin (ADR 0023, section 5). The certificates are read, never a key.
/// While the check fails the rows cannot be trusted or read, and the text says so.
fn ca_rows_text(store: &Store, verified: bool) -> String {
    let mut out = String::new();
    if !verified {
        let _ = writeln!(
            out,
            "CAs: not listed while the check fails: after `serafd access accept` or `serafd access reset`, run `serafd access verify` again to see each CA with its pin"
        );
        return out;
    }
    match ca::list(store, ca::now_secs()) {
        Ok(cas) if cas.is_empty() => {
            let _ = writeln!(out, "CAs: none");
        }
        Ok(cas) => {
            let _ = writeln!(out, "CAs:");
            for c in cas {
                let _ = writeln!(out, "  ca {} {} {}", c.ca_id, ca_state_word(c.state), c.pin);
            }
        }
        Err(_) => {
            let _ = writeln!(out, "CAs: not listed: run `serafd ca show`");
        }
    }
    out
}

fn ca_state_word(state: seraf_store::CaState) -> &'static str {
    match state {
        seraf_store::CaState::Active => "active",
        seraf_store::CaState::Next => "next",
        seraf_store::CaState::Retired => "retired",
    }
}

fn access_verify(store: &Store, start: Option<u32>) -> Reply {
    let from = start.map_or(0, |s| usize::try_from(s).unwrap_or(usize::MAX));
    let report = store
        .verify_access_from(from)
        .map_err(|e| refuse_store(store, e))?;
    // A start after the last row is a request that does not fit the data (it was listed
    // before, and rows were deleted since): refused as a bad request, never an out-of-range read.
    let entries = report
        .failed_total
        .saturating_add(report.oidc_rows.len())
        .saturating_add(report.differences_total.unwrap_or(0));
    if start.is_some() && from > entries {
        return Err(Response::new(
            Status::BadRequest,
            WireState::from(store.state()),
            "the page starts after the last row: run `serafd access verify --all` again",
        ));
    }
    // The pages are made from the same data or the listing stops: see `PAGE_TOKEN`.
    let mut left_out = false;
    let (mut text, next) = if start.is_some() {
        report_page(&report, from)
    } else {
        let (text, hidden) = report_text_with(&report, &oidc_parents(store, &report));
        left_out = hidden;
        (text, None)
    };
    if next.is_none() {
        text.push_str(&ca_rows_text(store, report.is_ok()));
    }
    if start.is_some() {
        let _ = writeln!(text, "{PAGE_TOKEN}{}", page_token(&report));
    }
    let body = text.into_bytes();
    if let Some(next) = next {
        return Ok(ok(store, format!("{PAGE_NEXT}{next}")).with_body(body));
    }
    if report.is_ok() {
        let message = match report.generation {
            Some(g) => format!("access data verified: generation {g}"),
            None => "access data verified: empty, nothing stored yet".to_owned(),
        };
        return Ok(ok(store, message).with_body(body));
    }
    let failed = report.failed_total;
    let advice = if start.is_some() {
        report.advice_with(false)
    } else {
        // The same as the text above: rows left out by size count as left out.
        report.advice_with(left_out)
    };
    Ok(Response::new(
        Status::AccessFailed,
        WireState::from(store.state()),
        format!(
            "access data failed its integrity check ({failed} rows, set MAC {}): {advice}",
            if report.set_mac_ok {
                "matches"
            } else {
                "does not match"
            }
        ),
    )
    .with_body(body))
}

fn access_accept(store: &Store, generation: u64, fingerprint: &str) -> Reply {
    // Read before the accept, because it ends the restored state. The rows listed are the ones
    // the accept takes: it refuses if they changed since this was read (the fingerprint).
    let restored_rows = store
        .verify_access()
        .ok()
        .filter(|report| report.restored && !report.oidc_rows.is_empty());
    let new = store
        .accept_access(generation, fingerprint)
        .map_err(|e| match e {
            AccessError::GenerationMismatch { current } => Response::new(
                Status::Conflict,
                WireState::from(store.state()),
                format!(
                    "generation {generation} is not the current one ({current}): run \
                     `serafd access verify` again and review it"
                ),
            ),
            other => refuse(store, &other, None),
        })?;
    ca::refresh(store);
    let mut message = format!("access data accepted: generation {new}");
    if let Some(report) = restored_rows {
        message.push('\n');
        message.push_str(RESTORED_RULES_NOTICE);
        message.push('\n');
        // A message is short: what does not fit is counted, and `access verify` shows it.
        let (tables, lines) = oidc_row_lines(&report);
        let total = tables.len();
        let more = |n: usize| format!("  and {n} more: run `serafd access verify` to see them");
        let room = MAX_MESSAGE.saturating_sub(message.len() + more(total).len());
        let shown = fitting(&lines, room);
        message.extend(lines[..shown].iter().map(String::as_str));
        if total > shown {
            message.push_str(&more(total - shown));
        }
        message.truncate(message.trim_end().len());
    }
    // The data is accepted, but the saved refusal could not be deleted (ADR 0029).
    if let Some(warning) = store.take_refusal_file_warning() {
        message.push('\n');
        message.push_str(&warning);
    }
    Ok(ok(store, message).with_body(encode_generation(new)))
}

/// Said after `access accept` when the data came from a restore and has job-token rows.
const RESTORED_RULES_NOTICE: &str = "these job-token rules come from the restored backup and may include rules removed since; remove the ones you no longer want with `serafd oidc trust rm ID`; `serafd oidc trust ls` shows their ids:";

fn access_reset(store: &Store, generation: u64) -> Reply {
    let current = match access_wire(store, &store.access_status()) {
        AccessWire::Verified { generation: g, .. } | AccessWire::Failed(g) => g,
        AccessWire::Empty | AccessWire::Sealed => 0,
    };
    if generation != current {
        return Err(Response::new(
            Status::Conflict,
            WireState::from(store.state()),
            format!(
                "the access data is at generation {current}, not {generation}: run \
                 `serafd access reset` again"
            ),
        ));
    }
    let outcome = store.reset_access().map_err(|e| match &e {
        // The file itself is damaged: a reset cannot change a file that cannot be read.
        AccessError::Store(error) if error.is_damaged_file() => Response::new(
            Status::Error,
            WireState::from(store.state()),
            format!(
                "the database file is damaged ({}), so nothing was changed: stop whoever can write to the volume, then restore a backup into a new volume",
                error.detail()
            ),
        ),
        AccessError::Store(StoreError::File(seraf_store::FileProblem::Unreadable(error))) => {
            Response::new(
                Status::Error,
                WireState::from(store.state()),
                format!(
                    "the database file is damaged ({error}), so nothing was changed: stop whoever can write to the volume, then restore a backup into a new volume"
                ),
            )
        }
        _ => refuse(store, &e, None),
    })?;
    ca::refresh(store);
    let mut message = format!(
        "access data reset: all identities, rules, protected environments, certificates, \
         tokens and job-token issuers, mappings and policies were deleted, the variables were kept; generation {}",
        outcome.generation
    );
    if let Some(notice) = outcome.notice() {
        message.push('\n');
        message.push_str(&notice);
    }
    if let Some(warning) = store.take_refusal_file_warning() {
        message.push('\n');
        message.push_str(&warning);
    }
    let (page, next) = store.reset_names_page(0, MAX_RESET_NAMES);
    let next = next.and_then(|n| u32::try_from(n).ok());
    Ok(ok(store, message).with_body(encode_reset_body(outcome.generation, &page, next)))
}

/// A page of the names the last reset listed. A start beyond the last line is an empty last page,
/// never an error.
fn reset_names(store: &Store, start: u32) -> Response {
    let from = usize::try_from(start).unwrap_or(usize::MAX);
    let (page, next) = store.reset_names_page(from, MAX_RESET_NAMES);
    let next = next.and_then(|n| u32::try_from(n).ok());
    ok(store, "names of the last reset").with_body(encode_reset_body(0, &page, next))
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

fn access_wire(store: &Store, status: &AccessStatus) -> AccessWire {
    match status {
        AccessStatus::Sealed => AccessWire::Sealed,
        AccessStatus::Empty => AccessWire::Empty,
        AccessStatus::Verified { generation } => AccessWire::Verified {
            generation: *generation,
            // The time is read from the database; a failure only leaves it out.
            changed_at: store.access_changed_at().ok().flatten(),
        },
        AccessStatus::Failed(report) => AccessWire::Failed(report.generation.unwrap_or(0)),
    }
}

fn ca_wire(store: &Store) -> CaWire {
    if store.state() != SealState::Unsealed {
        return CaWire::Unknown;
    }
    match ca::cached(store) {
        None => CaWire::Unknown,
        Some(CaState::Missing) => CaWire::Missing,
        Some(CaState::Ready(summary)) => CaWire::Ready {
            pin: summary.pin.to_string(),
            not_after: summary.not_after,
        },
        Some(CaState::Damaged(why)) => CaWire::Damaged(why),
    }
}

/// Whether the runner API listens, and if not why not. Without a running runner API (in
/// tests) it never listens, and the reason says which condition would also keep it closed.
fn listener(
    store: &Store,
    api: Option<&ListenerStatus>,
    access: AccessWire,
    ca: &CaWire,
) -> Listener {
    Listener::Closed(if store.state() != SealState::Unsealed {
        ListenerReason::Sealed
    } else if matches!(access, AccessWire::Failed(_)) {
        ListenerReason::AccessFailed
    } else if matches!(ca, CaWire::Missing | CaWire::Unknown) {
        ListenerReason::NoCa
    } else if matches!(ca, CaWire::Damaged(_)) {
        ListenerReason::CaDamaged
    } else if let Some(api) = api {
        return api.get();
    } else {
        ListenerReason::NotStarted
    })
}

/// The status answer: "ok", and the record of what `status` shows beyond the seal state.
/// It compares the access data with the database file and decrypts nothing.
/// [`status`] with the state of the runner API.
pub(crate) fn status_with(store: &Store, api: Option<&ListenerStatus>) -> Response {
    // Compared with the file first, so "verified" is never said from memory alone (ADR 0029).
    let checked = store.check_access_file();
    let in_use = access_wire(store, &store.access_status());
    let access = match (checked, in_use) {
        // The data stays in use, but nothing confirms it now: `access verify` tells the error.
        (Err(e), AccessWire::Verified { generation, .. }) => {
            error!("status could not compare the access data with the database file: {e}");
            AccessWire::Failed(generation)
        }
        (_, access) => access,
    };
    let ca = ca_wire(store);
    let listener = listener(store, api, in_use, &ca);
    // The list of CAs is read from the stored certificates; no key is decrypted.
    let cas = if store.state() == SealState::Unsealed {
        ca::list(store, ca::now_secs()).unwrap_or_else(|e| {
            // Not an empty list: `status` then shows no CA lines, and the log says why.
            error!("cannot list the CAs: {e}");
            Vec::new()
        })
    } else {
        Vec::new()
    };
    let variables = super::vars::counts(store, ca::now_secs());
    let info = StatusInfo {
        access,
        ca,
        listener,
        cas,
        variables,
        // A clock jump the scheduler or the unseal check saw, shown until the next unseal.
        clock_warning: store.clock_warning(),
    };
    ok(store, "ok").with_body(info.encode())
}

/// The record for `ca init` and `ca show`.
pub(crate) fn ca_body(summary: &ca::CaSummary) -> Vec<u8> {
    CaInfo {
        pin: summary.pin.to_string(),
        not_after: summary.not_after,
    }
    .encode()
    .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::assert_is_empty)]
mod tests {
    use std::io;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use seraf_core::{Context, EnvironmentName, RepositorySlug};
    use seraf_pki::{StoredToken, TokenBinding, UnixTime};
    use seraf_store::{
        AuditEvent, DenyReason, KdfParams, NewCertificate, Passphrase, PresentedCertificate,
        RecoveryKey,
    };
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;
    use crate::control::records::{
        decode_envs, decode_generation, decode_identities, decode_reset_body, decode_rules,
    };
    use crate::control::server::dispatch;

    const PW: &[u8] = b"a long enough test passphrase";
    const DAY: i64 = 86_400;

    fn kdf() -> KdfParams {
        KdfParams::insecure_for_tests()
    }

    fn name(s: &str) -> IdentityName {
        IdentityName::new(s).unwrap()
    }

    fn repo(s: &str) -> RepositorySlug {
        RepositorySlug::new(s).unwrap()
    }

    fn envn(s: &str) -> EnvironmentName {
        EnvironmentName::new(s).unwrap()
    }

    fn send(store: &Store, req: Request) -> Response {
        dispatch(store, kdf(), req)
    }

    fn send_ok(store: &Store, req: Request) -> Response {
        let resp = send(store, req);
        assert!(resp.status == Status::Ok, "expected an ok response");
        resp
    }

    /// An initialized, unsealed store with its CA.
    fn ready() -> Store {
        let store = Store::open_in_memory().unwrap();
        init(&store);
        store
    }

    fn init(store: &Store) {
        let key = RecoveryKey::generate().unwrap();
        send_ok(
            store,
            Request::Init {
                passphrase: Zeroizing::new(PW.to_vec()),
                recovery_key: Zeroizing::new(key.to_text().expose_secret().as_bytes().to_vec()),
            },
        );
    }

    fn add(store: &Store, who: &str, personal: bool) -> Response {
        send(
            store,
            Request::IdentityAdd {
                name: name(who),
                kind: if personal {
                    IdentityKind::Personal
                } else {
                    IdentityKind::Runner
                },
            },
        )
    }

    fn rule_for(r: Option<&str>, e: Option<&str>, allow_protected: bool) -> Rule {
        Rule::Environment {
            repository: r.map_or(Pattern::Any, |s| Pattern::Exact(repo(s))),
            environment: e.map_or(Pattern::Any, |s| Pattern::Exact(envn(s))),
            allow_protected,
        }
    }

    fn generation(store: &Store) -> u64 {
        match store.access_status() {
            AccessStatus::Verified { generation } => generation,
            other => panic!("the access data is not verified: {other:?}"),
        }
    }

    fn status_info(store: &Store) -> StatusInfo {
        let resp = send_ok(store, Request::Status);
        StatusInfo::decode(&resp.body).unwrap()
    }

    fn last_audit(store: &Store) -> AuditEvent {
        store.audit_events(1).unwrap().remove(0)
    }

    /// A file store with one identity, flipped in the file so its row no longer matches
    /// its MAC, opened and unsealed again.
    fn tampered(dir: &Path) -> Store {
        let path = dir.join("seraf.db");
        {
            let store = Store::open(&path).unwrap();
            init(&store);
            add(&store, "ci-1", false);
        }
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute("UPDATE identities SET kind = 3 - kind", [])
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        send_ok(&store, Request::Unseal(Zeroizing::new(PW.to_vec())));
        store
    }

    // ---- test 35: the commands ----

    #[test]
    fn identities_rules_and_environments_through_the_commands() {
        let store = ready();
        let r = add(&store, "ci-1", false);
        assert!(r.status == Status::Ok, "expected an ok response");
        assert!(r.message.contains("ci-1"), "unexpected response message");
        let again = add(&store, "ci-1", false);
        assert_eq!(again.status, Status::Conflict);
        assert!(
            again.message.contains("serafd identity ls"),
            "unexpected response message"
        );
        assert_eq!(add(&store, "ayse", true).status, Status::Ok);

        let list = send_ok(&store, Request::IdentityList);
        let identities = decode_identities(&list.body).unwrap();
        let rows: Vec<_> = identities
            .iter()
            .map(|e| (e.name.to_string(), e.kind, e.status, e.verified))
            .collect();
        assert_eq!(
            rows,
            [
                (
                    "ayse".to_owned(),
                    IdentityKind::Personal,
                    seraf_store::IdentityStatus::Pending,
                    true
                ),
                (
                    "ci-1".to_owned(),
                    IdentityKind::Runner,
                    seraf_store::IdentityStatus::Pending,
                    true
                ),
            ]
        );

        let rule = rule_for(Some("web"), Some("prod"), false);
        let added = send_ok(
            &store,
            Request::RuleAdd {
                identity: name("ci-1"),
                rule: rule.clone(),
            },
        );
        assert!(!RuleReply::decode(&added.body).unwrap().warned);
        let rules = decode_rules(&send_ok(&store, Request::RuleList(None)).body).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].identity, name("ci-1"));
        assert_eq!(rules[0].rule, rule);
        let one = send_ok(&store, Request::RuleList(Some(name("ayse"))));
        assert!(decode_rules(&one.body).unwrap().is_empty());
        let unknown = send(&store, Request::RuleList(Some(name("nobody"))));
        assert_eq!(unknown.status, Status::NotFound);
        assert!(
            unknown.message.contains("serafd identity ls"),
            "unexpected response message"
        );
        let removed = send_ok(
            &store,
            Request::RuleDelete {
                identity: name("ci-1"),
                rule: rule.clone(),
            },
        );
        assert!(
            removed.message.contains("removed"),
            "unexpected response message"
        );
        let gone = send(
            &store,
            Request::RuleDelete {
                identity: name("ci-1"),
                rule,
            },
        );
        assert_eq!(gone.status, Status::NotFound);
        assert!(
            gone.message.contains("serafd rule ls"),
            "unexpected response message"
        );

        // Protecting works for names that do not exist, and says nothing about them.
        let protect = |on| Request::EnvProtect {
            protect: on,
            repository: repo("web"),
            environment: envn("prod"),
        };
        send_ok(&store, protect(true));
        let envs = decode_envs(&send_ok(&store, Request::EnvList).body).unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(
            (
                envs[0].repository.to_string(),
                envs[0].environment.to_string()
            ),
            ("web".to_owned(), "prod".to_owned())
        );
        let twice = send_ok(&store, protect(true));
        assert!(
            twice.message.contains("already"),
            "unexpected response message"
        );
        send_ok(&store, protect(false));
        assert!(
            decode_envs(&send_ok(&store, Request::EnvList).body)
                .unwrap()
                .is_empty()
        );

        // Revoke, then delete.
        send_ok(&store, Request::IdentityRevoke(name("ci-1")));
        let listed = decode_identities(&send_ok(&store, Request::IdentityList).body).unwrap();
        assert!(listed.iter().any(|e| e.name == name("ci-1")
            && e.status == seraf_store::IdentityStatus::Revoked));
        send_ok(&store, Request::IdentityDelete(name("ci-1")));
        let missing = send(&store, Request::IdentityRevoke(name("ci-1")));
        assert_eq!(missing.status, Status::NotFound);
        assert!(
            missing.message.contains("serafd identity ls"),
            "unexpected response message"
        );
    }

    #[test]
    fn a_sealed_or_uninitialized_store_refuses_every_access_command() {
        let uninitialized = Store::open_in_memory().unwrap();
        let sealed = ready();
        sealed.seal();
        for store in [&uninitialized, &sealed] {
            for req in [
                Request::IdentityList,
                Request::RuleList(None),
                Request::EnvList,
                Request::AccessVerify { start: None },
                Request::AccessReset { generation: 0 },
                Request::IdentityAdd {
                    name: name("a"),
                    kind: IdentityKind::Runner,
                },
                Request::TokenCreate {
                    identity: name("a"),
                    ttl_secs: 900,
                },
            ] {
                let resp = send(store, req);
                assert_eq!(
                    resp.status,
                    Status::InvalidState,
                    "unexpected response message"
                );
                assert!(
                    resp.message.contains("serafd unseal") || resp.message.contains("serafd init"),
                    "unexpected response message"
                );
            }
        }
    }

    #[test]
    fn refusals_name_a_next_step_and_never_show_debug_text() {
        let store = ready();
        let bad_ttl = send(
            &store,
            Request::TokenCreate {
                identity: name("x"),
                ttl_secs: 1,
            },
        );
        let mut messages = vec![bad_ttl.message];
        for req in [
            Request::IdentityRevoke(name("x")),
            Request::IdentityDelete(name("x")),
            Request::RuleList(Some(name("x"))),
            Request::TokenCreate {
                identity: name("x"),
                ttl_secs: 900,
            },
            Request::AccessAccept {
                generation: 1,
                fingerprint: "ab".into(),
            },
        ] {
            let resp = send(&store, req);
            assert_ne!(resp.status, Status::Ok);
            messages.push(resp.message);
        }
        for m in messages {
            assert!(m.contains("serafd") || m.contains("--ttl"), "{m}");
            for bad in ["Error(", "Store(", "Access(", "{ ", "Some("] {
                assert!(!m.contains(bad), "{m}");
            }
        }
    }

    // ---- test 36: token create ----

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn unix(secs: i64) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(secs).unwrap()))
    }

    fn token_of(resp: &Response) -> TokenReply {
        TokenReply::decode(&resp.body).unwrap()
    }

    #[test]
    fn a_token_is_returned_once_and_only_its_id_and_verifier_are_stored() {
        let log = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let store = ready();
            add(&store, "ci-1", false);
            let resp = send_ok(
                &store,
                Request::TokenCreate {
                    identity: name("ci-1"),
                    ttl_secs: 900,
                },
            );
            let reply = token_of(&resp);
            let text = reply.token.as_str();
            assert!(text.starts_with("seraf_enr_"));
            // Nowhere but the body.
            assert!(!resp.message.contains(text));
            assert!(!format!("{resp:?}").contains(text));
            assert!(!format!("{reply:?}").contains(text));
            assert!(resp.message.contains("ci-1"), "unexpected response message");
            let audit = last_audit(&store);
            assert!(!audit.detail.contains(text) && !audit.action.contains(text));
            // The store has the id and a verifier that this token satisfies, and nothing else of it.
            let token = EnrollmentToken::parse(text.as_bytes()).unwrap();
            let (stored, info) = store
                .enrollment_token(token.id().to_bytes())
                .unwrap()
                .unwrap();
            assert_eq!(info.name, name("ci-1"));
            assert_eq!(stored.used_at, None);
            let mac = TokenMacKey::from_bytes(store.enrollment_token_key().unwrap().as_bytes());
            let binding = TokenBinding {
                identity: stored.identity_id,
                kind: stored.kind,
                expires_at: unix(stored.expires_at),
            };
            let row = StoredToken {
                verifier: seraf_pki::TokenVerifier::from_bytes(*stored.verifier.expose()),
                binding,
                used_at: None,
            };
            let now = unix(stored.created_at);
            assert!(token.check(&mac, &row, now).is_ok());
            assert_eq!(reply.expires_at, stored.expires_at);
            assert_eq!(stored.expires_at - stored.created_at, 900);
            assert!(reply.pin.starts_with("sha256:"));
            assert!(reply.server_name.is_empty());

            // A second token replaces the unused first one.
            let second = token_of(&send_ok(
                &store,
                Request::TokenCreate {
                    identity: name("ci-1"),
                    ttl_secs: 3600,
                },
            ));
            assert!(second.token.as_str().ne(text));
            assert!(
                store
                    .enrollment_token(token.id().to_bytes())
                    .unwrap()
                    .is_none()
            );
            let new_id = EnrollmentToken::parse(second.token.as_bytes())
                .unwrap()
                .id();
            assert!(store.enrollment_token(new_id.to_bytes()).unwrap().is_some());

            // The daemon's server name travels with the token.
            let named = handle(
                &store,
                Some("ci.example.org"),
                Request::TokenCreate {
                    identity: name("ci-1"),
                    ttl_secs: 900,
                },
            );
            assert_eq!(token_of(&named).server_name, "ci.example.org");
            let logged = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            for t in [text, second.token.as_str(), token_of(&named).token.as_str()] {
                assert!(!logged.contains(t), "a token reached the log");
                // Nor the secret part of it.
                assert!(
                    !logged.contains(&t["seraf_enr_".len()..]),
                    "a token reached the log"
                );
            }
        });
    }

    #[test]
    fn the_token_lifetime_has_bounds() {
        let store = ready();
        add(&store, "ci-1", false);
        for ttl in [0, 1, 59, 86_401, u32::MAX] {
            let resp = send(
                &store,
                Request::TokenCreate {
                    identity: name("ci-1"),
                    ttl_secs: ttl,
                },
            );
            assert_eq!(resp.status, Status::BadRequest, "{ttl}");
            assert_eq!(resp.message, TTL_MESSAGE);
            assert!(resp.body.is_empty());
        }
        for ttl in [60, 900, 86_400] {
            let resp = send_ok(
                &store,
                Request::TokenCreate {
                    identity: name("ci-1"),
                    ttl_secs: ttl,
                },
            );
            let reply = token_of(&resp);
            assert!(reply.expires_at > 0);
        }
        // Nothing was stored for the refused ones: the last token is the 86400 s one.
        let unknown = send(
            &store,
            Request::TokenCreate {
                identity: name("nobody"),
                ttl_secs: 900,
            },
        );
        assert_eq!(unknown.status, Status::NotFound);
        assert!(
            unknown.message.contains("serafd identity"),
            "unexpected response message"
        );
        assert!(unknown.body.is_empty());
    }

    #[test]
    fn a_revoked_identity_can_get_a_token_and_a_missing_ca_says_how_to_make_one() {
        let store = ready();
        add(&store, "ci-1", false);
        send_ok(&store, Request::IdentityRevoke(name("ci-1")));
        // A revoked identity comes back by enrolling again with a new token.
        let resp = send_ok(
            &store,
            Request::TokenCreate {
                identity: name("ci-1"),
                ttl_secs: 900,
            },
        );
        assert!(!resp.body.is_empty());

        // No CA: a store made before the CA existed.
        let bare = Store::open_in_memory().unwrap();
        bare.initialize(
            &Passphrase::from_bytes(PW).unwrap(),
            &RecoveryKey::generate().unwrap(),
            kdf(),
        )
        .unwrap();
        crate::ca::check_after_unseal(&bare);
        add(&bare, "ci-1", false);
        let resp = send(
            &bare,
            Request::TokenCreate {
                identity: name("ci-1"),
                ttl_secs: 900,
            },
        );
        assert_eq!(resp.status, Status::NotFound);
        assert!(
            resp.message.contains("serafd ca init"),
            "unexpected response message"
        );
    }

    // ---- test 37: personal identities and protected environments ----

    fn peer() -> SocketAddr {
        "127.0.0.1:4000".parse().unwrap()
    }

    #[test]
    fn a_personal_identity_with_an_exact_rule_to_a_protected_environment_is_warned_and_denied() {
        let store = ready();
        add(&store, "ayse", true);
        add(&store, "ci-1", false);
        let protect = Request::EnvProtect {
            protect: true,
            repository: repo("web"),
            environment: envn("prod"),
        };
        send_ok(&store, protect);
        let exact = rule_for(Some("web"), Some("prod"), false);
        let warned = |who: &str, rule: &Rule| {
            let resp = send_ok(
                &store,
                Request::RuleAdd {
                    identity: name(who),
                    rule: rule.clone(),
                },
            );
            (RuleReply::decode(&resp.body).unwrap().warned, resp.message)
        };
        let (flag, message) = warned("ayse", &exact);
        assert!(flag);
        assert_eq!(
            message,
            "rule added, but identity `ayse` is personal and `web/prod` is protected: it \
             reaches that environment only with --allow-protected"
        );
        // Not for a runner, not for another environment, not for a wildcard, not with the allowance.
        assert!(!warned("ci-1", &exact).0);
        assert!(!warned("ayse", &rule_for(Some("web"), Some("dev"), false)).0);
        assert!(!warned("ayse", &rule_for(Some("web"), None, false)).0);
        assert!(!warned("ayse", &rule_for(Some("web"), Some("prod"), true)).0);
        send_ok(
            &store,
            Request::RuleDelete {
                identity: name("ayse"),
                rule: rule_for(Some("web"), Some("prod"), true),
            },
        );

        // And the store denies it when the identity asks.
        let info = store
            .list_identities()
            .unwrap()
            .into_iter()
            .find(|i| i.name == name("ayse"))
            .unwrap();
        let now = ca::now_secs();
        store
            .put_enrollment_token(
                &name("ayse"),
                [7; 10],
                &[9; 32],
                IdentityKind::Personal,
                now,
                now + 900,
            )
            .unwrap();
        let cert = NewCertificate {
            serial: [3; 16],
            ca_id: ca::FIRST_CA_ID,
            issued_at: now,
            not_after: now + 30 * DAY,
        };
        store
            .complete_enrollment([7; 10], &cert, now, peer())
            .unwrap();
        let presented = PresentedCertificate {
            identity: info.id,
            kind: IdentityKind::Personal,
            serial: cert.serial,
            not_after: cert.not_after,
            issuer_fingerprint: seraf_store::ca_certificate_fingerprint(
                &store.ca_records().unwrap()[0].cert_der,
            ),
        };
        let principal = store.authenticate(&presented, now + 1, peer()).unwrap();
        let ctx = Context {
            repository: repo("web"),
            environment: Some(envn("prod")),
        };
        assert!(matches!(
            store.read_variables(&principal, &ctx, true, &[], peer()),
            Err(AccessError::ContextDenied(DenyReason::PersonalNeedsAllow))
        ));
    }

    // ---- a job identity cannot be made yet ----

    #[test]
    fn a_raw_frame_with_the_job_kind_is_refused_before_any_write() {
        use crate::control::protocol::{read_request, write_request};

        let store = ready();
        add(&store, "before", false);
        let (generation_before, audits_before) =
            (generation(&store), store.audit_events(1000).unwrap().len());
        let mut frame = Vec::new();
        write_request(
            &mut frame,
            &Request::IdentityAdd {
                name: name("ci-job"),
                kind: IdentityKind::Runner,
            },
        )
        .unwrap();
        // The kind is the last byte of the payload.
        *frame.last_mut().unwrap() = IdentityKind::Job.code();
        let request = read_request(&mut frame.as_slice()).unwrap();
        assert!(matches!(
            request,
            Request::IdentityAdd {
                kind: IdentityKind::Job,
                ..
            }
        ));
        let resp = send(&store, request);
        assert!(resp.status == Status::BadRequest, "expected a bad request");
        assert!(resp.message.contains("job identities"), "{}", resp.message);
        assert_eq!(generation(&store), generation_before);
        assert_eq!(store.audit_events(1000).unwrap().len(), audits_before);
        let listed = send_ok(&store, Request::IdentityList);
        let entries = decode_identities(&listed.body).unwrap();
        assert!(entries.iter().all(|e| e.name != name("ci-job")));
    }

    // ---- a stored job identity ----

    #[test]
    fn a_token_is_refused_for_a_stored_active_job_and_nothing_is_written() {
        let store = ready();
        store.store_job_for_tests("ci-job");
        let (generation_before, audits_before) =
            (generation(&store), store.audit_events(1000).unwrap().len());
        let resp = send(
            &store,
            Request::TokenCreate {
                identity: name("ci-job"),
                ttl_secs: 900,
            },
        );
        assert!(resp.status == Status::NotFound, "{}", resp.message);
        assert!(resp.message.contains("job identities"), "{}", resp.message);
        assert_eq!(generation(&store), generation_before);
        assert_eq!(store.audit_events(1000).unwrap().len(), audits_before);
        assert!(store.enrollment_token([0; 10]).unwrap().is_none());
    }

    // ---- test 38: audit entries carry the generation ----

    #[test]
    fn every_change_is_audited_with_its_generation() {
        let store = ready();
        let changes = [
            Request::IdentityAdd {
                name: name("ci-1"),
                kind: IdentityKind::Runner,
            },
            Request::RuleAdd {
                identity: name("ci-1"),
                rule: rule_for(Some("web"), None, false),
            },
            Request::EnvProtect {
                protect: true,
                repository: repo("web"),
                environment: envn("prod"),
            },
            Request::TokenCreate {
                identity: name("ci-1"),
                ttl_secs: 900,
            },
            Request::EnvProtect {
                protect: false,
                repository: repo("web"),
                environment: envn("prod"),
            },
            Request::RuleDelete {
                identity: name("ci-1"),
                rule: rule_for(Some("web"), None, false),
            },
            Request::IdentityRevoke(name("ci-1")),
            Request::IdentityDelete(name("ci-1")),
        ];
        let mut seen = Vec::new();
        for req in changes {
            let before = generation(&store);
            send_ok(&store, req);
            let after = generation(&store);
            assert!(after > before);
            let event = last_audit(&store);
            assert!(
                event.detail.ends_with(&format!("; generation {after}")),
                "{} {}",
                event.action,
                event.detail
            );
            seen.push(event.action);
        }
        // Each kind of change has its own action.
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), seen.len(), "{seen:?}");
        // Reading changes nothing and writes nothing.
        let count = store.audit_events(1000).unwrap().len();
        let g = generation(&store);
        send_ok(&store, Request::IdentityList);
        send_ok(&store, Request::RuleList(None));
        send_ok(&store, Request::EnvList);
        send_ok(&store, Request::Status);
        assert_eq!(store.audit_events(1000).unwrap().len(), count);
        assert_eq!(generation(&store), g);
        // Reset and accept are audited with theirs too.
        let reset = send_ok(
            &store,
            Request::AccessReset {
                generation: generation(&store),
            },
        );
        let g = decode_reset_body(&reset.body).unwrap().0;
        assert!(
            last_audit(&store)
                .detail
                .ends_with(&format!("generation {g}")),
            "{}",
            last_audit(&store).detail
        );
        let dir = tempfile::tempdir().unwrap();
        let broken = tampered(dir.path());
        let (generation, fingerprint) = verify_numbers(&broken);
        let accepted = send_ok(
            &broken,
            Request::AccessAccept {
                generation,
                fingerprint,
            },
        );
        let g = decode_generation(&accepted.body).unwrap();
        assert!(
            last_audit(&broken)
                .detail
                .ends_with(&format!("generation {g}")),
            "{}",
            last_audit(&broken).detail
        );
    }

    // ---- test 39: status ----

    #[test]
    fn status_shows_the_access_state_the_ca_and_the_listener() {
        let store = Store::open_in_memory().unwrap();
        let info = StatusInfo::decode(&send(&store, Request::Status).body).unwrap();
        assert_eq!(info.access, AccessWire::Sealed);
        assert_eq!(info.listener, Listener::Closed(ListenerReason::Sealed));
        assert!(!info.access_failed());

        init(&store);
        let info = status_info(&store);
        // The CA is the first thing in the access data.
        assert!(matches!(
            info.access,
            AccessWire::Verified {
                generation: 1,
                changed_at: Some(_)
            }
        ));
        assert!(matches!(info.ca, CaWire::Ready { .. }));
        assert_eq!(info.listener, Listener::Closed(ListenerReason::NotStarted));
        let lines = info.lines(ca::now_secs()).join("\n");
        assert!(lines.contains("access:"), "{lines}");
        assert!(lines.contains("ca: active   ca 1 sha256:"), "{lines}");
        assert!(lines.contains("runner API:"), "{lines}");

        add(&store, "ci-1", false);
        assert!(matches!(
            status_info(&store).access,
            AccessWire::Verified { generation: g, changed_at: Some(_) } if g == generation(&store)
        ));
        assert!(
            status_info(&store)
                .lines(0)
                .join("\n")
                .contains(&format!("generation {}", generation(&store)))
        );
        store.seal();
        let info = StatusInfo::decode(&send(&store, Request::Status).body).unwrap();
        assert_eq!(info.access, AccessWire::Sealed);
        assert_eq!(info.ca, CaWire::Unknown);
    }

    #[test]
    fn a_failed_check_shows_in_the_status_and_keeps_the_listener_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = tampered(dir.path());
        let info = status_info(&store);
        assert!(matches!(info.access, AccessWire::Failed(_)));
        assert!(info.access_failed());
        assert_eq!(
            info.listener,
            Listener::Closed(ListenerReason::AccessFailed)
        );
        let lines = info.lines(ca::now_secs()).join("\n");
        assert!(lines.contains("serafd access verify"), "{lines}");
        // A change is refused with the same advice; a list marks the rows as unverified.
        let resp = add(&store, "ci-9", false);
        assert_ne!(resp.status, Status::Ok);
        assert!(
            resp.message.contains("serafd access verify"),
            "unexpected response message"
        );
    }

    // ---- test 40: access verify, accept and reset ----

    /// The generation and fingerprint `access verify` prints for a failed check.
    fn verify_numbers(store: &Store) -> (u64, String) {
        let resp = send(store, Request::AccessVerify { start: None });
        assert_eq!(
            resp.status,
            Status::AccessFailed,
            "unexpected response message"
        );
        let text = String::from_utf8(resp.body.to_vec()).unwrap();
        let find = |prefix: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(prefix))
                .unwrap_or_else(|| panic!("no `{prefix}` line in {text}"))
                .trim()
                .to_owned()
        };
        (
            find("generation in the database: ").parse().unwrap(),
            find("fingerprint: "),
        )
    }

    #[test]
    fn verify_reports_a_good_and_a_bad_data_set() {
        let store = ready();
        let first = send_ok(&store, Request::AccessVerify { start: None });
        assert!(
            first.message.contains("generation 1"),
            "unexpected response message"
        );
        add(&store, "ci-1", false);
        let good = send_ok(&store, Request::AccessVerify { start: None });
        let text = String::from_utf8(good.body.to_vec()).unwrap();
        // Each CA row is listed with its pin, so a restored backup can be recognised.
        assert!(text.contains("CAs:\n  ca 1 active sha256:"), "{text}");
        assert!(
            good.message
                .contains(&format!("generation {}", generation(&store)))
        );
        assert!(text.contains("everything verifies"), "{text}");
        assert!(text.contains("identities 1"), "{text}");

        let dir = tempfile::tempdir().unwrap();
        let broken = tampered(dir.path());
        let bad = send(&broken, Request::AccessVerify { start: None });
        assert_eq!(bad.status, Status::AccessFailed);
        // While the check fails the CA rows are not read, and the text says so.
        let bad_text = String::from_utf8(bad.body.to_vec()).unwrap();
        assert!(
            bad_text.contains("CAs: not listed while the check fails"),
            "{bad_text}"
        );
        assert!(
            bad.message.contains("serafd access accept"),
            "unexpected response message"
        );
        let text = String::from_utf8(bad.body.to_vec()).unwrap();
        assert!(text.contains("rows that failed their check"), "{text}");
        assert!(text.contains("identities"), "{text}");
        assert!(text.contains("fingerprint: "), "{text}");
    }

    /// 205 identities and one rule that fail their check: the plain check shows 200 rows, so it
    /// shows no fingerprint, and `--all` lists the rule too, in pages.
    fn many_failed(dir: &Path) -> Store {
        let path = dir.join("seraf.db");
        {
            let store = Store::open(&path).unwrap();
            init(&store);
            for i in 0..205 {
                add(&store, &format!("ci-{i:03}"), false);
            }
            send_ok(
                &store,
                Request::RuleAdd {
                    identity: name("ci-000"),
                    rule: Rule::Repository(Pattern::Exact(repo("web"))),
                },
            );
        }
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute("UPDATE identities SET kind = 3 - kind", [])
                .unwrap();
            conn.execute("UPDATE access_rules SET repository = 'api'", [])
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        send_ok(&store, Request::Unseal(Zeroizing::new(PW.to_vec())));
        store
    }

    fn page(store: &Store, start: u32) -> (Response, String, String) {
        let resp = send(store, Request::AccessVerify { start: Some(start) });
        let text = String::from_utf8(resp.body.to_vec()).unwrap();
        let token = text
            .lines()
            .find_map(|l| l.strip_prefix(PAGE_TOKEN))
            .unwrap()
            .to_owned();
        (resp, text, token)
    }

    #[test]
    fn rows_that_are_not_shown_leave_out_the_fingerprint_and_all_lists_them_in_pages() {
        let dir = tempfile::tempdir().unwrap();
        let store = many_failed(dir.path());
        let plain = send(&store, Request::AccessVerify { start: None });
        let text = String::from_utf8(plain.body.to_vec()).unwrap();
        assert_eq!(plain.status, Status::AccessFailed);
        assert!(!text.contains("fingerprint: "), "{text}");
        assert!(!text.contains("--fingerprint"), "{text}");
        assert!(
            !plain.message.contains("serafd access accept"),
            "{}",
            plain.message
        );
        assert!(
            text.contains("6 more rows are not shown. Run `serafd access verify --all` to see every row. The fingerprint for `access accept` is printed only then."),
            "{text}"
        );
        assert!(!text.contains("\n  access_rules "), "the rule is not shown");
        assert!(
            plain.message.contains(
                "some rows are not shown: run `serafd access verify --all` and review every row, or run `serafd access reset` to start the access data over"
            ),
            "{}",
            plain.message
        );
        // The listing of every row: pages that end with the fingerprint, with the rule in one.
        let mut start = 0_u32;
        let mut tokens = Vec::new();
        let mut all = String::new();
        let last = loop {
            let (resp, text, token) = page(&store, start);
            tokens.push(token);
            all.push_str(&text);
            match resp.message.strip_prefix(PAGE_NEXT) {
                Some(next) => {
                    let next: u32 = next.parse().unwrap();
                    assert!(next > start && next <= 206, "{next}");
                    start = next;
                }
                None => break (resp, text),
            }
        };
        assert!(tokens.len() >= 2 && tokens.windows(2).all(|w| w[0] == w[1]));
        assert!(all.contains("\n  access_rules "), "{all}");
        assert_eq!(all.matches("\n  identities ").count(), 205);
        assert!(last.1.contains("fingerprint: "), "{}", last.1);
        assert!(
            last.0.message.contains("serafd access accept"),
            "{}",
            last.0.message
        );
        // The data changes between two pages: the token differs, and the command stops.
        let (first, _, token) = page(&store, 0);
        assert!(first.message.starts_with(PAGE_NEXT));
        store
            .execute_batch_for_tests(
                "UPDATE identities SET created_at = created_at + 1 WHERE name = 'ci-001'",
            )
            .unwrap();
        let (_, _, later) = page(&store, 200);
        assert_ne!(token, later);
        // A start after the last row is refused, not read.
        let far = send(
            &store,
            Request::AccessVerify {
                start: Some(u32::MAX),
            },
        );
        assert_eq!(far.status, Status::BadRequest);
        let at_end = send(&store, Request::AccessVerify { start: Some(206) });
        assert_ne!(at_end.status, Status::BadRequest);
    }

    /// A table the variables are looked up in that does not agree with its constraints stops
    /// the reset before it deletes a row, in the words of a damaged file.
    #[test]
    fn a_reset_that_finds_the_tables_disagree_says_so_in_full_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = Store::open(&path).unwrap();
        init(&store);
        store
            .execute_batch_for_tests(
                "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; \
                 INSERT OR IGNORE INTO repositories (slug, created_at) VALUES ('web', 1); \
                 INSERT INTO variables (scope, repository_id, environment_id, name, secured, \
                 current_version, created_at, updated_at) \
                 SELECT 2, (SELECT id FROM repositories WHERE slug = 'web'), 7, 'BROKEN', 0, 1, 1, 1; \
                 INSERT INTO variable_lifecycle (scope, repository, environment, name, enabled, \
                 expires_at, remind_mask, updated_at, mac) \
                 VALUES (2, 'web', '', 'GONE', 0, NULL, 0, 1, zeroblob(32)); \
                 PRAGMA ignore_check_constraints = OFF; PRAGMA foreign_keys = ON;",
            )
            .unwrap();
        let resp = send(&store, Request::AccessVerify { start: None });
        let text = String::from_utf8(resp.body.to_vec()).unwrap();
        let generation = text
            .lines()
            .find_map(|l| l.strip_prefix("generation in the database: "))
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap();
        let reply = send(&store, Request::AccessReset { generation });
        assert_eq!(reply.status, Status::Error);
        assert_eq!(
            reply.message,
            "the database file is damaged (its tables or indexes do not agree), so nothing was changed: stop whoever can write to the volume, then restore a backup into a new volume"
        );
    }

    #[test]
    fn a_reset_lists_every_disabled_variable_in_pages_and_never_cuts_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = Store::open(&path).unwrap();
        init(&store);
        // Rows with a wrong check value and long names: more than one page of them.
        store
            .execute_batch_for_tests(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6000) \
                 INSERT INTO variable_lifecycle (scope, repository, environment, name, enabled, \
                 expires_at, remind_mask, updated_at, mac) \
                 SELECT 2, 'web', '', 'V_' || printf('%05d', i) || '_' || \
                 replace(hex(zeroblob(50)), '0', 'x'), 0, NULL, 0, 1, zeroblob(32) FROM n;",
            )
            .unwrap();
        // The variables they belong to are stored (with no version), so the rows are kept.
        store
            .execute_batch_for_tests(
                "INSERT OR IGNORE INTO repositories (slug, created_at) VALUES ('web', 1); \
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6000) \
                 INSERT INTO variables (scope, repository_id, environment_id, name, secured, \
                 current_version, created_at, updated_at) \
                 SELECT 2, (SELECT id FROM repositories WHERE slug = 'web'), NULL, \
                 'V_' || printf('%05d', i) || '_' || replace(hex(zeroblob(50)), '0', 'x'), \
                 0, 1, 1, 1 FROM n;",
            )
            .unwrap();
        let (generation, _) = {
            let resp = send(&store, Request::AccessVerify { start: None });
            assert_eq!(resp.status, Status::AccessFailed);
            let text = String::from_utf8(resp.body.to_vec()).unwrap();
            let g = text
                .lines()
                .find_map(|l| l.strip_prefix("generation in the database: "))
                .unwrap()
                .trim()
                .parse::<u64>()
                .unwrap();
            (g, text)
        };
        let reset = send_ok(&store, Request::AccessReset { generation });
        let (_, mut next, first) = decode_reset_body(&reset.body).unwrap();
        let mut lines: Vec<String> = first.lines().map(str::to_owned).collect();
        let mut pages = 1;
        while let Some(start) = next {
            let resp = send_ok(&store, Request::AccessResetNames { start });
            let (_, n, text) = decode_reset_body(&resp.body).unwrap();
            assert!(n.is_none_or(|n| n > start));
            assert!(text.len() <= MAX_RESET_NAMES);
            lines.extend(text.lines().map(str::to_owned));
            next = n;
            pages += 1;
        }
        assert!(pages >= 2, "{pages}");
        // Every name is there, whole, once; the word that says some are left out is not.
        let names: Vec<&String> = lines.iter().filter(|l| l.contains("V_")).collect();
        assert_eq!(names.len(), 6000);
        assert!(names.iter().all(|l| l.trim().ends_with('x')));
        assert!(!lines.iter().any(|l| l.contains("more line")));
        assert!(lines.iter().any(|l| l == "variables that were disabled:"));
        // A start beyond the last line is an empty last page.
        let far = send_ok(
            &store,
            Request::AccessResetNames {
                start: u32::MAX - 1,
            },
        );
        let (_, n, text) = decode_reset_body(&far.body).unwrap();
        assert_eq!((n, text), (None, ""));
    }

    /// A few rows with long names full of control characters push later rows out of the text by
    /// bytes, with fewer rows than the count limit: the message must not offer `accept` then.
    #[test]
    fn rows_left_out_by_size_leave_out_the_accept_command_too() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = Store::open(&path).unwrap();
        init(&store);
        store
            .execute_batch_for_tests(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 120) \
                 INSERT INTO protected_environments (repository, environment, created_at, mac) \
                 SELECT 'r' || printf('%03d', i), \
                 replace(hex(zeroblob(255)), '00', char(1)), 1, zeroblob(32) FROM n;",
            )
            .unwrap();
        let resp = send(&store, Request::AccessVerify { start: None });
        assert_eq!(resp.status, Status::AccessFailed);
        let text = String::from_utf8(resp.body.to_vec()).unwrap();
        assert!(
            text.contains("more rows are not shown"),
            "{}",
            &text[text.len() - 600..]
        );
        for shown in [&text, &resp.message] {
            assert!(!shown.contains("--fingerprint"), "{shown}");
            assert!(!shown.contains("fingerprint: "), "{shown}");
        }
    }

    /// The token of a listing changes when one stored check value does, even if the fingerprint
    /// (made from recomputed values) and the counts stay.
    #[test]
    fn the_page_token_follows_the_stored_check_values() {
        let dir = tempfile::tempdir().unwrap();
        let store = many_failed(dir.path());
        let (_, _, before) = page(&store, 0);
        let (_, _, again) = page(&store, 200);
        assert_eq!(before, again);
        store
            .execute_batch_for_tests(
                "UPDATE identities SET mac = zeroblob(32) \
                 WHERE id = (SELECT max(id) FROM identities)",
            )
            .unwrap();
        let (_, _, after) = page(&store, 0);
        assert_ne!(before, after);
    }

    /// A genuine row before a planted one gets its stored check value fixed and a genuine row
    /// after it gets one broken, between page 1 and page 2: the counts and the fingerprint stay,
    /// the planted row moves from page 2 to page 1. The listing must stop.
    #[test]
    fn a_swap_of_two_stored_check_values_between_pages_stops_the_listing() {
        use crate::admin::{Stop, verify_all_with};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        {
            let store = Store::open(&path).unwrap();
            init(&store);
            for i in 0..205 {
                add(&store, &format!("ci-{i:03}"), false);
            }
        }
        let hex = |b: &[u8]| {
            use std::fmt::Write as _;
            b.iter().fold(String::new(), |mut s, x| {
                let _ = write!(s, "{x:02x}");
                s
            })
        };
        let (ids, g1_mac) = {
            let c = rusqlite::Connection::open(&path).unwrap();
            let mut stmt = c
                .prepare("SELECT id, mac FROM identities ORDER BY id")
                .unwrap();
            let rows: Vec<(Vec<u8>, Vec<u8>)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            // The first 201 rows fail: the 201st is the first of page 2.
            c.execute(
                "UPDATE identities SET mac = zeroblob(32) \
                 WHERE id IN (SELECT id FROM identities ORDER BY id LIMIT 201)",
                [],
            )
            .unwrap();
            (
                rows.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>(),
                rows[0].1.clone(),
            )
        };
        let store = Store::open(&path).unwrap();
        send_ok(&store, Request::Unseal(Zeroizing::new(PW.to_vec())));
        let mut calls = 0;
        let mut out = Vec::new();
        let result = verify_all_with(
            |start| {
                calls += 1;
                let resp = send(&store, Request::AccessVerify { start: Some(start) });
                if calls == 1 {
                    // After page 1: row 1 gets its right check value back, row 205 loses its.
                    store
                        .execute_batch_for_tests(&format!(
                            "UPDATE identities SET mac = x'{}' WHERE id = x'{}'; \
                             UPDATE identities SET mac = zeroblob(32) WHERE id = x'{}';",
                            hex(&g1_mac),
                            hex(&ids[0]),
                            hex(&ids[204]),
                        ))
                        .unwrap();
                }
                Ok(resp)
            },
            &mut out,
        );
        assert!(
            matches!(
                result,
                Err(Stop::Fail(text)) if text.contains("changed while it was listed")
            ),
            "{result:?}"
        );
        assert_eq!(calls, 2);
    }

    /// The order or the state of one job-token row that passes its check can change between
    /// two pages without changing the counts or the fingerprint: the token follows the list.
    #[test]
    fn the_page_token_follows_the_order_and_the_state_of_the_job_token_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        {
            let store = Store::open(&path).unwrap();
            init(&store);
            let job = store.store_job_for_tests("ci-job");
            store.store_job_token_rows_for_tests(job);
            store.store_more_policies_for_tests(job, 240);
            add(&store, "ci-1", false);
        }
        {
            let c = rusqlite::Connection::open(&path).unwrap();
            c.execute(
                "UPDATE identities SET kind = 3 - kind WHERE name = 'ci-1'",
                [],
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        send_ok(&store, Request::Unseal(Zeroizing::new(PW.to_vec())));
        let report = store.verify_access().unwrap();
        let token = page_token(&report);
        assert_eq!(token, page_token(&store.verify_access().unwrap()));
        // Two rows of the list change places.
        let mut moved = report.clone();
        moved.oidc_rows.swap(3, 4);
        assert_ne!(token, page_token(&moved));
        // One row passes its check and is proven current, where it was in doubt.
        let mut proven = report.clone();
        proven.oidc_rows[5].state = OidcRowState::Current;
        assert_ne!(token, page_token(&proven));
        // The listing itself stays the same size.
        assert_eq!(moved.oidc_rows.len(), report.oidc_rows.len());
    }

    /// A complete older copy verifies on its own. While the server refuses the data, the text
    /// must not say that everything verifies, and must show the differences.
    #[test]
    fn the_text_never_gives_an_all_clear_for_data_the_server_refuses() {
        let store = ready();
        add(&store, "ci-1", false);
        let mut report = store.verify_access().unwrap();
        assert!(report.is_ok() && report_text(&report).contains("everything verifies"));
        report.refused = true;
        report.differences_from_memory = Some(vec!["identities x: differs".to_owned()]);
        let text = report_text(&report);
        assert!(!text.contains("everything verifies"), "{text}");
        assert!(text.contains("identities x: differs"), "{text}");
        assert!(text.contains("do not seal or restart"), "{text}");
        assert!(
            text.contains(&format!("fingerprint: {}", report.fingerprint())),
            "{text}"
        );
    }

    /// Names in rows that failed their check are not trusted: they must not move the cursor or
    /// add lines of their own.
    #[test]
    fn text_from_the_rows_cannot_control_the_terminal() {
        let store = ready();
        let mut report = store.verify_access().unwrap();
        report.refused = true;
        let nasty = "web/\u{1b}[2J\neverything verifies\u{202e}\\";
        report.failed_rows = vec![(Table::ProtectedEnvironments, nasty.to_owned())];
        report.failed_details = vec![nasty.to_owned()];
        report.differences_from_memory = Some(vec![nasty.to_owned()]);
        let text = report_text(&report);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        assert!(text.lines().all(|l| l != "everything verifies"), "{text:?}");
        // A backslash stays as it is: some keys are escaped already.
        let shown = "web/\\u{1b}[2J\\neverything verifies\\u{202e}\\";
        assert_eq!(text.matches(shown).count(), 3, "{text:?}");
    }

    /// Planted rows with long names must not keep the next step and the fingerprint away.
    #[test]
    fn a_long_report_still_fits_and_ends_with_the_next_step() {
        let store = ready();
        let mut report = store.verify_access().unwrap();
        report.refused = true;
        let long = "\u{202e}".repeat(3000);
        report.failed_rows = vec![(Table::ProtectedEnvironments, long.clone()); 300];
        report.failed_details = vec![long.clone(); 300];
        report.differences_from_memory = Some(vec![long.clone(); 300]);
        report.oidc_rows = vec![
            seraf_store::OidcRowInfo {
                table: Table::OidcTrust,
                key: "k".into(),
                safe_id: "oidc_trust:0011223344556677".into(),
                state: seraf_store::OidcRowState::Changed,
                detail: long.into(),
            };
            300
        ];
        let text = report_text(&report);
        assert!(text.len() < MAX_BODY - 64 * 1024, "{}", text.len());
        // Rows are left out, so the next step is to list them all, and there is no fingerprint.
        assert!(text.contains("next step: ") && !text.contains("fingerprint: "));
        assert!(text.contains("more rows are not shown. Run `serafd access verify --all`"));
        assert!(text.contains(" more row(s) of oidc_trust not shown"));
    }

    #[test]
    fn more_than_200_differences_end_with_the_number_left() {
        let store = ready();
        let mut report = store.verify_access().unwrap();
        report.refused = true;
        report.differences_from_memory = Some(
            (0..205)
                .map(|i| format!("identities row{i}: differs"))
                .collect(),
        );
        let text = report_text(&report);
        assert!(text.contains("identities row199: differs"), "{text}");
        assert!(!text.contains("identities row200: differs"), "{text}");
        assert!(
            text.contains(
                "5 more rows are not shown. Run `serafd access verify --all` to see every row. The fingerprint for `access accept` is printed only then."
            ),
            "{text}"
        );
        assert!(!text.contains("fingerprint: "), "{text}");
        report.differences_from_memory = Some((0..200).map(|i| format!("row{i}")).collect());
        let all = report_text(&report);
        assert!(!all.contains(" more rows are not shown"), "{all}");
        assert!(all.contains("fingerprint: "), "{all}");
    }

    #[test]
    fn accept_after_a_restore_lists_the_job_token_rows_it_took() {
        use std::os::unix::fs::PermissionsExt;
        let live = tempfile::tempdir().unwrap();
        let store = Store::open(&live.path().join("seraf.db")).unwrap();
        init(&store);
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        let out =
            tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (backup, _) = store.backup_into(out.path(), false).unwrap();
        let restored = tempfile::tempdir().unwrap();
        let db = restored.path().join("seraf.db");
        seraf_store::restore(&mut std::fs::File::open(backup).unwrap(), &db).unwrap();
        let store = Store::open(&db).unwrap();
        send_ok(&store, Request::Unseal(Zeroizing::new(PW.to_vec())));
        let (generation, fingerprint) = verify_numbers(&store);
        let done = send_ok(
            &store,
            Request::AccessAccept {
                generation,
                fingerprint,
            },
        );
        let lines: Vec<&str> = done.message.lines().collect();
        assert!(
            lines[0].starts_with("access data accepted: generation "),
            "{lines:?}"
        );
        assert_eq!(
            lines[1],
            "these job-token rules come from the restored backup and may include rules removed since; remove the ones you no longer want with `serafd oidc trust rm ID`; `serafd oidc trust ls` shows their ids:"
        );
        // The rows as `access verify` prints them: the policy first, then mapping and issuer.
        // The notice takes so much of the 1 KiB message that the issuer is only counted.
        assert!(
            lines[2].contains("oidc_trust:") && lines[2].contains("refs/heads/main"),
            "{lines:?}"
        );
        assert!(lines[3].contains("oidc_repositories:"), "{lines:?}");
        assert_eq!(
            lines[4],
            "  and 1 more: run `serafd access verify` to see them"
        );
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert!(matches!(
            store.access_status(),
            AccessStatus::Verified { .. }
        ));
    }

    /// A message is cut at [`MAX_MESSAGE`] when it is sent, so the list must fit.
    #[test]
    fn accept_after_a_restore_counts_the_job_token_rows_that_do_not_fit() {
        use std::os::unix::fs::PermissionsExt;
        let live = tempfile::tempdir().unwrap();
        let store = Store::open(&live.path().join("seraf.db")).unwrap();
        init(&store);
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        store.store_more_policies_for_tests(job, 40);
        let out =
            tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (backup, _) = store.backup_into(out.path(), false).unwrap();
        let restored = tempfile::tempdir().unwrap();
        let db = restored.path().join("seraf.db");
        seraf_store::restore(&mut std::fs::File::open(backup).unwrap(), &db).unwrap();
        let store = Store::open(&db).unwrap();
        send_ok(&store, Request::Unseal(Zeroizing::new(PW.to_vec())));
        let (generation, fingerprint) = verify_numbers(&store);
        let done = send_ok(
            &store,
            Request::AccessAccept {
                generation,
                fingerprint,
            },
        );
        assert!(done.message.len() <= MAX_MESSAGE, "{}", done.message.len());
        let listed = done.message.matches("oidc_trust:").count();
        assert_ne!(listed, 0);
        // 41 policies, a mapping and an issuer.
        assert!(
            done.message.ends_with(&format!(
                "\n  and {} more: run `serafd access verify` to see them",
                43 - listed
            )),
            "{}",
            done.message
        );
    }

    #[test]
    fn the_job_token_list_shows_policies_first_and_counts_what_it_hides() {
        let store = ready();
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        store.store_more_policies_for_tests(job, 220);
        let report = store.verify_access().unwrap();
        let text = oidc_rows_text(&report, &[]);
        let lines: Vec<&str> = text.lines().skip(1).collect();
        // 221 policies, a mapping and an issuer: 200 lines of policies, then what is not shown.
        assert!(
            lines[..200].iter().all(|l| l.contains("oidc_trust:")),
            "{text}"
        );
        assert!(
            lines.contains(&"  and 21 more row(s) of oidc_trust not shown"),
            "{text}"
        );
        assert!(
            lines.contains(&"  and 1 more row(s) of oidc_repositories not shown"),
            "{text}"
        );
        assert!(
            lines.contains(&"  and 1 more row(s) of oidc_issuers not shown"),
            "{text}"
        );
        assert_eq!(lines.len(), 203, "{text}");
    }

    #[test]
    fn the_mapping_and_the_issuer_of_the_rows_shown_are_listed_after_them() {
        let store = ready();
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        store.store_more_policies_for_tests(job, 220);
        let report = store.verify_access().unwrap();
        let parents = oidc_parents(&store, &report);
        assert_eq!(parents.len(), 2, "{parents:?}");
        let text = oidc_rows_text(&report, &parents);
        let lines: Vec<&str> = text.lines().skip(1).collect();
        // 200 policies as before, then the issuer and the mapping with the same lines, and the
        // counts of what is still not shown.
        assert!(
            lines[..200].iter().all(|l| l.contains("oidc_trust:")),
            "{text}"
        );
        assert!(lines[200].contains("oidc_issuers:"), "{text}");
        assert!(lines[201].contains("oidc_repositories:"), "{text}");
        assert_eq!(lines[202], "  and 21 more row(s) of oidc_trust not shown");
        assert_eq!(lines.len(), 203, "{text}");
        // The same lines as they are anywhere else.
        for id in &parents {
            assert_eq!(
                lines
                    .iter()
                    .filter(|l| l.starts_with(&format!("  {id} ")))
                    .count(),
                1
            );
        }
        // Everything shown: nothing is added.
        let few = ready();
        let job = few.store_job_for_tests("ci-job");
        few.store_job_token_rows_for_tests(job);
        let report = few.verify_access().unwrap();
        assert!(oidc_parents(&few, &report).is_empty());
    }

    #[test]
    fn the_issuer_is_listed_even_if_every_policy_has_a_mapping_of_its_own() {
        let store = ready();
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        // 1,000 policies, one under each of 1,000 new mappings: 200 are shown, with 200 mappings
        // behind them, and only 100 parents are listed.
        store.store_planted_policies_for_tests(1_000, 1, false);
        let report = store.verify_access().unwrap();
        let parents = oidc_parents(&store, &report);
        assert!(parents.len() > MAX_PARENT_ROWS, "{}", parents.len());
        let text = oidc_rows_text(&report, &parents);
        let lines: Vec<&str> = text.lines().skip(1).collect();
        assert!(lines[200].contains("oidc_issuers:"), "{}", lines[200]);
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("  oidc_")).count(),
            200 + MAX_PARENT_ROWS
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("  oidc_issuers:"))
                .count(),
            1
        );
        // Every row is listed or counted.
        let more: usize = lines
            .iter()
            .filter_map(|l| {
                l.strip_prefix("  and ")?
                    .split(' ')
                    .next()?
                    .parse::<usize>()
                    .ok()
            })
            .sum();
        assert_eq!(more + 200 + MAX_PARENT_ROWS, report.oidc_rows.len());
    }

    #[test]
    fn a_row_that_is_not_current_is_listed_first_whatever_its_table() {
        let store = ready();
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        store.store_more_policies_for_tests(job, 220);
        let report = store.verify_access().unwrap();
        let untouched = oidc_rows_text(&report, &[]);
        for table in OIDC_TABLES {
            for state in [OidcRowState::Failed, OidcRowState::InDoubt] {
                let mut report = report.clone();
                // The row of the table that is listed last.
                let at = report
                    .oidc_rows
                    .iter()
                    .rposition(|r| r.table == table)
                    .unwrap();
                report.oidc_rows[at].state = state;
                let id = report.oidc_rows[at].safe_id.clone();
                let text = oidc_rows_text(&report, &[]);
                let lines: Vec<&str> = text.lines().skip(1).collect();
                assert!(
                    lines[0].starts_with(&format!("  {id} ")),
                    "{table:?}: {text}"
                );
                // Every row is still listed or counted: 223 in all, 200 lines shown.
                let counted: usize = lines
                    .iter()
                    .filter_map(|l| {
                        l.strip_prefix("  and ")?
                            .split(' ')
                            .next()?
                            .parse::<usize>()
                            .ok()
                    })
                    .sum();
                let shown = lines.iter().filter(|l| l.starts_with("  oidc_")).count();
                assert_eq!((shown, counted), (200, 23), "{table:?}: {text}");
            }
        }
        // Nothing wrong: the order is the one of the table, as before.
        let lines: Vec<&str> = untouched.lines().skip(1).collect();
        assert!(lines[..200].iter().all(|l| l.contains("oidc_trust:")));
    }

    #[test]
    fn accept_without_a_restore_or_without_job_token_rows_says_nothing_more() {
        let dir = tempfile::tempdir().unwrap();
        let store = tampered(dir.path());
        let (generation, fingerprint) = verify_numbers(&store);
        let done = send_ok(
            &store,
            Request::AccessAccept {
                generation,
                fingerprint,
            },
        );
        assert_eq!(done.message.lines().count(), 1, "{}", done.message);
    }

    #[test]
    fn accept_needs_the_generation_and_the_fingerprint_that_verify_printed() {
        let dir = tempfile::tempdir().unwrap();
        let store = tampered(dir.path());
        let (generation, fingerprint) = verify_numbers(&store);

        let wrong_generation = send(
            &store,
            Request::AccessAccept {
                generation: generation + 1,
                fingerprint: fingerprint.clone(),
            },
        );
        assert_eq!(wrong_generation.status, Status::Conflict);
        assert!(
            wrong_generation.message.contains("serafd access verify"),
            "unexpected response message"
        );
        let wrong_fingerprint = send(
            &store,
            Request::AccessAccept {
                generation,
                fingerprint: "00".repeat(16),
            },
        );
        assert_ne!(wrong_fingerprint.status, Status::Ok);
        assert!(
            wrong_fingerprint.message.contains("serafd access verify"),
            "unexpected response message"
        );
        assert!(matches!(store.access_status(), AccessStatus::Failed(_)));

        let done = send_ok(
            &store,
            Request::AccessAccept {
                generation,
                fingerprint,
            },
        );
        let new = decode_generation(&done.body).unwrap();
        assert!(new > generation);
        assert_eq!(
            store.access_status(),
            AccessStatus::Verified { generation: new }
        );
        assert!(!status_info(&store).access_failed());

        // Nothing to accept now.
        let nothing = send(
            &store,
            Request::AccessAccept {
                generation: new,
                fingerprint: "00".repeat(16),
            },
        );
        assert_ne!(nothing.status, Status::Ok);
        assert!(
            nothing.message.contains("serafd"),
            "unexpected response message"
        );
    }

    #[test]
    fn reset_deletes_the_access_data_and_keeps_the_variables_and_the_ca() {
        let dir = tempfile::tempdir().unwrap();
        let store = tampered(dir.path());
        // A change is refused while the check fails.
        assert_ne!(add(&store, "ci-2", false).status, Status::Ok);
        // A reset for a generation the operator did not see is refused, and changes nothing.
        let (shown, _) = verify_numbers(&store);
        for stale in [shown + 1, 0] {
            let refused = send(&store, Request::AccessReset { generation: stale });
            assert_eq!(
                refused.status,
                Status::Conflict,
                "unexpected response message"
            );
            assert!(
                refused.message.contains("serafd access reset"),
                "unexpected response message"
            );
        }
        assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
        let reset = send_ok(&store, Request::AccessReset { generation: shown });
        assert!(
            reset.message.contains("variables were kept"),
            "unexpected response message"
        );
        let g = decode_reset_body(&reset.body).unwrap().0;
        assert_eq!(
            store.access_status(),
            AccessStatus::Verified { generation: g }
        );
        assert!(
            decode_identities(&send_ok(&store, Request::IdentityList).body)
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            status_info(&store).ca,
            CaWire::Ready { .. } | CaWire::Missing
        ));
        // The command works on good data too.
        add(&store, "ci-3", false);
        send_ok(
            &store,
            Request::AccessReset {
                generation: generation(&store),
            },
        );
        assert!(
            decode_identities(&send_ok(&store, Request::IdentityList).body)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_token_is_refused_for_an_identity_that_was_recreated() {
        let store = ready();
        add(&store, "ci-1", false);
        let old = store.list_identities().unwrap().remove(0);
        send_ok(&store, Request::IdentityDelete(name("ci-1")));
        add(&store, "ci-1", false);
        let now = ca::now_secs();
        let refused = store.put_enrollment_token_for(
            &name("ci-1"),
            old.id,
            [5; 10],
            &[1; 32],
            IdentityKind::Runner,
            now,
            now + 900,
        );
        assert!(matches!(refused, Err(AccessError::NoSuchIdentity)));
        assert!(store.enrollment_token([5; 10]).unwrap().is_none());
        let new = store.list_identities().unwrap().remove(0);
        assert!(
            store
                .put_enrollment_token_for(
                    &name("ci-1"),
                    new.id,
                    [5; 10],
                    &[1; 32],
                    IdentityKind::Runner,
                    now,
                    now + 900,
                )
                .is_ok()
        );
    }
}
