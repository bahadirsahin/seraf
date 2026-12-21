//! Reading, describing and writing the rows of tables 8 to 10.
//!
//! Reading never fails on the content of a row: a row that cannot be read into a typed row
//! (wrong text, unknown code, a text over its limit, invalid UTF-8) is reported as a failed
//! row, and the load goes on. Every limit is checked before the MAC is computed, so an
//! over-long text is a failed row, never an error.

use rusqlite::{Connection, Row, Transaction, params};
use seraf_core::{
    EnvironmentName, IdentityId, OidcIssuerName, OidcPresetName, OidcTrigger, RepositorySlug,
    format_utc,
};
use seraf_oidc::{CUT_MARK, MAX_DISPLAY_CHARS, MAX_KEY_SET_BYTES, MAX_SKEW_SECS};
use sha2::Digest;

use super::proof::{OidcRowId, OidcRowInfo, OidcRowState};
use super::text;
use super::{
    ALL_ALGORITHMS, ClaimSpec, ClaimSpecs, EnvironmentCondition, IssuerKeys, IssuerRow, PinnedKeys,
    RefCondition, RepositoryRow, StepCondition, TrustRow, field_code,
};
use crate::access::integrity::{
    AccessKey, Mac, RowIdHasher, Table, issuer_mac, macs_equal, repository_mac, trust_mac,
};
use crate::access::snapshot::{
    AccessData, Col, ID, NUM, Scan, arr, guarded_select, id_text, oversized,
};
use crate::error::StoreError;

type Parsed<T> = Result<(T, Vec<u8>), String>;

fn text_of(r: &Row<'_>, i: usize) -> Option<String> {
    r.get::<_, String>(i).ok()
}

#[allow(clippy::option_option, reason = "outer: readable; inner: NULL or not")]
fn opt_text_of(r: &Row<'_>, i: usize) -> Option<Option<String>> {
    r.get::<_, Option<String>>(i).ok()
}

fn int_of(r: &Row<'_>, i: usize) -> Option<i64> {
    r.get::<_, i64>(i).ok()
}

fn id_of(r: &Row<'_>, i: usize) -> Option<IdentityId> {
    let bytes: Vec<u8> = r.get(i).ok()?;
    IdentityId::from_bytes(arr(&bytes)?).ok()
}

fn flag_of(r: &Row<'_>, i: usize) -> Option<bool> {
    match int_of(r, i)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// The text of a column for a key in a report, with anything unprintable escaped.
pub(super) fn key_text(r: &Row<'_>, i: usize) -> String {
    match r.get_ref(i) {
        Ok(rusqlite::types::ValueRef::Text(t)) => show_untrusted(&String::from_utf8_lossy(t)),
        _ => "?".to_owned(),
    }
}

fn id_key(r: &Row<'_>, i: usize) -> String {
    r.get::<_, Vec<u8>>(i)
        .map_or_else(|_| "?".to_owned(), |b| id_text(&b))
}

// ---- issuers ----

/// The longest text cell of the job-token tables that has no longer limit of its own.
const TEXT: usize = 255;

/// The longest name of a token claim (`seraf_oidc::MAX_CLAIM_NAME_BYTES`).
const CLAIM_NAME: usize = 256;

const ISSUER_COLS: &[Col] = &[
    Col("id", ID),
    Col("name", TEXT),
    Col("url", 2048),
    Col("preset", TEXT),
    Col("enabled", NUM),
    Col("audience", 2048),
    Col("algorithms", NUM),
    Col("skew", NUM),
    Col("max_token_age", NUM),
    Col("max_lifetime", NUM),
    Col("allow_private", NUM),
    Col("pinned_keys", MAX_KEY_SET_BYTES),
    Col("claim_repository", CLAIM_NAME),
    Col("claim_owner", CLAIM_NAME),
    Col("claim_ref", CLAIM_NAME),
    Col("claim_environment", CLAIM_NAME),
    Col("claim_pipeline", CLAIM_NAME),
    Col("claim_step", CLAIM_NAME),
    Col("claim_trigger", CLAIM_NAME),
    Col("claim_display_name", CLAIM_NAME),
    Col("claims_required", NUM),
    Col("triggers", 2080),
    Col("created_at", NUM),
    Col("updated_at", NUM),
    Col("mac", ID),
];

fn issuer_columns(r: &Row<'_>) -> Option<IssuerRow> {
    let preset = text_of(r, 3)?;
    let url = text_of(r, 2)?;
    let audience = text_of(r, 5)?;
    text::check_url(&url).ok()?;
    text::check_audience(&audience).ok()?;
    let algorithms = u8::try_from(int_of(r, 6)?)
        .ok()
        .filter(|a| *a != 0 && a & !ALL_ALGORITHMS == 0)?;
    let limit = |i: usize, max: u64| {
        u64::try_from(int_of(r, i)?)
            .ok()
            .filter(|v| *v <= max)
            .and_then(|v| u32::try_from(v).ok())
    };
    let skew = limit(7, MAX_SKEW_SECS)?;
    let max_token_age = limit(8, seraf_oidc::MAX_AGE_LIMIT_SECS).filter(|v| *v >= 1)?;
    let max_lifetime = limit(9, seraf_oidc::MAX_AGE_LIMIT_SECS).filter(|v| *v >= 1)?;
    let allow_private = flag_of(r, 10)?;
    let pinned: Option<Vec<u8>> = r.get(11).ok()?;
    let keys = match pinned {
        None => IssuerKeys::Fetched { allow_private },
        Some(bytes) => {
            if allow_private || bytes.is_empty() || bytes.len() > MAX_KEY_SET_BYTES {
                return None;
            }
            IssuerKeys::Pinned(PinnedKeys::new(&bytes))
        }
    };
    let required = u8::try_from(int_of(r, 20)?).ok().filter(|m| m & 1 == 1)?;
    let mut claims = ClaimSpecs::default();
    for (index, slot) in claims.0.iter_mut().enumerate() {
        let column = 12 + index;
        let name = if index == 0 {
            Some(text_of(r, column)?)
        } else {
            opt_text_of(r, column)?
        };
        let is_required = required & (1 << index) != 0;
        match name {
            Some(claim) => {
                text::check_claim_name(&claim).ok()?;
                *slot = Some(ClaimSpec {
                    claim,
                    required: is_required,
                });
            }
            None if is_required => return None,
            None => {}
        }
    }
    let triggers = text::parse_triggers(&text_of(r, 21)?).ok()?;
    if claims.mapped(seraf_oidc::Field::Trigger) == triggers.is_empty() {
        return None;
    }
    Some(IssuerRow {
        id: id_of(r, 0)?,
        name: OidcIssuerName::new(text_of(r, 1)?).ok()?,
        url,
        preset: if preset.is_empty() {
            None
        } else {
            Some(OidcPresetName::new(preset).ok()?)
        },
        enabled: flag_of(r, 4)?,
        audience,
        algorithms,
        skew,
        max_token_age,
        max_lifetime,
        keys,
        claims,
        triggers,
        created_at: int_of(r, 22)?,
        updated_at: int_of(r, 23)?,
    })
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature of the table reader"
)]
fn parse_issuer(r: &Row<'_>) -> rusqlite::Result<Parsed<IssuerRow>> {
    let key = id_key(r, 0);
    Ok(issuer_columns(r)
        .zip(r.get::<_, Vec<u8>>(24).ok())
        .ok_or(key))
}

// ---- repository mappings ----

const REPOSITORY_COLS: &[Col] = &[
    Col("issuer_id", ID),
    Col("external_id", TEXT),
    Col("owner_id", TEXT),
    Col("repository", TEXT),
    Col("created_at", NUM),
    Col("mac", ID),
];

#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature of the table reader"
)]
fn parse_repository(r: &Row<'_>) -> rusqlite::Result<Parsed<RepositoryRow>> {
    let key = format!("{}/{}", id_key(r, 0), key_text(r, 1));
    let row = (|| {
        let external_id = text_of(r, 1)?;
        let owner_id = text_of(r, 2)?;
        text::check_external_id(&external_id).ok()?;
        text::check_owner_id(&owner_id).ok()?;
        Some(RepositoryRow {
            issuer_id: id_of(r, 0)?,
            external_id,
            owner_id,
            repository: RepositorySlug::new(text_of(r, 3)?).ok()?,
            created_at: int_of(r, 4)?,
        })
    })();
    Ok(row.zip(r.get::<_, Vec<u8>>(5).ok()).ok_or(key))
}

// ---- trust policies ----

const TRUST_COLS: &[Col] = &[
    Col("id", ID),
    Col("issuer_id", ID),
    Col("external_id", TEXT),
    Col("identity_id", ID),
    Col("ref_kind", NUM),
    Col("ref_value", 512),
    Col("environment_kind", NUM),
    Col("environment_claim", TEXT),
    Col("environment", TEXT),
    Col("step_kind", NUM),
    Col("step_value", 512),
    Col("triggers", 2080),
    Col("created_at", NUM),
    Col("mac", ID),
];

fn trust_conditions(
    r: &Row<'_>,
) -> Option<(RefCondition, EnvironmentCondition, Option<StepCondition>)> {
    let (ref_kind, ref_value) = (int_of(r, 4)?, text_of(r, 5)?);
    let git_ref = match ref_kind {
        0 if ref_value.is_empty() => RefCondition::NotNamed,
        1 => {
            text::check_exact_ref(&ref_value).ok()?;
            RefCondition::Exact(ref_value)
        }
        2 => {
            text::check_ref_prefix(&ref_value).ok()?;
            RefCondition::Prefix(ref_value)
        }
        3 if ref_value.is_empty() => RefCondition::Any,
        _ => return None,
    };
    let (environment_kind, claim, environment) = (int_of(r, 6)?, text_of(r, 7)?, text_of(r, 8)?);
    let environment = match environment_kind {
        0 if claim.is_empty() && environment.is_empty() => EnvironmentCondition::Absent,
        1 => {
            text::check_environment_claim(&claim).ok()?;
            EnvironmentCondition::Exact {
                claim,
                environment: EnvironmentName::new(environment).ok()?,
            }
        }
        3 if claim.is_empty() && environment.is_empty() => EnvironmentCondition::Any,
        _ => return None,
    };
    if matches!(git_ref, RefCondition::NotNamed)
        && !matches!(environment, EnvironmentCondition::Exact { .. })
    {
        return None;
    }
    let (step_kind, step_value) = (int_of(r, 9)?, text_of(r, 10)?);
    let step = match step_kind {
        0 if step_value.is_empty() => None,
        1 => {
            text::check_step(&step_value, false).ok()?;
            Some(StepCondition::Exact(step_value))
        }
        2 => {
            text::check_step(&step_value, true).ok()?;
            Some(StepCondition::Prefix(step_value))
        }
        _ => return None,
    };
    Some((git_ref, environment, step))
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature of the table reader"
)]
fn parse_trust(r: &Row<'_>) -> rusqlite::Result<Parsed<TrustRow>> {
    let key = id_key(r, 0);
    let row = (|| {
        let external_id = text_of(r, 2)?;
        text::check_external_id(&external_id).ok()?;
        let (git_ref, environment, step) = trust_conditions(r)?;
        Some(TrustRow {
            id: id_of(r, 0)?,
            issuer_id: id_of(r, 1)?,
            external_id,
            identity_id: id_of(r, 3)?,
            git_ref,
            environment,
            step,
            triggers: text::parse_triggers(&text_of(r, 11)?).ok()?,
            created_at: int_of(r, 12)?,
        })
    })();
    Ok(row.zip(r.get::<_, Vec<u8>>(13).ok()).ok_or(key))
}

// ---- descriptions: the decoded row, for a person who reviews it ----

/// A validated text (its length is limited by the text rules already) as it is shown in a
/// description or an audit entry: in quotes, every character that is not printable ASCII, the
/// quote and the backslash written as a `\u{..}` escape. Nothing is cut, and the text cannot end
/// its quotes or imitate a field.
pub(crate) fn show(text: &str) -> String {
    format!("\"{}\"", escape_all(text))
}

fn escape_all(text: &str) -> String {
    escape_chars(text.chars())
}

fn escape_chars(chars: impl Iterator<Item = char>) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for c in chars {
        if matches!(c, ' '..='~') && c != '\\' && c != '"' {
            out.push(c);
        } else {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        }
    }
    out
}

/// A text whose length nobody checked (a column of a row that failed its checks), escaped as
/// [`show`] does, but without quotes, and cut after [`MAX_DISPLAY_CHARS`] characters. A cut text
/// ends with the total length in bytes and the first 16 hex digits of its SHA-256, so that
/// two long texts are not taken for one.
pub(crate) fn show_untrusted(text: &str) -> String {
    use std::fmt::Write as _;
    let mut chars = text.chars();
    let mut out = escape_chars(chars.by_ref().take(MAX_DISPLAY_CHARS));
    if chars.next().is_some() {
        let digest = sha2::Sha256::digest(text.as_bytes());
        let _ = write!(
            out,
            "{CUT_MARK} ({} bytes, sha256 {})",
            text.len(),
            crate::access::snapshot::hex(&digest[..8])
        );
    }
    out
}

pub(crate) fn describe_issuer(r: &IssuerRow) -> String {
    let keys = match &r.keys {
        IssuerKeys::Fetched { allow_private } => format!(
            "keys fetched{}",
            if *allow_private {
                ", private addresses allowed"
            } else {
                ""
            }
        ),
        IssuerKeys::Pinned(k) => format!("keys pinned ({})", k.fingerprint()),
    };
    let mut algorithms = Vec::new();
    for (bit, name) in [(1_u8, "RS256"), (2, "ES256"), (4, "PS256")] {
        if r.algorithms & bit != 0 {
            algorithms.push(name);
        }
    }
    let claims: Vec<String> = r
        .claims
        .iter()
        .map(|(field, spec)| {
            format!(
                "{field:?}={}{}",
                show(&spec.claim),
                if spec.required { " (required)" } else { "" }
            )
        })
        .collect();
    let triggers: Vec<&str> = r.triggers.iter().map(OidcTrigger::as_str).collect();
    format!(
        "issuer {}, url {}, {}, audience {}, {keys}, {}, algorithms {}, claims {}, triggers {}, created {}",
        r.name,
        show(&r.url),
        if r.enabled { "enabled" } else { "disabled" },
        show(&r.audience),
        r.preset
            .as_ref()
            .map_or_else(|| "no preset".to_owned(), |p| format!("preset {p}")),
        algorithms.join("+"),
        claims.join(" "),
        triggers.join(","),
        format_utc(r.created_at)
    )
}

pub(crate) fn describe_repository(r: &RepositoryRow) -> String {
    format!(
        "issuer {}, external id {}, owner id {}, repository {}, created {}",
        r.issuer_id,
        show(&r.external_id),
        show(&r.owner_id),
        r.repository,
        format_utc(r.created_at)
    )
}

pub(crate) fn describe_trust(r: &TrustRow) -> String {
    let git_ref = match &r.git_ref {
        RefCondition::NotNamed => "ref not named".to_owned(),
        RefCondition::Exact(v) => format!("ref {}", show(v)),
        RefCondition::Prefix(v) => format!("ref prefix {}", show(v)),
        RefCondition::Any => "any ref".to_owned(),
    };
    let environment = match &r.environment {
        EnvironmentCondition::Absent => "no environment".to_owned(),
        EnvironmentCondition::Exact { claim, environment } => {
            format!("environment {} means {environment}", show(claim))
        }
        EnvironmentCondition::Any => "any environment".to_owned(),
    };
    let step = match &r.step {
        None => "any step".to_owned(),
        Some(StepCondition::Exact(v)) => format!("step {}", show(v)),
        Some(StepCondition::Prefix(v)) => format!("step prefix {}", show(v)),
    };
    format!(
        "issuer {}, external id {}, identity {}, {git_ref}, {environment}, {step}, extra triggers [{}], created {}",
        r.issuer_id,
        show(&r.external_id),
        r.identity_id,
        r.triggers
            .iter()
            .map(OidcTrigger::as_str)
            .collect::<Vec<_>>()
            .join(","),
        format_utc(r.created_at)
    )
}

// ---- reading ----

/// The primary key of a job-token table, so that the rows are read in an order that does not
/// depend on where they were stored.
fn primary_key(table: Table) -> &'static str {
    match table {
        Table::OidcRepositories => "issuer_id, external_id",
        _ => "id",
    }
}

/// Reads one OIDC table into `scan`: typed rows, failed rows, stored MACs and safe ids.
#[allow(clippy::too_many_arguments)] // one reader for three tables
fn read_table<T>(
    conn: &Connection,
    key: &AccessKey,
    scan: &mut Scan,
    table: Table,
    cols: &[Col],
    parse: fn(&Row<'_>) -> rusqlite::Result<Parsed<T>>,
    mac_of: fn(&AccessKey, &T) -> Result<Mac, StoreError>,
    describe: fn(&T) -> String,
    key_of: fn(&T) -> String,
    insert: fn(&mut AccessData, T),
) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(&format!(
        "{} ORDER BY {}",
        guarded_select(table.name(), cols),
        primary_key(table)
    ))?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        scan.counts[table.index()] = scan.counts[table.index()].saturating_add(1);
        // A cell over its limit is not read: the row cannot be read, whatever its other cells say.
        let parsed = match (parse(r)?, oversized(r)) {
            (Err(k), _) => Err(k),
            (Ok((row, _)), true) => Err(key_of(&row)),
            (Ok(parsed), false) => Ok(parsed),
        };
        if scan.stream_only {
            if parsed.is_err() {
                scan.unreadable = true;
                let n = &mut scan.unreadable_by[table.index()];
                *n = n.saturating_add(1);
            }
            continue;
        }
        let mut hasher = RowIdHasher::new(key, table)?;
        for i in 0..cols.len() {
            hasher.column(r.get_ref(i)?)?;
        }
        let safe_id = OidcRowId::from_hash(table, &hasher.finish()).to_string();
        let (row_key, state, detail) = match parsed {
            Ok((row, stored)) => {
                let row_key = key_of(&row);
                let detail = describe(&row);
                let bad = !macs_equal(&mac_of(key, &row)?, &stored);
                match arr::<32>(&stored) {
                    Some(m) => scan.stored[table.index()].push(m),
                    None => scan.count_unreadable(table),
                }
                if bad {
                    scan.fail(table, row_key.clone(), || detail.clone());
                }
                insert(&mut scan.data, row);
                (
                    row_key,
                    if bad {
                        OidcRowState::Failed
                    } else {
                        OidcRowState::Current
                    },
                    detail,
                )
            }
            Err(row_key) => {
                scan.unreadable = true;
                let n = &mut scan.unreadable_by[table.index()];
                *n = n.saturating_add(1);
                scan.fail(table, row_key.clone(), || {
                    "this row cannot be read at all; remove it by its id".to_owned()
                });
                (
                    row_key,
                    OidcRowState::Failed,
                    "this row cannot be read at all".to_owned(),
                )
            }
        };
        scan.oidc.push(OidcRowInfo {
            table,
            key: row_key.into(),
            safe_id: safe_id.into(),
            state,
            detail: detail.into(),
        });
    }
    Ok(())
}

/// Reads tables 8 to 10.
pub(crate) fn read_tables(
    conn: &Connection,
    key: &AccessKey,
    scan: &mut Scan,
) -> Result<(), StoreError> {
    read_table(
        conn,
        key,
        scan,
        Table::OidcIssuers,
        ISSUER_COLS,
        parse_issuer,
        issuer_mac,
        describe_issuer,
        IssuerRow::key,
        |d, r| {
            d.issuers.insert(r.id, r);
        },
    )?;
    read_table(
        conn,
        key,
        scan,
        Table::OidcRepositories,
        REPOSITORY_COLS,
        parse_repository,
        repository_mac,
        describe_repository,
        RepositoryRow::key,
        |d, r| {
            d.repositories
                .insert((r.issuer_id, r.external_id.clone()), r);
        },
    )?;
    read_table(
        conn,
        key,
        scan,
        Table::OidcTrust,
        TRUST_COLS,
        parse_trust,
        trust_mac,
        describe_trust,
        TrustRow::key,
        |d, r| {
            d.trust.insert(r.id, r);
        },
    )?;
    Ok(())
}

// ---- writing ----

/// Deletes the rows that `new` no longer has: policies, then mappings, then issuers.
pub(crate) fn delete_removed(
    tx: &Transaction<'_>,
    old: &AccessData,
    new: &AccessData,
) -> Result<(), StoreError> {
    for k in old.trust.keys().filter(|k| !new.trust.contains_key(*k)) {
        tx.execute(
            "DELETE FROM oidc_trust WHERE id = ?1",
            [k.to_bytes().as_slice()],
        )?;
    }
    for k in old
        .repositories
        .keys()
        .filter(|k| !new.repositories.contains_key(*k))
    {
        tx.execute(
            "DELETE FROM oidc_repositories WHERE issuer_id = ?1 AND external_id = ?2",
            params![k.0.to_bytes().as_slice(), k.1],
        )?;
    }
    for k in old.issuers.keys().filter(|k| !new.issuers.contains_key(*k)) {
        tx.execute(
            "DELETE FROM oidc_issuers WHERE id = ?1",
            [k.to_bytes().as_slice()],
        )?;
    }
    Ok(())
}

fn key_columns(keys: &IssuerKeys) -> (bool, Option<&[u8]>) {
    match keys {
        IssuerKeys::Fetched { allow_private } => (*allow_private, None),
        IssuerKeys::Pinned(k) => (false, Some(k.as_bytes())),
    }
}

/// Inserts or changes the rows of `new` that differ from `old`, issuers first, with fresh MACs.
/// The columns outside the MAC (`seen_name`, `seen_at`) are never named.
#[allow(clippy::too_many_lines, reason = "one block per table")]
pub(crate) fn upsert_changed(
    tx: &Transaction<'_>,
    old: &AccessData,
    new: &AccessData,
    key: &AccessKey,
) -> Result<(), StoreError> {
    use seraf_oidc::Field as F;
    for row in new.issuers.values() {
        if old.issuers.get(&row.id) == Some(row) {
            continue;
        }
        let (allow_private, pinned) = key_columns(&row.keys);
        let claim = |f| row.claims.get(f).map(|c| c.claim.as_str());
        let mask = row
            .claims
            .iter()
            .filter(|(_, c)| c.required)
            .fold(0_u8, |m, (f, _)| m | (1 << (field_code(f) - 1)));
        tx.execute(
            "INSERT INTO oidc_issuers (id, name, url, preset, enabled, audience, algorithms, skew, \
             max_token_age, max_lifetime, allow_private, pinned_keys, claim_repository, claim_owner, \
             claim_ref, claim_environment, claim_pipeline, claim_step, claim_trigger, \
             claim_display_name, claims_required, triggers, created_at, updated_at, mac) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
             ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25) \
             ON CONFLICT (id) DO UPDATE SET name = ?2, url = ?3, preset = ?4, enabled = ?5, \
             audience = ?6, algorithms = ?7, skew = ?8, max_token_age = ?9, max_lifetime = ?10, \
             allow_private = ?11, pinned_keys = ?12, claim_repository = ?13, claim_owner = ?14, \
             claim_ref = ?15, claim_environment = ?16, claim_pipeline = ?17, claim_step = ?18, \
             claim_trigger = ?19, claim_display_name = ?20, claims_required = ?21, triggers = ?22, \
             created_at = ?23, updated_at = ?24, mac = ?25",
            params![
                row.id.to_bytes().as_slice(),
                row.name.as_str(),
                row.url,
                row.preset.as_ref().map_or("", OidcPresetName::as_str),
                i64::from(row.enabled),
                row.audience,
                row.algorithms,
                row.skew,
                row.max_token_age,
                row.max_lifetime,
                i64::from(allow_private),
                pinned,
                claim(F::Repository),
                claim(F::Owner),
                claim(F::Ref),
                claim(F::Environment),
                claim(F::Pipeline),
                claim(F::Step),
                claim(F::Trigger),
                claim(F::DisplayName),
                mask,
                text::triggers_text(&row.triggers),
                row.created_at,
                row.updated_at,
                issuer_mac(key, row)?.as_slice()
            ],
        )?;
    }
    for (k, row) in &new.repositories {
        if old.repositories.get(k) == Some(row) {
            continue;
        }
        tx.execute(
            "INSERT INTO oidc_repositories (issuer_id, external_id, owner_id, repository, \
             created_at, mac) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (issuer_id, external_id) DO UPDATE SET owner_id = ?3, repository = ?4, \
             created_at = ?5, mac = ?6",
            params![
                row.issuer_id.to_bytes().as_slice(),
                row.external_id,
                row.owner_id,
                row.repository.as_str(),
                row.created_at,
                repository_mac(key, row)?.as_slice()
            ],
        )?;
    }
    for row in new.trust.values() {
        if old.trust.get(&row.id) == Some(row) {
            continue;
        }
        let c = row.columns();
        tx.execute(
            "INSERT INTO oidc_trust (id, issuer_id, external_id, identity_id, ref_kind, ref_value, \
             environment_kind, environment_claim, environment, step_kind, step_value, triggers, \
             created_at, mac) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
             ON CONFLICT (id) DO UPDATE SET issuer_id = ?2, external_id = ?3, identity_id = ?4, \
             ref_kind = ?5, ref_value = ?6, environment_kind = ?7, environment_claim = ?8, \
             environment = ?9, step_kind = ?10, step_value = ?11, triggers = ?12, created_at = ?13, \
             mac = ?14",
            params![
                row.id.to_bytes().as_slice(),
                row.issuer_id.to_bytes().as_slice(),
                row.external_id,
                row.identity_id.to_bytes().as_slice(),
                c.ref_kind,
                c.ref_value,
                c.environment_kind,
                c.environment_claim,
                c.environment,
                c.step_kind,
                c.step_value,
                text::triggers_text(&row.triggers),
                row.created_at,
                trust_mac(key, row)?.as_slice()
            ],
        )?;
    }
    Ok(())
}

/// Rewrites the MAC of every OIDC row in `data` under `key`: what `accept`, `reset` and a
/// rekey do, through this one function.
pub(crate) fn rewrite_macs(
    tx: &Transaction<'_>,
    data: &AccessData,
    key: &AccessKey,
) -> Result<(), StoreError> {
    for r in data.issuers.values() {
        tx.execute(
            "UPDATE oidc_issuers SET mac = ?2 WHERE id = ?1",
            params![r.id.to_bytes().as_slice(), issuer_mac(key, r)?.as_slice()],
        )?;
    }
    for r in data.repositories.values() {
        tx.execute(
            "UPDATE oidc_repositories SET mac = ?3 WHERE issuer_id = ?1 AND external_id = ?2",
            params![
                r.issuer_id.to_bytes().as_slice(),
                r.external_id,
                repository_mac(key, r)?.as_slice()
            ],
        )?;
    }
    for r in data.trust.values() {
        tx.execute(
            "UPDATE oidc_trust SET mac = ?2 WHERE id = ?1",
            params![r.id.to_bytes().as_slice(), trust_mac(key, r)?.as_slice()],
        )?;
    }
    Ok(())
}

// ---- raw rows: what removal works on ----

/// A key column as stored: the value and the storage class it has in the file. Text and a blob
/// with the same bytes are two keys, as they are two keys to the database, so that a row is never
/// taken for another one that happens to hold the same bytes in the other type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Stored {
    Null,
    Integer(i64),
    /// The bits of the number, so that the key can be compared and hashed.
    Real(u64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
}

impl Stored {
    fn of(value: rusqlite::types::ValueRef<'_>) -> Self {
        use rusqlite::types::ValueRef;
        match value {
            ValueRef::Null => Self::Null,
            ValueRef::Integer(v) => Self::Integer(v),
            ValueRef::Real(v) => Self::Real(v.to_bits()),
            ValueRef::Text(b) => Self::Text(b.to_vec()),
            ValueRef::Blob(b) => Self::Blob(b.to_vec()),
        }
    }

    /// The condition that matches `column` holding exactly this value in exactly this storage
    /// class, and nothing else. The value is bound as the next parameter of `params`. All text
    /// is compared as text, bytes as they are, so that the primary key finds it whether or not
    /// it is valid UTF-8.
    ///
    /// A key stored as a number in a text column cannot be matched: SQLite converts a number
    /// that is compared with that column to text, and the condition finds no row. Deleting it
    /// ends with the integrity error and changes nothing.
    fn condition(&self, column: &str, params: &mut Vec<Self>) -> String {
        let class = match self {
            Self::Null => return format!("typeof({column}) = 'null'"),
            Self::Integer(_) => "integer",
            Self::Real(_) => "real",
            Self::Blob(_) => "blob",
            Self::Text(_) => "text",
        };
        params.push(self.clone());
        let n = params.len();
        format!("{column} = ?{n} AND typeof({column}) = '{class}'")
    }
}

impl rusqlite::ToSql for Stored {
    fn to_sql(&self, a: rusqlite::types::Assign) -> rusqlite::Result<()> {
        use rusqlite::types::ValueRef;
        match self {
            Self::Null => ValueRef::Null,
            Self::Integer(v) => ValueRef::Integer(*v),
            Self::Real(bits) => ValueRef::Real(f64::from_bits(*bits)),
            // The bytes as they are stored, whether or not they are valid UTF-8.
            Self::Text(b) => ValueRef::Text(b),
            Self::Blob(b) => ValueRef::Blob(b),
        }
        .to_sql(a)
    }
}

/// One stored OIDC row as it is, whether or not it can be read into a typed row: its safe id, the
/// columns that name it, and the columns that tie it to its parent. A removal works on these, so
/// that a row that cannot be read can still be removed.
#[derive(Clone, Debug)]
pub(crate) struct RawRow {
    pub id: OidcRowId,
    /// The id column of an issuer or a policy; the issuer's id of a mapping.
    pub first: Stored,
    /// The issuer's id of a policy.
    pub issuer: Option<Stored>,
    /// The external id of a mapping or a policy.
    pub external: Option<Stored>,
}

fn raw_table(
    conn: &Connection,
    key: &AccessKey,
    table: Table,
    cols: &[Col],
    out: &mut Vec<RawRow>,
) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(&format!(
        "{} ORDER BY {}",
        guarded_select(table.name(), cols),
        primary_key(table)
    ))?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let mut hasher = RowIdHasher::new(key, table)?;
        for i in 0..cols.len() {
            hasher.column(r.get_ref(i)?)?;
        }
        let id = OidcRowId::from_hash(table, &hasher.finish());
        let (issuer, external) = match table {
            Table::OidcIssuers => (None, None),
            Table::OidcRepositories => (None, Some(Stored::of(r.get_ref(1)?))),
            _ => (
                Some(Stored::of(r.get_ref(1)?)),
                Some(Stored::of(r.get_ref(2)?)),
            ),
        };
        out.push(RawRow {
            id,
            first: Stored::of(r.get_ref(0)?),
            issuer,
            external,
        });
    }
    Ok(())
}

/// Every OIDC row as stored, in table order: issuers, mappings, policies.
pub(crate) fn read_raw(conn: &Connection, key: &AccessKey) -> Result<Vec<RawRow>, StoreError> {
    let mut out = Vec::new();
    raw_table(conn, key, Table::OidcIssuers, ISSUER_COLS, &mut out)?;
    raw_table(
        conn,
        key,
        Table::OidcRepositories,
        REPOSITORY_COLS,
        &mut out,
    )?;
    raw_table(conn, key, Table::OidcTrust, TRUST_COLS, &mut out)?;
    Ok(out)
}

/// The statement that deletes the stored row `row`, whatever it holds, and its parameters: the
/// row whose key columns hold these values in these storage classes, and no other. A mapping or
/// a policy of the same bytes in the other type is another row.
pub(crate) fn delete_statement(row: &RawRow) -> (String, Vec<Stored>) {
    let mut params = Vec::new();
    let sql = match row.id.table() {
        Table::OidcIssuers => format!(
            "DELETE FROM oidc_issuers WHERE {}",
            row.first.condition("id", &mut params)
        ),
        Table::OidcRepositories => {
            let issuer = row.first.condition("issuer_id", &mut params);
            let external = row
                .external
                .as_ref()
                .unwrap_or(&Stored::Null)
                .condition("external_id", &mut params);
            format!("DELETE FROM oidc_repositories WHERE {issuer} AND {external}")
        }
        _ => format!(
            "DELETE FROM oidc_trust WHERE {}",
            row.first.condition("id", &mut params)
        ),
    };
    (sql, params)
}

#[cfg(test)]
thread_local! {
    /// Set by a test: the next deletes remove a row other than the one asked for, to show that
    /// the check after them notices.
    pub(crate) static DELETE_THE_WRONG_ROW: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Deletes the stored row `row`, whatever it holds, by the storage class and value of its key
/// columns. An external id stored as a number cannot be deleted: SQLite converts the key it is
/// compared with, so the row is not found, and the removal ends with the integrity error and
/// changes nothing. It must delete exactly one row: anything else is an error, and the caller's
/// transaction is rolled back.
pub(crate) fn delete_raw(tx: &Transaction<'_>, row: &RawRow) -> Result<(), StoreError> {
    #[cfg(test)]
    if row.id.table() == Table::OidcTrust && DELETE_THE_WRONG_ROW.with(std::cell::Cell::get) {
        // Another policy than the one asked for, and still exactly one row.
        let (condition, params) = delete_statement(row);
        let condition = condition.replace("DELETE FROM oidc_trust WHERE ", "");
        let sql = format!(
            "DELETE FROM oidc_trust WHERE id IN \
             (SELECT id FROM oidc_trust WHERE NOT ({condition}) ORDER BY id LIMIT 1)"
        );
        let n = tx.execute(&sql, rusqlite::params_from_iter(params))?;
        return if n == 1 {
            Ok(())
        } else {
            Err(StoreError::Integrity)
        };
    }
    let (sql, params) = delete_statement(row);
    let deleted = tx.execute(&sql, rusqlite::params_from_iter(params))?;
    if deleted == 1 {
        Ok(())
    } else {
        Err(StoreError::Integrity)
    }
}
