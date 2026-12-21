//! The verified copy of the access data (ADR 0019): the rows of the ten protected
//! tables with their generation, how they are loaded and checked against their
//! MACs, and how a change is written back.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use rusqlite::{Connection, Row, Transaction, params};
use seraf_core::{
    EnvironmentName, IdentityId, IdentityKind, IdentityName, RepositorySlug, VariableName,
    format_utc,
};
use zeroize::Zeroize;

use super::integrity::{
    AccessKey, Mac, Table, ca_mac, cert_mac, identity_mac, issuer_mac, lifecycle_mac, listing_mac,
    macs_equal, protected_mac, repository_mac, rule_mac, set_mac, token_mac, trust_mac,
};
use super::oidc::proof::{OidcProof, OidcRowInfo, OidcRowState};
use super::oidc::{self, IssuerRow, RepositoryRow, TrustRow};
use super::policy::Rule;
use super::refusal::{RefusalFacts, RefusalKind};
use super::{CaState, CertificateState, IdentityStatus};
use crate::error::StoreError;

/// The most rows the access data may hold in all its tables together, the job-token tables
/// included. More than this is not loaded (ADR 0019).
pub const MAX_ACCESS_ROWS: u64 = 20_000;
/// The number of rows from which the log says that the access data is getting full.
pub const WARN_ACCESS_ROWS: u64 = MAX_ACCESS_ROWS / 2;
/// The most CA rows. The CA table is small, and each of its rows is large.
pub const MAX_CA_ROWS: u64 = 16;
/// The most rows of one list that a report keeps and a plain `access verify` shows.
pub const MAX_LISTED_ROWS: usize = 200;
/// The most replaced certificate rows one identity keeps.
pub const MAX_REPLACED_CERTIFICATES: usize = 10;
/// The most issuer rows, as the job-token tables allow: an issuer row holds its pinned keys,
/// which are large.
const MAX_ISSUER_ROWS: u64 = 16;
/// The longest text cell of tables 1 to 7, in bytes: the row MACs prefix a text with one byte of
/// length, so no longer text can belong to a valid row.
pub(crate) const TEXT_CELL: usize = 255;
/// The longest CA certificate or key cell, in bytes.
const CA_CELL: usize = 16_384;

/// A column of a table as the reader asks the database for it: its name and the most bytes a
/// cell may have. A longer cell is not read: the column gives NULL and the row is flagged, so
/// the memory a row takes is bounded.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Col(pub &'static str, pub usize);

/// The statement that reads the `cols` of `table`, with one more column at the end that is 1
/// for a row with a cell over its limit. The size of a cell is read from its header, so a long
/// cell is never loaded.
pub(crate) fn guarded_select(table: &str, cols: &[Col]) -> String {
    use std::fmt::Write as _;
    let mut sql = String::from("SELECT ");
    let mut over = Vec::new();
    for (i, Col(name, max)) in cols.iter().enumerate() {
        if i > 0 {
            sql.push_str(", ");
        }
        let _ = write!(
            sql,
            "CASE WHEN octet_length({name}) <= {max} THEN {name} END"
        );
        over.push(format!("octet_length({name}) > {max}"));
    }
    let _ = write!(sql, ", coalesce({}, 0) FROM {table}", over.join(" OR "));
    sql
}

/// How many rows `table` has, counted by a scan of the table itself: an index may be damaged,
/// and a count that used one would be wrong.
pub(crate) fn count_rows(conn: &Connection, table: Table) -> Result<u64, StoreError> {
    let n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM {} NOT INDEXED", table.name()),
        [],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// What a limit on the rows says: the table it is about (only for a table with a limit of its
/// own), the rows there are and the most that are allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverLimit {
    /// The table with its own limit, or `None` for the limit on all tables together.
    pub table: Option<Table>,
    /// The rows there are.
    pub rows: u64,
    /// The most that are allowed.
    pub max: u64,
}

impl OverLimit {
    fn noun(&self) -> &'static str {
        match self.table {
            None => "rows",
            Some(Table::CertificateAuthorities) => "CAs",
            Some(Table::OidcIssuers) => "job-token issuers",
            Some(_) => "rows of one table",
        }
    }

    /// The text that says what happened and what to do next.
    #[must_use]
    pub fn text(&self) -> String {
        format!(
            "the access data has {} {}, but at most {} are allowed, so it was not loaded and runners are refused. Run `serafd access reset` to start the access data over, or restore a backup into a new volume",
            self.rows,
            self.noun(),
            self.max
        )
    }

    /// The text of an `access accept` that is refused for this.
    #[must_use]
    pub fn accept_text(&self) -> String {
        format!(
            "the access data has {} {}, but at most {} are allowed, so it cannot be accepted: run `serafd access reset`, or restore a backup into a new volume",
            self.rows,
            self.noun(),
            self.max
        )
    }
}

/// Which limit the row counts break, if one is broken: the limits of single tables first, then
/// the one on all tables together.
pub(crate) fn over_limit(counts: &[u64; Table::COUNT]) -> Option<OverLimit> {
    for (table, max) in [
        (Table::CertificateAuthorities, MAX_CA_ROWS),
        (Table::OidcIssuers, MAX_ISSUER_ROWS),
    ] {
        let rows = counts[table.index()];
        if rows > max {
            return Some(OverLimit {
                table: Some(table),
                rows,
                max,
            });
        }
    }
    let rows: u64 = counts.iter().sum();
    (rows > MAX_ACCESS_ROWS).then_some(OverLimit {
        table: None,
        rows,
        max: MAX_ACCESS_ROWS,
    })
}

/// How many rows the tables of `data` hold together.
pub(crate) fn total_rows(data: &AccessData) -> u64 {
    [
        data.cas.len(),
        data.identities.len(),
        data.rules.len(),
        data.protected.len(),
        data.certs.len(),
        data.tokens.len(),
        data.lifecycle.len(),
        data.issuers.len(),
        data.repositories.len(),
        data.trust.len(),
    ]
    .iter()
    .map(|n| *n as u64)
    .sum()
}

/// An enrollment token's verifier. Zeroized on drop; `Debug` is redacted.
pub struct TokenVerifier([u8; 32]);

impl TokenVerifier {
    /// Wraps the 32 verifier bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The verifier bytes. Handle with care.
    #[must_use]
    pub const fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Clone for TokenVerifier {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl PartialEq for TokenVerifier {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for TokenVerifier {}

impl Drop for TokenVerifier {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenVerifier([REDACTED])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CaRow {
    pub ca_id: u32,
    pub state: CaState,
    pub cert_der: Vec<u8>,
    pub key_blob: Vec<u8>,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityRow {
    pub id: IdentityId,
    pub kind: IdentityKind,
    pub name: IdentityName,
    pub status: IdentityStatus,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub enrolled_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuleRow {
    pub identity_id: IdentityId,
    pub rule: Rule,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProtectedRow {
    pub repository: String,
    pub environment: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertRow {
    pub serial: [u8; 16],
    pub identity_id: IdentityId,
    pub ca_id: u32,
    pub state: CertificateState,
    pub issued_at: i64,
    pub not_after: i64,
    pub first_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TokenRow {
    pub id: [u8; 10],
    pub identity_id: IdentityId,
    pub kind: IdentityKind,
    pub verifier: TokenVerifier,
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub created_by: String,
}

/// Names a variable the way `access_rules` name repositories and environments: by text, so a
/// row may outlive the variable (ADR 0024). `scope` is 1 global, 2 repository, 3 environment.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct LifecycleKey {
    pub scope: u8,
    pub repository: String,
    pub environment: String,
    pub name: String,
}

impl LifecycleKey {
    /// The scope and the three names, for the notices of the variable.
    pub(crate) fn parts(&self) -> (seraf_core::Scope, &str, &str, &str) {
        let scope = match self.scope {
            1 => seraf_core::Scope::Global,
            2 => seraf_core::Scope::Repository,
            _ => seraf_core::Scope::Environment,
        };
        (scope, &self.repository, &self.environment, &self.name)
    }

    /// The audit subject of the variable: `variable:<scope>:<repository>:<environment>:<name>`.
    pub(crate) fn subject(&self) -> String {
        let scope = match self.scope {
            1 => "global",
            2 => "repository",
            3 => "environment",
            _ => "invalid",
        };
        // The columns of a planted row are raw text: control characters are escaped so that
        // the subject is safe to print, log and put in a report. A valid key has none.
        format!(
            "variable:{scope}:{}:{}:{}",
            escape_control(&self.repository),
            escape_control(&self.environment),
            escape_control(&self.name)
        )
    }

    /// Whether the key names a possible variable: the repository and environment are filled
    /// exactly as far as the scope says, and each is a valid slug, environment name and
    /// variable name (so every field fits the MAC's length prefix). A row with another key
    /// can never match a lookup.
    pub(crate) fn is_valid(&self) -> bool {
        let shape = match self.scope {
            1 => self.repository.is_empty() && self.environment.is_empty(),
            2 => {
                RepositorySlug::new(self.repository.as_str()).is_ok() && self.environment.is_empty()
            }
            3 => {
                RepositorySlug::new(self.repository.as_str()).is_ok()
                    && EnvironmentName::new(self.environment.as_str()).is_ok()
            }
            _ => false,
        };
        shape && VariableName::new(self.name.as_str()).is_ok()
    }
}

/// `text` with every control character and every mark that reorders or hides text written as
/// an escape (`\\n`, `\\u{1b}`) and every
/// backslash doubled, so two different texts never give the same output. Valid repository
/// slugs, environment names and variable names have neither, so they come out unchanged.
pub(crate) fn escape_control(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == '\\' {
                "\\\\".to_owned()
            } else if seraf_core::is_hidden_mark(c) {
                c.escape_unicode().to_string()
            } else if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// A lifecycle row: only a variable that is disabled or has an expiry has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LifecycleRow {
    pub key: LifecycleKey,
    pub enabled: bool,
    pub expires_at: Option<i64>,
    pub remind_mask: u8,
    pub updated_at: i64,
}

impl LifecycleRow {
    /// Whether the fields are ones the table's `CHECK`s allow. A row that fails is
    /// treated as unreadable, whatever its MAC says.
    fn is_valid(&self) -> bool {
        self.key.is_valid()
            && (!self.enabled || self.expires_at.is_some())
            && self.remind_mask <= 31
            && (self.expires_at.is_some() || self.remind_mask == 0)
    }
}

pub(crate) type RuleKey = (IdentityId, u8, String, String);

pub(crate) fn rule_key(identity: IdentityId, rule: &Rule) -> RuleKey {
    let (kind, repository, environment, _) = rule.columns();
    (
        identity,
        kind,
        repository.to_owned(),
        environment.to_owned(),
    )
}

/// The rows of the ten protected tables, by primary key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AccessData {
    pub cas: BTreeMap<u32, CaRow>,
    pub identities: BTreeMap<IdentityId, IdentityRow>,
    pub rules: BTreeMap<RuleKey, RuleRow>,
    pub protected: BTreeMap<(String, String), ProtectedRow>,
    pub certs: BTreeMap<[u8; 16], CertRow>,
    pub tokens: BTreeMap<[u8; 10], TokenRow>,
    pub lifecycle: BTreeMap<LifecycleKey, LifecycleRow>,
    pub issuers: BTreeMap<IdentityId, IssuerRow>,
    pub repositories: BTreeMap<(IdentityId, String), RepositoryRow>,
    pub trust: BTreeMap<IdentityId, TrustRow>,
}

impl AccessData {
    /// The row MACs of every table, as the set MAC needs them.
    pub(crate) fn macs(&self, key: &AccessKey) -> Result<[Vec<Mac>; Table::COUNT], StoreError> {
        Ok([
            self.cas
                .values()
                .map(|r| ca_mac(key, r))
                .collect::<Result<_, _>>()?,
            self.identities
                .values()
                .map(|r| identity_mac(key, r))
                .collect::<Result<_, _>>()?,
            self.rules
                .values()
                .map(|r| rule_mac(key, r))
                .collect::<Result<_, _>>()?,
            self.protected
                .values()
                .map(|r| protected_mac(key, r))
                .collect::<Result<_, _>>()?,
            self.certs
                .values()
                .map(|r| cert_mac(key, r))
                .collect::<Result<_, _>>()?,
            self.tokens
                .values()
                .map(|r| token_mac(key, r))
                .collect::<Result<_, _>>()?,
            self.lifecycle
                .values()
                .map(|r| lifecycle_mac(key, r))
                .collect::<Result<_, _>>()?,
            self.issuers
                .values()
                .map(|r| issuer_mac(key, r))
                .collect::<Result<_, _>>()?,
            self.repositories
                .values()
                .map(|r| repository_mac(key, r))
                .collect::<Result<_, _>>()?,
            self.trust
                .values()
                .map(|r| trust_mac(key, r))
                .collect::<Result<_, _>>()?,
        ])
    }

    /// How many OIDC rows there are, in the three tables.
    pub(crate) fn oidc_len(&self) -> usize {
        self.issuers.len() + self.repositories.len() + self.trust.len()
    }

    /// Whether a rule's repository/environment pair is protected.
    pub(crate) fn is_protected(&self, repository: &str, environment: &str) -> bool {
        self.protected
            .contains_key(&(repository.to_owned(), environment.to_owned()))
    }

    /// Describes how `self` (the database) differs from `other` (memory), row by row: how many
    /// rows differ, and the lines of `max` of them from the `start`th on. A changed row shows
    /// both sides; no line holds a key, a verifier or other secret. Only the lines asked for
    /// are built.
    pub(crate) fn differences(
        &self,
        other: &Self,
        start: usize,
        max: usize,
    ) -> (usize, Vec<String>) {
        let mut out = Differences::window(start, max);
        self.changes(other, &mut out);
        (out.total, out.lines)
    }

    /// The rows that differ between `self` and `other`, by table and the key a failed row
    /// has.
    pub(crate) fn differing_rows(&self, other: &Self) -> HashSet<(Table, String)> {
        let mut out = Differences::keys();
        self.changes(other, &mut out);
        out.rows
    }

    fn changes(&self, other: &Self, out: &mut Differences) {
        diff_maps(
            Table::CertificateAuthorities,
            (&self.cas, &other.cas),
            out,
            (ToString::to_string, |k| format!("ca {k}")),
            describe_ca,
        );
        diff_maps(
            Table::Identities,
            (&self.identities, &other.identities),
            out,
            (ToString::to_string, ToString::to_string),
            describe_identity,
        );
        let rule_key = |k: &RuleKey| format!("{} {} {} {}", k.0, k.1, k.2, k.3);
        diff_maps(
            Table::AccessRules,
            (&self.rules, &other.rules),
            out,
            (rule_key, rule_key),
            describe_rule,
        );
        let env_key = |k: &(String, String)| format!("{}/{}", k.0, k.1);
        diff_maps(
            Table::ProtectedEnvironments,
            (&self.protected, &other.protected),
            out,
            (env_key, env_key),
            describe_protected,
        );
        diff_maps(
            Table::Certificates,
            (&self.certs, &other.certs),
            out,
            (|k| hex(k), |k| hex(k)),
            describe_cert,
        );
        diff_maps(
            Table::EnrollmentTokens,
            (&self.tokens, &other.tokens),
            out,
            (|k| hex(k), |k| hex(k)),
            describe_token,
        );
        diff_maps(
            Table::VariableLifecycle,
            (&self.lifecycle, &other.lifecycle),
            out,
            (LifecycleKey::subject, LifecycleKey::subject),
            describe_lifecycle,
        );
        diff_maps(
            Table::OidcIssuers,
            (&self.issuers, &other.issuers),
            out,
            (ToString::to_string, ToString::to_string),
            oidc::rows::describe_issuer,
        );
        let repository_key = |k: &(IdentityId, String)| oidc::repository_key(k.0, &k.1);
        diff_maps(
            Table::OidcRepositories,
            (&self.repositories, &other.repositories),
            out,
            (repository_key, repository_key),
            oidc::rows::describe_repository,
        );
        diff_maps(
            Table::OidcTrust,
            (&self.trust, &other.trust),
            out,
            (ToString::to_string, ToString::to_string),
            oidc::rows::describe_trust,
        );
    }
}

/// What a comparison of two copies collects: how many rows differ, and the lines of a window of
/// them (or the keys of all, for a caller that wants those).
pub(crate) struct Differences {
    start: usize,
    max: usize,
    keys: bool,
    pub total: usize,
    pub lines: Vec<String>,
    pub rows: HashSet<(Table, String)>,
}

impl Differences {
    fn window(start: usize, max: usize) -> Self {
        Self {
            start,
            max,
            keys: false,
            total: 0,
            lines: Vec::new(),
            rows: HashSet::new(),
        }
    }

    fn keys() -> Self {
        Self {
            keys: true,
            ..Self::window(0, 0)
        }
    }

    /// Notes one differing row; the key and the line are built only if they are wanted.
    fn push(&mut self, table: Table, row: impl FnOnce() -> String, line: impl FnOnce() -> String) {
        let at = self.total;
        self.total += 1;
        if self.keys {
            self.rows.insert((table, row()));
        }
        if at >= self.start && self.lines.len() < self.max {
            self.lines.push(line());
        }
    }
}

/// Notes every row that differs: table, the key a failed row has, the line.
/// `show` gives the key in the line, `row` the key a failed row of the table has.
fn diff_maps<K: Ord, V: PartialEq>(
    table: Table,
    (db, memory): (&BTreeMap<K, V>, &BTreeMap<K, V>),
    out: &mut Differences,
    (show, row): (impl Fn(&K) -> String, impl Fn(&K) -> String),
    describe: impl Fn(&V) -> String,
) {
    let name = table.name();
    for (k, v) in db {
        match memory.get(k) {
            None => out.push(
                table,
                || row(k),
                || format!("{name} {}: only in the database: {}", show(k), describe(v)),
            ),
            Some(m) if m != v => out.push(
                table,
                || row(k),
                || {
                    let (now, last) = (describe(v), describe(m));
                    let hidden = if now == last {
                        " (a field that is not shown differs)"
                    } else {
                        ""
                    };
                    format!(
                        "{name} {}: now {now}; verified last: {last}{hidden}",
                        show(k)
                    )
                },
            ),
            Some(_) => {}
        }
    }
    for (k, m) in memory {
        if !db.contains_key(k) {
            out.push(
                table,
                || row(k),
                || {
                    format!(
                        "{name} {}: only in the data this server verified last: {}",
                        show(k),
                        describe(m)
                    )
                },
            );
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The verified access data in memory: every decision is made from this copy.
#[derive(Debug)]
pub(crate) struct AccessSnapshot {
    pub data: AccessData,
    /// 0 while there is no integrity row yet (the data is empty).
    pub generation: u64,
    pub set_mac: Mac,
}

/// What a check of the access data found.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one check
pub struct IntegrityReport {
    /// The generation in the integrity row; `None` if there is no integrity row.
    pub generation: Option<u64>,
    /// Rows whose MAC does not match, or that cannot be read: table and printable key. Only
    /// the first [`MAX_LISTED_ROWS`] are kept; [`failed_total`](Self::failed_total) says how
    /// many there are.
    pub failed_rows: Vec<(Table, String)>,
    /// How many rows failed their check or cannot be read, also those not kept in
    /// `failed_rows`.
    pub failed_total: usize,
    /// How many rows of each table cannot be read into a typed row at all.
    pub unreadable: [u32; Table::COUNT],
    /// Whether a row of the CA table failed its check or cannot be read.
    pub ca_failed: bool,
    /// The limit on the rows that the database breaks, if it breaks one. Nothing was loaded then.
    pub over_limit: Option<OverLimit>,
    /// Whether the integrity row exists but its generation or set MAC cannot be read.
    pub integrity_unreadable: bool,
    /// Whether the set MAC matches (with no integrity row: whether the tables are empty).
    pub set_mac_ok: bool,
    /// Row counts in the database, in table order.
    pub counts: [u32; Table::COUNT],
    /// How the database differs from the verified copy in memory, if there is one. Only the
    /// lines of the window that the check was asked for (the first [`MAX_LISTED_ROWS`] unless
    /// a start was given).
    pub differences_from_memory: Option<Vec<String>>,
    /// How many rows differ from the verified copy, also those without a line.
    pub differences_total: Option<usize>,
    /// The decoded contents of each row in `failed_rows`, in the same order, so that
    /// an operator can review what accepting would make permanent. Never holds keys,
    /// verifiers or other secrets.
    pub failed_details: Vec<String>,
    /// Whether the stored set MAC is all zeros, which `serafd restore` writes to force a
    /// review of the restored access data. `BLAKE2b` never produces it in practice.
    pub restored: bool,
    /// Whether the server refuses the access data, whatever the database looks like now. A
    /// complete older copy that someone put back verifies on its own, so the rows and the set
    /// MAC alone cannot tell.
    pub refused: bool,
    /// What the saved refusal (ADR 0029) says, if the server keeps one for this database.
    pub refusal: Option<Box<RefusalFacts>>,
    /// Why the database file itself is not what this server works with, if it is not.
    pub file_problem: Option<FileProblem>,
    /// Every OIDC row in the database with its safe id, for review and removal. After a
    /// plain load, the proof is the one the database alone gives; `verify` adds the verified
    /// copy in memory.
    pub oidc_rows: Vec<OidcRowInfo>,
    /// Which proof holds that the OIDC rows are current.
    pub oidc_proof: OidcProof,
    /// The set MAC over the rows as they are in the database, under the access key.
    pub(crate) fingerprint_mac: Mac,
    /// Covers what a listing of the failed rows depends on, as stored (see `listing_mac`).
    pub(crate) listing_mac: Mac,
}

/// What is wrong with the files of the database as a whole (ADR 0029). Displays as what
/// happened and what to do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileProblem {
    /// This file is no longer the one the server opened: replaced, moved or deleted.
    Replaced(String),
    /// The same, for the write-ahead log.
    LogReplaced(String),
    /// A rollback journal appeared, which the next start would play back.
    Journal(String),
    /// The access data cannot be read from the file: the error.
    Unreadable(String),
}

impl std::fmt::Display for FileProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const BACKUP: &str = "First make a backup with `serafd backup`: it holds the access data this server verified last, and the variables as they are in the file it opened. Stop whoever can write to the volume.";
        match self {
            Self::Replaced(path) => write!(
                f,
                "{path} is not the file this server opened: it was replaced, moved or deleted while the server runs, so nothing this server writes reaches it. {BACKUP} Then restore that backup into a new volume. Do not restart the server on this volume: it could damage the file now at that path"
            ),
            Self::LogReplaced(path) => write!(
                f,
                "{path} is not the write-ahead log this server opened: it was replaced, moved or deleted while the server runs, so a restart can lose changes or read other data. {BACKUP} Then restore that backup into a new volume"
            ),
            Self::Journal(path) => write!(
                f,
                "{path} appeared while the server runs. The server never makes this file, and the next start would write its contents into the database, so someone may be putting older data back: do not restart the server on this volume. {BACKUP} Then restore that backup into a new volume"
            ),
            Self::Unreadable(error) => write!(
                f,
                "the access data cannot be read, because the database file is damaged ({error}). `serafd access reset` cannot repair this. Stop whoever can write to the volume, then restore a backup into a new volume"
            ),
        }
    }
}

/// What to do when the data is not the data verified last and its CA rows differ too, so that
/// `accept` refuses it. The one place for this text.
fn cas_differ_advice(verified_generation: u64) -> String {
    format!(
        "this is not the data this server verified last (generation {verified_generation}), and its CAs differ too, so `serafd access accept` refuses it. First stop whoever can write to the volume, then restore a newer backup into a new volume, or run `serafd access reset`, then `serafd ca init` if no CA is left; after a reset every machine must enroll again"
    )
}

/// How many bytes of the fingerprint an operator sees and types: 16, or 32 hex
/// characters.
pub(crate) const FINGERPRINT_BYTES: usize = 16;

/// The advice when every row verifies but the set does not match (also the start of the text
/// for an unusable refusal file in that case).
const SET_MISMATCH: &str = "every row verifies but the set does not match: rows may have been deleted or rolled back, which accepting would make permanent; prefer `serafd access reset`, and use `serafd access accept` only if you know why the data changed";

impl IntegrityReport {
    /// The fingerprint of the rows as they are in the database: 32 hex characters. An
    /// operator reviews the rows, then passes this to `accept`; it is refused if the
    /// rows changed in between.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        hex(&self.fingerprint_mac[..FINGERPRINT_BYTES])
    }

    /// A text that is the same for two listings of the same stored data, and differs when a
    /// stored check value, the stored generation or set MAC, or the list of failed rows changed.
    #[must_use]
    pub fn listing_token(&self) -> String {
        hex(&self.listing_mac[..FINGERPRINT_BYTES])
    }

    /// Whether some row failed its check or cannot be read (also if the report keeps none of
    /// them).
    #[must_use]
    pub fn has_failed_rows(&self) -> bool {
        self.failed_total > 0 || !self.failed_rows.is_empty()
    }

    /// Whether a plain check, or the log, leaves rows out: more rows failed, or differ, than
    /// are listed. Then nobody has seen every row, so the next step is not `accept`.
    #[must_use]
    pub fn hidden_by_default(&self) -> bool {
        self.failed_total > MAX_LISTED_ROWS
            || self.oidc_rows.len() > MAX_LISTED_ROWS
            || self.differences_total.is_some_and(|d| d > MAX_LISTED_ROWS)
    }

    /// Whether `access accept` refuses this data whatever the operator reviewed.
    #[must_use]
    pub fn accept_impossible_text(&self) -> bool {
        self.over_limit.is_some() || self.accept_impossible().is_some()
    }

    /// Why `access accept` refuses this data whatever the operator reviewed, if it does.
    fn accept_impossible(&self) -> Option<String> {
        if self.integrity_unreadable {
            return Some("the row with the generation and the set check cannot be read".to_owned());
        }
        if self.ca_failed {
            return Some("a CA row failed its check".to_owned());
        }
        let unreadable: u32 = Table::ALL
            .iter()
            .filter(|t| {
                !matches!(
                    t,
                    Table::OidcIssuers | Table::OidcRepositories | Table::OidcTrust
                )
            })
            .map(|t| self.unreadable[t.index()])
            .sum();
        (unreadable > 0).then(|| format!("{unreadable} row(s) cannot be read"))
    }

    /// What to do next, in words an operator can act on.
    #[must_use]
    pub fn advice(&self) -> String {
        self.advice_with(self.hidden_by_default())
    }

    /// [`IntegrityReport::advice`] for a list in which `hidden` says whether some rows were
    /// left out.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one text per case
    pub fn advice_with(&self, hidden: bool) -> String {
        // Before everything else, also when rows fail: what is in the database now may be
        // half of an older copy, and the other half may follow.
        if let Some(facts) = &self.refusal
            && let Some(error) = &facts.save_error
            && !(facts.is_finding()
                && self.file_problem.is_none()
                && !self.has_failed_rows()
                && self.set_mac_ok)
        {
            return format!(
                "this server refused its access data, but that refusal could not be saved ({error}), so do not seal or restart the server: it could then use data that nobody checked. Free disk space or repair the data volume, then run `serafd access verify` again"
            );
        }
        if let Some(problem) = &self.file_problem {
            return problem.to_string();
        }
        if let Some(limit) = &self.over_limit {
            return limit.text();
        }
        let unproven = self
            .oidc_rows
            .iter()
            .any(|r| r.state != OidcRowState::Current);
        // With a refusal present and no row failing, the refusal's own text applies, behind one
        // sentence about the job-token rows. Its texts say that every row verifies.
        let refusal_present = self.refusal.is_some();
        let rows_apart = refusal_present && !self.has_failed_rows();
        // `accept` refuses such a row in every state, so it is never the next step here.
        if unproven && !rows_apart {
            return if !self.has_failed_rows() && self.set_mac_ok {
                "the data verifies on its own, but nothing proves that every job-token row is current, so `serafd access accept` refuses it: do not seal or restart the server, because it would then use these rows; first stop whoever can write to the volume, then remove the job-token rows above that are not marked as current with `serafd access remove-rows ID...`, or run `serafd access reset` (every machine must enroll again)"
            } else {
                "nothing proves that every job-token row is current, so `serafd access accept` refuses the data: remove the job-token rows above that are not marked as current with `serafd access remove-rows ID...`, then run `serafd access verify` again, or run `serafd access reset` (every machine must enroll again)"
            }
            .to_owned();
        }
        let in_front = if unproven {
            "nothing proves that every job-token row is current, so `serafd access accept` refuses the data. Remove the job-token rows above that are not marked as current with `serafd access remove-rows ID...`, then run `serafd access verify` again and follow what it says then: an `accept` command shown below no longer fits after the removal. About the refusal itself: "
        } else {
            ""
        };
        let failed_empty = !self.has_failed_rows();
        let refused = self.refused || refusal_present;
        let (generation, fingerprint) = (self.generation.unwrap_or(0), self.fingerprint());
        let accept =
            format!("`serafd access accept --generation {generation} --fingerprint {fingerprint}`");
        let later_key_text = |path: &str, file: u32, database: u32| {
            format!(
                "{path} says that this server last ran with master key {file}, but the database uses master key {database}. If you ran `serafd rekey`, the database is from before it: do not accept it, and restore a backup made after the rekey into a new volume. If there is none, run `serafd access reset`, then `serafd rekey`, then `serafd ca init`. If you never ran `serafd rekey`, someone damaged or planted the file: stop whoever can write to the volume, compare the generation with the highest one in the server's log, and review the data with `serafd identity ls` and `serafd rule ls`. If it is right, run {accept}; if not, run `serafd access reset`, then `serafd ca init`"
            )
        };
        let unusable_text = |path: &str, reason: &str| {
            format!(
                "this server refused its access data earlier, but {path} cannot be used ({reason}), so there is nothing to compare the data with. Compare the generation with the highest one in the server's log and review the data with `serafd identity ls` and `serafd rule ls`. If it is right, run {accept}. If it is not, or you are not sure, run `serafd access reset`, then `serafd ca init`; every machine must then enroll again"
            )
        };
        let text = if let Some(why) = self.accept_impossible() {
            format!(
                "`serafd access accept` is not possible: {why}. Run `serafd access reset`, or restore a backup into a new volume"
            )
        } else if hidden {
            "some rows are not shown: run `serafd access verify --all` and review every row, or run `serafd access reset` to start the access data over".to_owned()
        } else if refused && failed_empty && self.set_mac_ok {
            let again = format!(
                "the data is again the data this server verified last, but it was changed in between: find out who can write to the volume, then run `serafd access accept --generation {generation} --fingerprint {fingerprint}`"
            );
            let not_saved = |error: &str| {
                format!(
                    "the data verifies on its own, but it is not the data this server verified last, so it may be an older copy that someone put back. This finding could not be saved ({error}), so do not seal or restart the server: it would then use this data. Free disk space or repair the data volume, then run `serafd access verify` again"
                )
            };
            match (&self.differences_from_memory, &self.refusal) {
                (Some(d), Some(facts)) if !d.is_empty() && facts.is_finding() => {
                    if let Some(error) = &facts.save_error {
                        not_saved(error)
                    } else if let RefusalKind::Finding {
                        verified_generation,
                        cas_differ: true,
                        ..
                    } = &facts.kind
                    {
                        // `accept` refuses CA rows that differ from the data verified last.
                        cas_differ_advice(*verified_generation)
                    } else {
                        format!(
                            "the data verifies on its own, but it is not the data this server verified last, so it may be an older copy that someone put back. A seal or restart does not clear this, but the list of differences above is lost then, so save this output first. Stop whoever can write to the volume, then run `serafd access reset` (every machine must enroll again), or, only if you can explain the differences above, first block the runners' access to the port, then run `serafd access accept --generation {generation} --fingerprint {fingerprint}` and then at once revoke again what was revoked since"
                        )
                    }
                }
                (Some(d), _) if !d.is_empty() => format!(
                    "the data verifies on its own, but it is not the data this server verified last, so it may be an older copy that someone put back: do not seal or restart the server, because it would then use this data; first stop whoever can write to the volume, then run `serafd access reset` (every machine must enroll again), or, only if you can explain the differences above, first block the runners' access to the port, then run `serafd access accept --generation {generation} --fingerprint {fingerprint}` and then at once revoke again what was revoked since"
                ),
                (Some(_), _) => again,
                (None, Some(facts)) => match &facts.kind {
                    RefusalKind::Finding {
                        is_verified_data: true,
                        ..
                    } => format!(
                        "{again}. The saved finding can be an older one that someone put back, so first compare the generation with the highest one in the server's log"
                    ),
                    RefusalKind::Finding { .. } if facts.save_error.is_some() => {
                        not_saved(facts.save_error.as_deref().unwrap_or_default())
                    }
                    RefusalKind::Finding {
                        verified_generation,
                        cas_differ: true,
                        ..
                    } => cas_differ_advice(*verified_generation),
                    RefusalKind::Finding {
                        verified_generation,
                        ..
                    } if generation > *verified_generation => format!(
                        "the data has a higher generation than the data this server verified last (generation {verified_generation}). That happens if the server stopped while `serafd access accept` or `serafd access reset` was finishing: then run {accept}. If you ran neither, someone changed the database: run `serafd access reset`"
                    ),
                    RefusalKind::Finding {
                        verified_generation,
                        ..
                    } => format!(
                        "this is not the data this server verified last (generation {verified_generation}), so it may be an older copy that someone put back. The list of differences was lost at the last seal or restart: review the data with `serafd identity ls` and `serafd rule ls`. First stop whoever can write to the volume, then run `serafd access reset` (every machine must enroll again), or, only if you know why the data is older, first block the runners' access to the port, then run `serafd access accept --generation {generation} --fingerprint {fingerprint}` and then at once revoke again what was revoked since"
                    ),
                    RefusalKind::Unusable {
                        later_key: Some((file, database)),
                        ..
                    } => later_key_text(&facts.path, *file, *database),
                    RefusalKind::Unusable { reason, .. } => unusable_text(&facts.path, reason),
                },
                (None, None) => format!(
                    "the data verifies now, but it did not when the server was unsealed, and there is no verified copy to compare it with: review it with `serafd identity ls` and `serafd rule ls`, compare the generation with the highest one in the server's log, then run `serafd access accept --generation {generation} --fingerprint {fingerprint}` if it is right, or `serafd access reset` if it is not"
                ),
            }
        } else if refusal_present && failed_empty && !self.set_mac_ok {
            // After job-token rows were removed from refused data the set cannot match; the
            // refusal's own text follows from what the file says. With a file that cannot be
            // used, the plain text for a set that does not match comes first.
            let set_text = SET_MISMATCH;
            match self.refusal.as_deref().map(|f| &f.kind) {
                // The CAs differ: accepting is refused for that reason, and the removal of
                // job-token rows is not what the set mismatch is about.
                Some(RefusalKind::Finding {
                    verified_generation,
                    cas_differ: true,
                    ..
                }) => cas_differ_advice(*verified_generation),
                Some(RefusalKind::Finding {
                    verified_generation,
                    ..
                }) => format!(
                    "every row verifies, but the set does not match. That is expected only if you removed job-token rows just now; if you did not, someone deleted or changed rows: run `serafd access reset` (every machine must enroll again). This server had already refused the data: it verified generation {verified_generation} last, so this may also be an older copy that someone put back. Review it with `serafd identity ls` and `serafd rule ls`. First stop whoever can write to the volume, then run `serafd access reset` (every machine must enroll again), or, only if you know why the data is older, first block the runners' access to the port, then run {accept} and then at once revoke again what was revoked since"
                ),
                Some(RefusalKind::Unusable {
                    later_key: Some((file, database)),
                    ..
                }) => format!(
                    "{set_text}. In addition, {}",
                    later_key_text(
                        self.refusal.as_deref().map_or("", |f| &f.path),
                        *file,
                        *database,
                    )
                ),
                Some(RefusalKind::Unusable { reason, .. }) => format!(
                    "{set_text}. In addition, {}",
                    unusable_text(self.refusal.as_deref().map_or("", |f| &f.path), reason)
                ),
                None => String::new(),
            }
        } else if self.restored && self.refusal.is_none() && self.has_failed_rows() {
            "the access data looks restored from a backup, but some rows fail their check: a verified backup has no failing rows, so either the backup was taken as stored while sealed and already failed, or the database was changed afterwards; prefer `serafd access reset`, and do not accept these rows unless you know why they differ".to_owned()
        } else if self.restored && self.refusal.is_none() {
            format!(
                "restored from a backup: review the rows above with `serafd identity ls` and `serafd rule ls`; if something was revoked or removed after the backup, first block the runners' access to the port, because accepting opens the runner API; then run `serafd access accept --generation {} --fingerprint {}`, and revoke and remove again what was revoked or removed after the backup; if you did not run `serafd restore`, someone changed the database: prefer `serafd access reset`",
                self.generation.unwrap_or(0),
                self.fingerprint()
            )
        } else if !self.has_failed_rows() && !self.set_mac_ok {
            SET_MISMATCH.to_owned()
        } else {
            format!(
                "review the rows above, then run `serafd access accept --generation {} --fingerprint {}` if they are right, or `serafd access reset` to start the access data over",
                self.generation.unwrap_or(0),
                self.fingerprint()
            )
        };
        format!("{in_front}{text}")
    }

    /// Whether the rows with their MACs, the generation and the stored set MAC are the ones of
    /// `snap`.
    pub(crate) fn is_snapshot(&self, snap: &AccessSnapshot) -> bool {
        if snap.generation == 0 {
            return self.generation.is_none() && self.set_mac_ok;
        }
        self.generation == Some(snap.generation)
            && !self.has_failed_rows()
            && self.set_mac_ok
            && macs_equal(&self.fingerprint_mac, &snap.set_mac)
    }

    /// Whether everything matched.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        !self.has_failed_rows() && self.set_mac_ok && !self.refused
    }

    /// A report for a check that could not even read the database.
    pub(crate) fn unreadable() -> Self {
        Self {
            generation: None,
            failed_rows: Vec::new(),
            failed_total: 0,
            unreadable: [0; Table::COUNT],
            ca_failed: false,
            over_limit: None,
            integrity_unreadable: false,
            set_mac_ok: false,
            counts: [0; Table::COUNT],
            differences_from_memory: None,
            differences_total: None,
            failed_details: Vec::new(),
            restored: false,
            refused: false,
            refusal: None,
            file_problem: None,
            oidc_rows: Vec::new(),
            oidc_proof: OidcProof::NoRows,
            fingerprint_mac: [0; 32],
            listing_mac: [0; 32],
        }
    }
}

/// The access data as read from the database, with the outcome of every check.
pub(crate) struct Loaded {
    pub data: AccessData,
    pub report: IntegrityReport,
    /// Every row that failed its check or cannot be read, not only the first
    /// [`MAX_LISTED_ROWS`] that the report keeps. In memory for this call only.
    pub failed: Vec<(Table, String)>,
    /// Whether some row could not be read into a typed row at all.
    pub has_unreadable_rows: bool,
    /// The state of everything besides the OIDC rows, for the proof of a removal; `None` if a row
    /// of the seven other tables fails its check or cannot be read.
    pub moment: Option<oidc::proof::Moment>,
    /// The generation and set MAC as stored in the integrity row, if there is one.
    pub stored_integrity: Option<(u64, Mac)>,
}

/// What a load collects while it reads the tables.
pub(crate) struct Scan {
    pub data: AccessData,
    pub failed: Vec<(Table, String)>,
    /// The description of each of the first [`MAX_LISTED_ROWS`] rows of `failed`.
    pub details: Vec<String>,
    pub unreadable: bool,
    /// How many rows of each table cannot be read into a typed row.
    pub unreadable_by: [u32; Table::COUNT],
    pub counts: [u32; Table::COUNT],
    /// The MAC of every row as stored, by table.
    pub stored: [Vec<Mac>; Table::COUNT],
    pub oidc: Vec<OidcRowInfo>,
    /// Only count the rows that cannot be read: nothing is kept, no MAC is checked.
    pub stream_only: bool,
    /// The rows of `failed` (by position) that get a description: the start and the number.
    pub window: (usize, usize),
}

impl Scan {
    pub(crate) fn new(stream_only: bool) -> Self {
        Self {
            data: AccessData::default(),
            failed: Vec::new(),
            details: Vec::new(),
            unreadable: false,
            unreadable_by: [0; Table::COUNT],
            counts: [0; Table::COUNT],
            stored: Default::default(),
            oidc: Vec::new(),
            stream_only,
            window: (0, MAX_LISTED_ROWS),
        }
    }

    /// Notes a failed row. Only the rows in the window get a description.
    pub(crate) fn fail(&mut self, table: Table, key: String, detail: impl FnOnce() -> String) {
        let at = self.failed.len();
        if at >= self.window.0 && at < self.window.0.saturating_add(self.window.1) {
            self.details.push(detail());
        }
        self.failed.push((table, key));
    }

    /// Counts a row of `table` that cannot be read (its check value is not 32 bytes, say).
    pub(crate) fn count_unreadable(&mut self, table: Table) {
        self.unreadable = true;
        let n = &mut self.unreadable_by[table.index()];
        *n = n.saturating_add(1);
    }

    /// Notes a row that cannot be read into a typed row.
    pub(crate) fn unreadable_row(&mut self, table: Table, key: impl FnOnce() -> String) {
        self.count_unreadable(table);
        if !self.stream_only {
            self.fail(table, key(), || UNREADABLE_ROW.to_owned());
        }
    }
}

/// What a failed row that cannot be read at all says.
pub(crate) const UNREADABLE_ROW: &str = "this row cannot be read at all; only a reset removes it";

pub(crate) fn arr<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.try_into().ok()
}

pub(crate) fn id_text(bytes: &[u8]) -> String {
    arr::<16>(bytes)
        .and_then(|b| IdentityId::from_bytes(b).ok())
        .map_or_else(|| hex(bytes), |id| id.to_string())
}

// ---- reading cells ----

/// What a reader makes of a row: the typed row and the MAC it stores, or nothing if some cell
/// cannot be read as what its column holds.
pub(crate) type Parsed<T> = Option<(T, Vec<u8>)>;

/// The longest cell of a column that holds a number.
pub(crate) const NUM: usize = 32;
/// The longest cell of a column that holds an id, a MAC or a verifier.
pub(crate) const ID: usize = 64;

fn int(r: &Row<'_>, i: usize) -> Option<i64> {
    r.get::<_, i64>(i).ok()
}

#[allow(clippy::option_option, reason = "outer: readable; inner: NULL or not")]
fn opt_int(r: &Row<'_>, i: usize) -> Option<Option<i64>> {
    r.get::<_, Option<i64>>(i).ok()
}

fn text(r: &Row<'_>, i: usize) -> Option<String> {
    r.get::<_, String>(i).ok()
}

fn blob(r: &Row<'_>, i: usize) -> Option<Vec<u8>> {
    r.get::<_, Vec<u8>>(i).ok()
}

/// Whether the row has a cell over its size limit (the last column the guarded select adds).
pub(crate) fn oversized(r: &Row<'_>) -> bool {
    let last = r.as_ref().column_count().saturating_sub(1);
    r.get::<_, i64>(last).is_ok_and(|v| v != 0)
}

/// A cell as it appears in the key of a row that cannot be read: short, printable and never
/// able to imitate another key.
pub(crate) fn shown(r: &Row<'_>, i: usize) -> String {
    use rusqlite::types::ValueRef;
    const MAX_SHOWN: usize = 48;
    let cut = |mut s: String| {
        if s.chars().count() > MAX_SHOWN {
            s = s.chars().take(MAX_SHOWN).collect::<String>() + "...";
        }
        s
    };
    match r.get_ref(i) {
        Ok(ValueRef::Null) if oversized(r) => "(over the size limit)".to_owned(),
        Ok(ValueRef::Null) => "NULL".to_owned(),
        Ok(ValueRef::Integer(v)) => v.to_string(),
        Ok(ValueRef::Real(_)) => "(a number with a fraction)".to_owned(),
        Ok(ValueRef::Text(t)) => cut(escape_control(&String::from_utf8_lossy(t))),
        Ok(ValueRef::Blob(b)) if b.len() == 16 => id_text(b),
        Ok(ValueRef::Blob(b)) => cut(hex(&b[..b.len().min(MAX_SHOWN / 2)])),
        Err(_) => "?".to_owned(),
    }
}

/// The cell as a hex key (a serial or a token id), or what [`shown`] says of it.
fn shown_hex(r: &Row<'_>, i: usize) -> String {
    match blob(r, i) {
        Some(b) if b.len() <= 32 => hex(&b),
        _ => shown(r, i),
    }
}

fn shown_id(r: &Row<'_>, i: usize) -> String {
    match blob(r, i) {
        Some(b) if b.len() <= 32 => id_text(&b),
        _ => shown(r, i),
    }
}

// ---- the seven tables ----

const CA_COLS: &[Col] = &[
    Col("ca_id", NUM),
    Col("state", NUM),
    Col("cert_der", CA_CELL),
    Col("key_blob", CA_CELL),
    Col("created_at", NUM),
    Col("mac", ID),
];

const IDENTITY_COLS: &[Col] = &[
    Col("id", ID),
    Col("kind", NUM),
    Col("name", TEXT_CELL),
    Col("status", NUM),
    Col("expires_at", NUM),
    Col("created_at", NUM),
    Col("enrolled_at", NUM),
    Col("mac", ID),
];

const RULE_COLS: &[Col] = &[
    Col("identity_id", ID),
    Col("kind", NUM),
    Col("repository", TEXT_CELL),
    Col("environment", TEXT_CELL),
    Col("allow_protected", NUM),
    Col("created_at", NUM),
    Col("mac", ID),
];

const PROTECTED_COLS: &[Col] = &[
    Col("repository", TEXT_CELL),
    Col("environment", TEXT_CELL),
    Col("created_at", NUM),
    Col("mac", ID),
];

const CERT_COLS: &[Col] = &[
    Col("serial", ID),
    Col("identity_id", ID),
    Col("ca_id", NUM),
    Col("state", NUM),
    Col("issued_at", NUM),
    Col("not_after", NUM),
    Col("first_used_at", NUM),
    Col("revoked_at", NUM),
    Col("mac", ID),
];

const TOKEN_COLS: &[Col] = &[
    Col("id", ID),
    Col("identity_id", ID),
    Col("kind", NUM),
    Col("verifier", ID),
    Col("created_at", NUM),
    Col("expires_at", NUM),
    Col("used_at", NUM),
    Col("created_by", TEXT_CELL),
    Col("mac", ID),
];

const LIFECYCLE_COLS: &[Col] = &[
    Col("scope", NUM),
    Col("repository", TEXT_CELL),
    Col("environment", TEXT_CELL),
    Col("name", TEXT_CELL),
    Col("enabled", NUM),
    Col("expires_at", NUM),
    Col("remind_mask", NUM),
    Col("updated_at", NUM),
    Col("mac", ID),
];

fn parse_ca(r: &Row<'_>) -> Parsed<CaRow> {
    Some((
        CaRow {
            ca_id: u32::try_from(int(r, 0)?).ok()?,
            state: CaState::from_code(u8::try_from(int(r, 1)?).ok()?)?,
            cert_der: blob(r, 2)?,
            key_blob: blob(r, 3)?,
            created_at: int(r, 4)?,
        },
        blob(r, 5)?,
    ))
}

fn parse_identity(r: &Row<'_>) -> Parsed<IdentityRow> {
    Some((
        IdentityRow {
            id: IdentityId::from_bytes(arr(&blob(r, 0)?)?).ok()?,
            kind: IdentityKind::from_code(u8::try_from(int(r, 1)?).ok()?)?,
            name: IdentityName::new(&text(r, 2)?).ok()?,
            status: IdentityStatus::from_code(u8::try_from(int(r, 3)?).ok()?)?,
            expires_at: opt_int(r, 4)?,
            created_at: int(r, 5)?,
            enrolled_at: opt_int(r, 6)?,
        },
        blob(r, 7)?,
    ))
}

fn parse_rule(r: &Row<'_>) -> Parsed<RuleRow> {
    Some((
        RuleRow {
            identity_id: IdentityId::from_bytes(arr(&blob(r, 0)?)?).ok()?,
            rule: Rule::from_columns(
                u8::try_from(int(r, 1)?).ok()?,
                &text(r, 2)?,
                &text(r, 3)?,
                int(r, 4)? == 1,
            )?,
            created_at: int(r, 5)?,
        },
        blob(r, 6)?,
    ))
}

fn parse_protected(r: &Row<'_>) -> Parsed<ProtectedRow> {
    Some((
        ProtectedRow {
            repository: text(r, 0)?,
            environment: text(r, 1)?,
            created_at: int(r, 2)?,
        },
        blob(r, 3)?,
    ))
}

fn parse_cert(r: &Row<'_>) -> Parsed<CertRow> {
    Some((
        CertRow {
            serial: arr(&blob(r, 0)?)?,
            identity_id: IdentityId::from_bytes(arr(&blob(r, 1)?)?).ok()?,
            ca_id: u32::try_from(int(r, 2)?).ok()?,
            state: CertificateState::from_code(u8::try_from(int(r, 3)?).ok()?)?,
            issued_at: int(r, 4)?,
            not_after: int(r, 5)?,
            first_used_at: opt_int(r, 6)?,
            revoked_at: opt_int(r, 7)?,
        },
        blob(r, 8)?,
    ))
}

fn parse_token(r: &Row<'_>) -> Parsed<TokenRow> {
    Some((
        TokenRow {
            id: arr(&blob(r, 0)?)?,
            identity_id: IdentityId::from_bytes(arr(&blob(r, 1)?)?).ok()?,
            kind: IdentityKind::from_code(u8::try_from(int(r, 2)?).ok()?)?,
            verifier: TokenVerifier::new(arr(&blob(r, 3)?)?),
            created_at: int(r, 4)?,
            expires_at: int(r, 5)?,
            used_at: opt_int(r, 6)?,
            created_by: text(r, 7)?,
        },
        blob(r, 8)?,
    ))
}

/// The key of a lifecycle row as far as its cells can be read; `None` if one of the four cannot.
fn lifecycle_key(r: &Row<'_>) -> Option<LifecycleKey> {
    Some(LifecycleKey {
        scope: u8::try_from(int(r, 0)?).ok()?,
        repository: text(r, 1)?,
        environment: text(r, 2)?,
        name: text(r, 3)?,
    })
}

fn parse_lifecycle(r: &Row<'_>) -> Parsed<LifecycleRow> {
    let row = LifecycleRow {
        key: lifecycle_key(r)?,
        enabled: match int(r, 4)? {
            0 => false,
            1 => true,
            _ => return None,
        },
        expires_at: opt_int(r, 5)?,
        remind_mask: u8::try_from(int(r, 6)?).ok()?,
        updated_at: int(r, 7)?,
    };
    row.is_valid().then_some((row, blob(r, 8)?))
}

/// The text of the key of a lifecycle row that cannot be read.
fn lifecycle_key_text(r: &Row<'_>) -> String {
    match lifecycle_key(r) {
        Some(key) => key.subject(),
        None => format!(
            "variable:{}:{}:{}:{}",
            shown(r, 0),
            shown(r, 1),
            shown(r, 2),
            shown(r, 3)
        ),
    }
}

fn unreadable_ca_key(r: &Row<'_>) -> String {
    format!("ca {}", shown(r, 0))
}

fn unreadable_identity_key(r: &Row<'_>) -> String {
    shown_id(r, 0)
}

fn unreadable_rule_key(r: &Row<'_>) -> String {
    format!(
        "{} {} {} {}",
        shown_id(r, 0),
        shown(r, 1),
        shown(r, 2),
        shown(r, 3)
    )
}

fn unreadable_protected_key(r: &Row<'_>) -> String {
    format!("{}/{}", shown(r, 0), shown(r, 1))
}

fn unreadable_hex_key(r: &Row<'_>) -> String {
    shown_hex(r, 0)
}

/// How one of the seven tables is read.
struct TableRead<T> {
    table: Table,
    cols: &'static [Col],
    parse: fn(&Row<'_>) -> Parsed<T>,
    mac_of: fn(&AccessKey, &T) -> Result<Mac, StoreError>,
    describe: fn(&T) -> String,
    /// The key a row has in a report.
    key_of: fn(&T) -> String,
    /// The key of a row that cannot be read.
    unreadable_key: fn(&Row<'_>) -> String,
    insert: fn(&mut AccessData, T),
}

fn read_table<T>(
    conn: &Connection,
    key: &AccessKey,
    scan: &mut Scan,
    spec: &TableRead<T>,
) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(&guarded_select(spec.table.name(), spec.cols))?;
    let mut rows = stmt.query([])?;
    let table = spec.table;
    while let Some(r) = rows.next()? {
        scan.counts[table.index()] = scan.counts[table.index()].saturating_add(1);
        let parsed = if oversized(r) { None } else { (spec.parse)(r) };
        let Some((row, stored_mac)) = parsed else {
            scan.unreadable_row(table, || (spec.unreadable_key)(r));
            continue;
        };
        if scan.stream_only {
            continue;
        }
        let bad = !macs_equal(&(spec.mac_of)(key, &row)?, &stored_mac);
        match arr::<32>(&stored_mac) {
            Some(m) => scan.stored[table.index()].push(m),
            None => scan.count_unreadable(table),
        }
        if bad {
            scan.fail(table, (spec.key_of)(&row), || (spec.describe)(&row));
        }
        (spec.insert)(&mut scan.data, row);
    }
    Ok(())
}

/// Reads the seven tables of identities, rules, certificates and the like into `scan`.
#[allow(clippy::too_many_lines)] // one block per table
fn read_tables(conn: &Connection, key: &AccessKey, scan: &mut Scan) -> Result<(), StoreError> {
    read_table(
        conn,
        key,
        scan,
        &TableRead {
            table: Table::CertificateAuthorities,
            cols: CA_COLS,
            parse: parse_ca,
            mac_of: ca_mac,
            describe: describe_ca,
            key_of: |row| format!("ca {}", row.ca_id),
            unreadable_key: unreadable_ca_key,
            insert: |d, row| {
                d.cas.insert(row.ca_id, row);
            },
        },
    )?;
    read_table(
        conn,
        key,
        scan,
        &TableRead {
            table: Table::Identities,
            cols: IDENTITY_COLS,
            parse: parse_identity,
            mac_of: identity_mac,
            describe: describe_identity,
            key_of: |row| row.id.to_string(),
            unreadable_key: unreadable_identity_key,
            insert: |d, row| {
                d.identities.insert(row.id, row);
            },
        },
    )?;
    read_table(
        conn,
        key,
        scan,
        &TableRead {
            table: Table::AccessRules,
            cols: RULE_COLS,
            parse: parse_rule,
            mac_of: rule_mac,
            describe: describe_rule,
            key_of: |row| {
                let key = rule_key(row.identity_id, &row.rule);
                format!("{} {} {} {}", key.0, key.1, key.2, key.3)
            },
            unreadable_key: unreadable_rule_key,
            insert: |d, row| {
                d.rules.insert(rule_key(row.identity_id, &row.rule), row);
            },
        },
    )?;
    read_table(
        conn,
        key,
        scan,
        &TableRead {
            table: Table::ProtectedEnvironments,
            cols: PROTECTED_COLS,
            parse: parse_protected,
            mac_of: protected_mac,
            describe: describe_protected,
            key_of: |row| format!("{}/{}", row.repository, row.environment),
            unreadable_key: unreadable_protected_key,
            insert: |d, row| {
                d.protected
                    .insert((row.repository.clone(), row.environment.clone()), row);
            },
        },
    )?;
    read_table(
        conn,
        key,
        scan,
        &TableRead {
            table: Table::Certificates,
            cols: CERT_COLS,
            parse: parse_cert,
            mac_of: cert_mac,
            describe: describe_cert,
            key_of: |row| hex(&row.serial),
            unreadable_key: unreadable_hex_key,
            insert: |d, row| {
                d.certs.insert(row.serial, row);
            },
        },
    )?;
    read_table(
        conn,
        key,
        scan,
        &TableRead {
            table: Table::EnrollmentTokens,
            cols: TOKEN_COLS,
            parse: parse_token,
            mac_of: token_mac,
            describe: describe_token,
            key_of: |row| hex(&row.id),
            unreadable_key: unreadable_hex_key,
            insert: |d, row| {
                d.tokens.insert(row.id, row);
            },
        },
    )?;
    read_table(
        conn,
        key,
        scan,
        &TableRead {
            table: Table::VariableLifecycle,
            cols: LIFECYCLE_COLS,
            parse: parse_lifecycle,
            mac_of: lifecycle_mac,
            describe: describe_lifecycle,
            key_of: |row| row.key.subject(),
            unreadable_key: lifecycle_key_text,
            insert: |d, row| {
                d.lifecycle.insert(row.key.clone(), row);
            },
        },
    )?;
    Ok(())
}

fn opt_utc(t: Option<i64>) -> String {
    t.map_or_else(|| "never".to_owned(), format_utc)
}

fn cert_fingerprint(der: &[u8]) -> String {
    hex(&super::ca::ca_certificate_fingerprint(der))
}

fn describe_ca(r: &CaRow) -> String {
    format!(
        "state {:?}, certificate fingerprint (BLAKE2b-256) {}, created {}",
        r.state,
        cert_fingerprint(&r.cert_der),
        format_utc(r.created_at)
    )
}

fn describe_identity(r: &IdentityRow) -> String {
    format!(
        "name {}, kind {}, status {}, expires {}, created {}",
        r.name,
        r.kind,
        r.status.as_str(),
        opt_utc(r.expires_at),
        format_utc(r.created_at)
    )
}

fn describe_rule(r: &RuleRow) -> String {
    format!("identity {}, rule {}", r.identity_id, r.rule)
}

fn describe_protected(r: &ProtectedRow) -> String {
    format!(
        "{}/{} is protected, created {}",
        r.repository,
        r.environment,
        format_utc(r.created_at)
    )
}

fn describe_cert(r: &CertRow) -> String {
    format!(
        "identity {}, ca {}, state {:?}, not after {}, revoked {}",
        r.identity_id,
        r.ca_id,
        r.state,
        format_utc(r.not_after),
        opt_utc(r.revoked_at)
    )
}

fn describe_token(r: &TokenRow) -> String {
    format!(
        "identity {}, kind {}, expires {}, used {}",
        r.identity_id,
        r.kind,
        format_utc(r.expires_at),
        opt_utc(r.used_at)
    )
}

fn describe_lifecycle(r: &LifecycleRow) -> String {
    format!(
        "{}: {}, expires {}, reminders {}",
        r.key.subject(),
        if r.enabled { "enabled" } else { "disabled" },
        opt_utc(r.expires_at),
        crate::lifecycle::Reminders::from_bits(r.remind_mask).map_or_else(
            || "invalid".to_owned(),
            crate::lifecycle::Reminders::describe
        ),
    )
}

/// What the integrity row holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IntegrityRead {
    /// There is no row.
    Missing,
    /// The generation and the set MAC.
    Row(u64, Mac),
    /// There is a row, but its generation or its set MAC cannot be read: the generation is not a
    /// number from 1 to 2^62, or the set MAC is not 32 bytes.
    Unreadable,
}

/// The largest generation a row may hold. A larger number cannot come from this server, and a
/// counter that starts there would soon overflow.
const MAX_GENERATION: i64 = 1 << 62;

/// Reads the integrity row without failing on what it holds.
pub(crate) fn read_integrity_state(conn: &Connection) -> Result<IntegrityRead, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT CASE WHEN octet_length(generation) <= 32 THEN generation END, \
                CASE WHEN octet_length(set_mac) <= 64 THEN set_mac END \
         FROM access_integrity WHERE id = 1",
    )?;
    let mut rows = stmt.query([])?;
    let Some(r) = rows.next()? else {
        return Ok(IntegrityRead::Missing);
    };
    let generation = int(r, 0).filter(|g| (1..=MAX_GENERATION).contains(g));
    let mac = blob(r, 1).and_then(|m| arr::<32>(&m));
    Ok(match (generation, mac) {
        (Some(g), Some(mac)) => IntegrityRead::Row(g.unsigned_abs(), mac),
        _ => IntegrityRead::Unreadable,
    })
}

/// Reads the integrity row: generation and set MAC. An unreadable row is an integrity error.
pub(crate) fn read_integrity(conn: &Connection) -> Result<Option<(u64, Mac)>, StoreError> {
    match read_integrity_state(conn)? {
        IntegrityRead::Missing => Ok(None),
        IntegrityRead::Row(generation, mac) => Ok(Some((generation, mac))),
        IntegrityRead::Unreadable => Err(StoreError::Integrity),
    }
}

/// When the integrity row was last written, Unix seconds. `None` if there is no row, or the
/// cell cannot be read.
pub(crate) fn read_integrity_changed_at(conn: &Connection) -> Result<Option<i64>, StoreError> {
    let mut stmt =
        conn.prepare("SELECT CASE WHEN octet_length(updated_at) <= 32 THEN updated_at END FROM access_integrity WHERE id = 1")?;
    let mut rows = stmt.query([])?;
    Ok(rows.next()?.and_then(|r| int(r, 0)))
}

/// The set MAC that a restore moved aside (evidence only), if there is one and it can be read.
pub(crate) fn read_restored_set_mac(conn: &Connection) -> Result<Option<Mac>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT CASE WHEN octet_length(restored_set_mac) <= 64 THEN restored_set_mac END \
         FROM access_integrity WHERE id = 1",
    )?;
    let mut rows = stmt.query([])?;
    Ok(rows.next()?.and_then(|r| blob(r, 0)).and_then(|m| arr(&m)))
}

/// The rows of each table, counted before anything is read.
pub(crate) fn count_all(conn: &Connection) -> Result<[u64; Table::COUNT], StoreError> {
    let mut counts = [0_u64; Table::COUNT];
    for table in Table::ALL {
        counts[table.index()] = count_rows(conn, table)?;
    }
    Ok(counts)
}

/// How many rows of each table cannot be read into a typed row, found without keeping a row:
/// what a reset deletes without being able to say what it was.
pub(crate) fn count_unreadable(
    conn: &Connection,
    key: &AccessKey,
) -> Result<[u32; Table::COUNT], StoreError> {
    let mut scan = Scan::new(true);
    read_tables(conn, key, &mut scan)?;
    oidc::rows::read_tables(conn, key, &mut scan)?;
    Ok(scan.unreadable_by)
}

fn saturating_counts(counts: &[u64; Table::COUNT]) -> [u32; Table::COUNT] {
    counts.map(|n| u32::try_from(n).unwrap_or(u32::MAX))
}

/// Reads all ten tables and the integrity row and checks every row MAC and the set MAC. Rows
/// that fail are still returned in `data`, so that an operator can accept them as they are;
/// nothing uses them before that. A row that cannot be read is a failed row, never a failed
/// load.
///
/// The rows are counted first. If a limit on the rows is broken, nothing is read: the report
/// says so, and `data` is empty. A cell over its size limit is never read, and its row cannot
/// be read.
///
/// The caller holds the connection lock, and the database is opened exclusively, so nothing
/// changes between the reads.
pub(crate) fn load(conn: &Connection, key: &AccessKey) -> Result<Loaded, StoreError> {
    load_window(conn, key, 0, MAX_LISTED_ROWS)
}

/// [`load`], with the failed rows from the `start`th on, `size` of them, in the report and
/// with a description. Every failed row is still counted and checked.
#[allow(clippy::too_many_lines)] // the checks of one load
pub(crate) fn load_window(
    conn: &Connection,
    key: &AccessKey,
    start: usize,
    size: usize,
) -> Result<Loaded, StoreError> {
    #[cfg(any(test, feature = "test-util"))]
    crate::probe::count_access_load();
    let counted = count_all(conn)?;
    let integrity_read = read_integrity_state(conn)?;
    let integrity = match integrity_read {
        IntegrityRead::Row(g, m) => Some((g, m)),
        _ => None,
    };
    let integrity_unreadable = integrity_read == IntegrityRead::Unreadable;
    if let Some(limit) = over_limit(&counted) {
        let mut report = IntegrityReport::unreadable();
        report.generation = integrity.map(|(g, _)| g);
        report.counts = saturating_counts(&counted);
        report.over_limit = Some(limit);
        report.integrity_unreadable = integrity_unreadable;
        return Ok(Loaded {
            data: AccessData::default(),
            report,
            failed: Vec::new(),
            has_unreadable_rows: true,
            moment: None,
            stored_integrity: integrity,
        });
    }
    let mut scan = Scan::new(false);
    scan.window = (start, size);
    read_tables(conn, key, &mut scan)?;
    oidc::rows::read_tables(conn, key, &mut scan)?;
    if integrity_unreadable {
        scan.unreadable = true;
    }
    // A row that breaks a link rule is a failed row, whatever its MAC says.
    let violations = oidc::check_links(&scan.data);
    if !violations.is_empty() {
        // Looked up in sets and maps, so that the cost grows with the rows and not with the
        // rows times the rows that fail.
        let mut failed: HashSet<(Table, String)> = scan.failed.iter().cloned().collect();
        let mut first_of_key: HashMap<(Table, &str), usize> = HashMap::new();
        for (i, info) in scan.oidc.iter().enumerate() {
            first_of_key.entry((info.table, &*info.key)).or_insert(i);
        }
        let mut to_fail = Vec::new();
        let mut new_failures = Vec::new();
        for violation in violations {
            if let Some(&i) = first_of_key.get(&(violation.table, violation.key.as_str())) {
                to_fail.push(i);
            }
            let key = (violation.table, violation.key);
            if !failed.contains(&key) {
                new_failures.push((key.clone(), violation.rule));
                failed.insert(key);
            }
        }
        drop(first_of_key);
        for ((table, row), rule) in new_failures {
            scan.fail(table, row, || {
                format!("breaks a rule of the job-token data: {}", rule.text())
            });
        }
        for i in to_fail {
            scan.oidc[i].state = OidcRowState::Failed;
        }
    }
    let restored_evidence = read_restored_set_mac(conn)?;

    let macs = scan.data.macs(key)?;
    let fingerprint_mac = set_mac(key, integrity.map_or(0, |(g, _)| g), &macs)?;
    // The set MAC over the MACs as stored: it holds when no row was added, removed or replaced,
    // whatever the content of a row that fails its own MAC says (the stored set), and it is the
    // whole state a restore started from when it equals the evidence the restore left.
    let stored_set = match integrity {
        Some((generation, _)) if !scan.unreadable => Some(set_mac(key, generation, &scan.stored)?),
        _ => None,
    };
    // The stored set and the restore evidence cover the MACs as stored, not the content. Someone
    // can copy old OIDC tables, the old generation, the old set MAC (or evidence) and the old
    // MAC columns of tables 1 to 7 while the content of those tables stays current. The content
    // then fails its MAC. So these two proofs hold only if every row of tables 1 to 7 passes its
    // own MAC and passes the link rules (a failed row of the OIDC tables is named, not trusted).
    let others_pass = scan.failed.iter().all(|(t, _)| {
        matches!(
            t,
            Table::OidcIssuers | Table::OidcRepositories | Table::OidcTrust
        )
    });
    // An unreadable row of the seven other tables is a failed row too; an unreadable OIDC row says
    // nothing about them.
    let moment = if others_pass {
        let mut others = macs.clone();
        for (table, macs) in Table::ALL.iter().zip(&mut others) {
            if matches!(
                table,
                Table::OidcIssuers | Table::OidcRepositories | Table::OidcTrust
            ) {
                macs.clear();
            }
        }
        // Kept in memory only, and compared only with a value made here.
        Some(oidc::proof::Moment {
            generation: integrity.map_or(0, |(g, _)| g),
            others: set_mac(key, 0, &others)?,
        })
    } else {
        None
    };
    let oidc_proof = if scan.oidc.is_empty() {
        OidcProof::NoRows
    } else if !others_pass {
        OidcProof::Unproven
    } else {
        match (integrity, stored_set) {
            (Some((_, stored)), Some(over_stored)) if macs_equal(&over_stored, &stored) => {
                OidcProof::StoredSet
            }
            (Some((_, stored)), Some(over_stored))
                if stored == [0_u8; 32]
                    && restored_evidence.is_some_and(|e| macs_equal(&over_stored, &e)) =>
            {
                OidcProof::Restored
            }
            _ => OidcProof::Unproven,
        }
    };
    let (generation, set_mac_ok) = match integrity {
        None => (
            None,
            !scan.unreadable && scan.counts.iter().all(|c| *c == 0),
        ),
        Some((generation, stored_mac)) => (
            Some(generation),
            !scan.unreadable && macs_equal(&fingerprint_mac, &stored_mac),
        ),
    };
    let doubt = if matches!(oidc_proof, OidcProof::StoredSet | OidcProof::Restored) {
        OidcRowState::Current
    } else {
        OidcRowState::InDoubt
    };
    for row in &mut scan.oidc {
        if row.state == OidcRowState::Current {
            row.state = doubt;
        }
    }
    Ok(Loaded {
        data: scan.data,
        report: IntegrityReport {
            generation,
            failed_rows: scan.failed.iter().skip(start).take(size).cloned().collect(),
            failed_total: scan.failed.len(),
            ca_failed: scan
                .failed
                .iter()
                .any(|(t, _)| *t == Table::CertificateAuthorities),
            unreadable: scan.unreadable_by,
            over_limit: None,
            integrity_unreadable,
            set_mac_ok,
            counts: scan.counts,
            differences_from_memory: None,
            differences_total: None,
            failed_details: scan.details,
            restored: integrity.is_some_and(|(_, stored)| stored == [0_u8; 32]),
            refused: false,
            refusal: None,
            file_problem: None,
            oidc_rows: scan.oidc,
            oidc_proof,
            fingerprint_mac,
            listing_mac: listing_mac(
                key,
                &scan.stored,
                integrity,
                integrity_unreadable,
                restored_evidence,
                &scan.unreadable_by,
                &scan.failed,
            )?,
        },
        failed: scan.failed,
        has_unreadable_rows: scan.unreadable,
        moment,
        stored_integrity: integrity,
    })
}

/// The CA rows a reset may keep, read without keeping the others.
pub(crate) struct ResetCas {
    /// The rows that can be read and pass their check.
    pub passing: BTreeMap<u32, CaRow>,
    /// How many rows do not: they fail their check, or cannot be read.
    pub failed: usize,
    /// How many rows that pass were left out because the table holds more than a CA set may.
    pub excess: usize,
    /// The numbers of the first [`MAX_LISTED_ROWS`] of those that can be read.
    pub failed_ids: Vec<u32>,
}

/// Reads the CA table for a reset: one row at a time, keeping only what passes its check, so
/// that a table far over its limit is read in the memory of its few good rows.
pub(crate) fn read_cas_for_reset(
    conn: &Connection,
    key: &AccessKey,
) -> Result<ResetCas, StoreError> {
    let mut out = ResetCas {
        passing: BTreeMap::new(),
        failed: 0,
        excess: 0,
        failed_ids: Vec::new(),
    };
    let mut stmt = conn.prepare(&guarded_select(
        Table::CertificateAuthorities.name(),
        CA_COLS,
    ))?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let parsed = if oversized(r) { None } else { parse_ca(r) };
        match parsed {
            Some((row, mac)) if macs_equal(&ca_mac(key, &row)?, &mac) => {
                if out.passing.len() < usize::try_from(MAX_CA_ROWS).unwrap_or(usize::MAX) {
                    out.passing.insert(row.ca_id, row);
                } else {
                    out.excess += 1;
                }
            }
            other => {
                out.failed += 1;
                if let Some((row, _)) = other
                    && out.failed_ids.len() < MAX_LISTED_ROWS
                {
                    out.failed_ids.push(row.ca_id);
                }
            }
        }
    }
    Ok(out)
}

/// A stored lifecycle row for a reset: its key if the key names a possible variable, the key as
/// text, and the row if it can be read and passes its check.
pub(crate) struct LifecycleStored {
    pub key: Option<LifecycleKey>,
    pub subject: String,
    pub row: Option<LifecycleRow>,
}

/// Calls `f` for every stored lifecycle row, one at a time, until it says to stop.
pub(crate) fn each_lifecycle(
    conn: &Connection,
    key: &AccessKey,
    mut f: impl FnMut(LifecycleStored) -> std::ops::ControlFlow<()>,
) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(&guarded_select(
        Table::VariableLifecycle.name(),
        LIFECYCLE_COLS,
    ))?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let parsed = if oversized(r) {
            None
        } else {
            parse_lifecycle(r)
        };
        let row = match parsed {
            Some((row, mac)) if macs_equal(&lifecycle_mac(key, &row)?, &mac) => Some(row),
            _ => None,
        };
        let subject = row
            .as_ref()
            .map_or_else(|| lifecycle_key_text(r), |row| row.key.subject());
        let key = row.as_ref().map_or_else(
            // An oversized cell reads as NULL, so an oversized key cell gives no key; an
            // oversized cell elsewhere in the row leaves the key as it is.
            || lifecycle_key(r).filter(LifecycleKey::is_valid),
            |row| Some(row.key.clone()),
        );
        if f(LifecycleStored { key, subject, row }).is_break() {
            break;
        }
    }
    Ok(())
}

/// Writes the difference between `old` and `new` to the database inside `tx`, with
/// fresh row MACs for every row that is added or changed. Deletes go children
/// first, inserts parents first, and certificate state changes in an order that
/// never breaks the "one current, one previous" indexes.
#[allow(clippy::too_many_lines)] // one block per table
pub(crate) fn write_diff(
    tx: &Transaction<'_>,
    old: &AccessData,
    new: &AccessData,
    key: &AccessKey,
) -> Result<(), StoreError> {
    // Deletes, children first.
    for k in old.tokens.keys().filter(|k| !new.tokens.contains_key(*k)) {
        tx.execute(
            "DELETE FROM enrollment_tokens WHERE id = ?1",
            [k.as_slice()],
        )?;
    }
    for k in old.certs.keys().filter(|k| !new.certs.contains_key(*k)) {
        tx.execute("DELETE FROM certificates WHERE serial = ?1", [k.as_slice()])?;
    }
    for k in old.rules.keys().filter(|k| !new.rules.contains_key(*k)) {
        tx.execute(
            "DELETE FROM access_rules WHERE identity_id = ?1 AND kind = ?2 \
             AND repository = ?3 AND environment = ?4",
            params![k.0.to_bytes().as_slice(), k.1, k.2, k.3],
        )?;
    }
    for k in old
        .protected
        .keys()
        .filter(|k| !new.protected.contains_key(*k))
    {
        tx.execute(
            "DELETE FROM protected_environments WHERE repository = ?1 AND environment = ?2",
            params![k.0, k.1],
        )?;
    }
    // The policies, mappings and issuers go before the identities their policies name.
    oidc::rows::delete_removed(tx, old, new)?;
    for k in old
        .identities
        .keys()
        .filter(|k| !new.identities.contains_key(*k))
    {
        tx.execute(
            "DELETE FROM identities WHERE id = ?1",
            [k.to_bytes().as_slice()],
        )?;
    }
    for k in old.cas.keys().filter(|k| !new.cas.contains_key(*k)) {
        tx.execute("DELETE FROM certificate_authorities WHERE ca_id = ?1", [k])?;
    }

    // Changes and inserts, parents first.
    for row in new.cas.values() {
        let mac = ca_mac(key, row)?;
        match old.cas.get(&row.ca_id) {
            Some(o) if o == row => {}
            Some(_) => {
                tx.execute(
                    "UPDATE certificate_authorities SET state = ?2, cert_der = ?3, key_blob = ?4, \
                     created_at = ?5, mac = ?6 WHERE ca_id = ?1",
                    params![
                        row.ca_id,
                        row.state.code(),
                        row.cert_der,
                        row.key_blob,
                        row.created_at,
                        mac.as_slice()
                    ],
                )?;
            }
            None => {
                tx.execute(
                    "INSERT INTO certificate_authorities (ca_id, state, cert_der, key_blob, created_at, mac) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        row.ca_id,
                        row.state.code(),
                        row.cert_der,
                        row.key_blob,
                        row.created_at,
                        mac.as_slice()
                    ],
                )?;
            }
        }
    }
    for row in new.identities.values() {
        let mac = identity_mac(key, row)?;
        let id = row.id.to_bytes();
        match old.identities.get(&row.id) {
            Some(o) if o == row => {}
            Some(_) => {
                // last_seen_at is not touched: it is outside the MAC.
                tx.execute(
                    "UPDATE identities SET kind = ?2, name = ?3, status = ?4, expires_at = ?5, \
                     created_at = ?6, enrolled_at = ?7, mac = ?8 WHERE id = ?1",
                    params![
                        id.as_slice(),
                        row.kind.code(),
                        row.name.as_str(),
                        row.status.code(),
                        row.expires_at,
                        row.created_at,
                        row.enrolled_at,
                        mac.as_slice()
                    ],
                )?;
            }
            None => {
                tx.execute(
                    "INSERT INTO identities (id, kind, name, status, expires_at, created_at, enrolled_at, mac) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        id.as_slice(),
                        row.kind.code(),
                        row.name.as_str(),
                        row.status.code(),
                        row.expires_at,
                        row.created_at,
                        row.enrolled_at,
                        mac.as_slice()
                    ],
                )?;
            }
        }
    }
    // After the identities (policies name them), before nothing that refers to them.
    oidc::rows::upsert_changed(tx, old, new, key)?;
    for row in new.protected.values() {
        let k = (row.repository.clone(), row.environment.clone());
        let mac = protected_mac(key, row)?;
        match old.protected.get(&k) {
            Some(o) if o == row => {}
            Some(_) => {
                tx.execute(
                    "UPDATE protected_environments SET created_at = ?3, mac = ?4 \
                     WHERE repository = ?1 AND environment = ?2",
                    params![
                        row.repository,
                        row.environment,
                        row.created_at,
                        mac.as_slice()
                    ],
                )?;
            }
            None => {
                tx.execute(
                    "INSERT INTO protected_environments (repository, environment, created_at, mac) \
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        row.repository,
                        row.environment,
                        row.created_at,
                        mac.as_slice()
                    ],
                )?;
            }
        }
    }
    for (k, row) in &new.rules {
        let mac = rule_mac(key, row)?;
        let (kind, repository, environment, allow) = row.rule.columns();
        match old.rules.get(k) {
            Some(o) if o == row => {}
            Some(_) => {
                tx.execute(
                    "UPDATE access_rules SET allow_protected = ?5, created_at = ?6, mac = ?7 \
                     WHERE identity_id = ?1 AND kind = ?2 AND repository = ?3 AND environment = ?4",
                    params![
                        row.identity_id.to_bytes().as_slice(),
                        kind,
                        repository,
                        environment,
                        i64::from(allow),
                        row.created_at,
                        mac.as_slice()
                    ],
                )?;
            }
            None => {
                tx.execute(
                    "INSERT INTO access_rules (identity_id, kind, repository, environment, \
                     allow_protected, created_at, mac) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        row.identity_id.to_bytes().as_slice(),
                        kind,
                        repository,
                        environment,
                        i64::from(allow),
                        row.created_at,
                        mac.as_slice()
                    ],
                )?;
            }
        }
    }
    write_certs(tx, old, new, key)?;
    for row in new.tokens.values() {
        let mac = token_mac(key, row)?;
        match old.tokens.get(&row.id) {
            Some(o) if o == row => {}
            Some(_) => {
                tx.execute(
                    "UPDATE enrollment_tokens SET identity_id = ?2, kind = ?3, verifier = ?4, \
                     created_at = ?5, expires_at = ?6, used_at = ?7, created_by = ?8, mac = ?9 \
                     WHERE id = ?1",
                    params![
                        row.id.as_slice(),
                        row.identity_id.to_bytes().as_slice(),
                        row.kind.code(),
                        row.verifier.expose().as_slice(),
                        row.created_at,
                        row.expires_at,
                        row.used_at,
                        row.created_by,
                        mac.as_slice()
                    ],
                )?;
            }
            None => {
                tx.execute(
                    "INSERT INTO enrollment_tokens (id, identity_id, kind, verifier, created_at, \
                     expires_at, used_at, created_by, mac) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        row.id.as_slice(),
                        row.identity_id.to_bytes().as_slice(),
                        row.kind.code(),
                        row.verifier.expose().as_slice(),
                        row.created_at,
                        row.expires_at,
                        row.used_at,
                        row.created_by,
                        mac.as_slice()
                    ],
                )?;
            }
        }
    }
    write_lifecycle(tx, old, new, key)?;
    Ok(())
}

/// Lifecycle rows have no references to other tables, so any order works.
fn write_lifecycle(
    tx: &Transaction<'_>,
    old: &AccessData,
    new: &AccessData,
    key: &AccessKey,
) -> Result<(), StoreError> {
    for k in old
        .lifecycle
        .keys()
        .filter(|k| !new.lifecycle.contains_key(*k))
    {
        tx.execute(
            "DELETE FROM variable_lifecycle WHERE scope = ?1 AND repository = ?2 \
             AND environment = ?3 AND name = ?4",
            params![k.scope, k.repository, k.environment, k.name],
        )?;
    }
    for (k, row) in &new.lifecycle {
        match old.lifecycle.get(k) {
            Some(o) if o == row => {}
            Some(_) => {
                tx.execute(
                    "UPDATE variable_lifecycle SET enabled = ?5, expires_at = ?6, remind_mask = ?7, \
                     updated_at = ?8, mac = ?9 WHERE scope = ?1 AND repository = ?2 \
                     AND environment = ?3 AND name = ?4",
                    params![
                        k.scope,
                        k.repository,
                        k.environment,
                        k.name,
                        i64::from(row.enabled),
                        row.expires_at,
                        row.remind_mask,
                        row.updated_at,
                        lifecycle_mac(key, row)?.as_slice()
                    ],
                )?;
            }
            None => insert_lifecycle(tx, row, key)?,
        }
    }
    Ok(())
}

/// Inserts one lifecycle row with a fresh MAC.
pub(crate) fn insert_lifecycle(
    tx: &Transaction<'_>,
    row: &LifecycleRow,
    key: &AccessKey,
) -> Result<(), StoreError> {
    let k = &row.key;
    tx.execute(
        "INSERT INTO variable_lifecycle (scope, repository, environment, name, enabled, \
         expires_at, remind_mask, updated_at, mac) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            k.scope,
            k.repository,
            k.environment,
            k.name,
            i64::from(row.enabled),
            row.expires_at,
            row.remind_mask,
            row.updated_at,
            lifecycle_mac(key, row)?.as_slice()
        ],
    )?;
    Ok(())
}

/// Certificates: the partial unique indexes allow one current and one previous per
/// identity, and SQLite checks them after each statement. So: states that free a
/// slot first (replaced, revoked), then previous, then current, then inserts
/// (previous before current).
fn write_certs(
    tx: &Transaction<'_>,
    old: &AccessData,
    new: &AccessData,
    key: &AccessKey,
) -> Result<(), StoreError> {
    let mut updates: Vec<&CertRow> = Vec::new();
    let mut inserts: Vec<&CertRow> = Vec::new();
    for row in new.certs.values() {
        match old.certs.get(&row.serial) {
            Some(o) if o == row => {}
            Some(_) => updates.push(row),
            None => inserts.push(row),
        }
    }
    let rank = |s: CertificateState| match s {
        CertificateState::Replaced | CertificateState::Revoked => 0,
        CertificateState::Previous => 1,
        CertificateState::Current => 2,
    };
    updates.sort_by_key(|r| rank(r.state));
    inserts.sort_by_key(|r| rank(r.state));
    for row in updates {
        let mac = cert_mac(key, row)?;
        tx.execute(
            "UPDATE certificates SET identity_id = ?2, ca_id = ?3, state = ?4, issued_at = ?5, \
             not_after = ?6, first_used_at = ?7, revoked_at = ?8, mac = ?9 WHERE serial = ?1",
            params![
                row.serial.as_slice(),
                row.identity_id.to_bytes().as_slice(),
                row.ca_id,
                row.state.code(),
                row.issued_at,
                row.not_after,
                row.first_used_at,
                row.revoked_at,
                mac.as_slice()
            ],
        )?;
    }
    for row in inserts {
        let mac = cert_mac(key, row)?;
        tx.execute(
            "INSERT INTO certificates (serial, identity_id, ca_id, state, issued_at, not_after, \
             first_used_at, revoked_at, mac) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.serial.as_slice(),
                row.identity_id.to_bytes().as_slice(),
                row.ca_id,
                row.state.code(),
                row.issued_at,
                row.not_after,
                row.first_used_at,
                row.revoked_at,
                mac.as_slice()
            ],
        )?;
    }
    Ok(())
}

/// Writes the integrity row: an insert for generation 1, an update after that.
pub(crate) fn write_integrity(
    tx: &Transaction<'_>,
    generation: u64,
    set_mac: &Mac,
    now: i64,
) -> Result<(), StoreError> {
    let generation = i64::try_from(generation).map_err(|_| StoreError::Integrity)?;
    // Every successful write clears the evidence of a restore.
    tx.execute(
        "INSERT INTO access_integrity (id, generation, set_mac, updated_at) VALUES (1, ?1, ?2, ?3) \
         ON CONFLICT (id) DO UPDATE SET generation = ?1, set_mac = ?2, updated_at = ?3, \
         restored_set_mac = NULL",
        params![generation, set_mac.as_slice(), now],
    )?;
    Ok(())
}

/// Rewrites the MAC of every row in `data`, as `accept` and `reset` do.
pub(crate) fn rewrite_all_macs(
    tx: &Transaction<'_>,
    data: &AccessData,
    key: &AccessKey,
) -> Result<(), StoreError> {
    for r in data.cas.values() {
        tx.execute(
            "UPDATE certificate_authorities SET mac = ?2 WHERE ca_id = ?1",
            params![r.ca_id, ca_mac(key, r)?.as_slice()],
        )?;
    }
    for r in data.identities.values() {
        tx.execute(
            "UPDATE identities SET mac = ?2 WHERE id = ?1",
            params![r.id.to_bytes().as_slice(), identity_mac(key, r)?.as_slice()],
        )?;
    }
    for (k, r) in &data.rules {
        tx.execute(
            "UPDATE access_rules SET mac = ?5 WHERE identity_id = ?1 AND kind = ?2 \
             AND repository = ?3 AND environment = ?4",
            params![
                k.0.to_bytes().as_slice(),
                k.1,
                k.2,
                k.3,
                rule_mac(key, r)?.as_slice()
            ],
        )?;
    }
    for r in data.protected.values() {
        tx.execute(
            "UPDATE protected_environments SET mac = ?3 WHERE repository = ?1 AND environment = ?2",
            params![
                r.repository,
                r.environment,
                protected_mac(key, r)?.as_slice()
            ],
        )?;
    }
    for r in data.certs.values() {
        tx.execute(
            "UPDATE certificates SET mac = ?2 WHERE serial = ?1",
            params![r.serial.as_slice(), cert_mac(key, r)?.as_slice()],
        )?;
    }
    for r in data.tokens.values() {
        tx.execute(
            "UPDATE enrollment_tokens SET mac = ?2 WHERE id = ?1",
            params![r.id.as_slice(), token_mac(key, r)?.as_slice()],
        )?;
    }
    oidc::rows::rewrite_macs(tx, data, key)?;
    for r in data.lifecycle.values() {
        let k = &r.key;
        tx.execute(
            "UPDATE variable_lifecycle SET mac = ?5 WHERE scope = ?1 AND repository = ?2 \
             AND environment = ?3 AND name = ?4",
            params![
                k.scope,
                k.repository,
                k.environment,
                k.name,
                lifecycle_mac(key, r)?.as_slice()
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod advice_tests {
    use super::*;

    #[test]
    fn a_restore_with_failing_rows_recommends_a_reset() {
        let mut report = IntegrityReport::unreadable();
        report.restored = true;
        assert!(report.advice().contains("serafd access accept"));
        report.failed_rows.push((Table::Identities, "x".to_owned()));
        let advice = report.advice();
        assert!(
            advice.contains("a verified backup has no failing rows"),
            "{advice}"
        );
        assert!(advice.contains("serafd access reset"), "{advice}");
        assert!(!advice.contains("access accept --generation"), "{advice}");
    }
}
