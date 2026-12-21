//! When are the OIDC rows in doubt?
//!
//! A row passes its own MAC and still can be an old, genuine copy that someone put back: the
//! row MAC has no generation. While the access check has failed, the OIDC rows therefore need
//! a proof that they are current. There are four, tried in this order:
//!
//! 1. **Reference.** After a removal, the server holds the rows it proved current minus the
//!    rows it removed ([`OidcReference`]). It is kept in memory next to the failed state and
//!    dropped by `accept`, `reset`, seal, restart and restore. The rows, the generation and the
//!    seven other tables in it are from one moment ([`Moment`]). If the database is not exactly
//!    at that moment, or nothing was proven at it, every row is in doubt. Every removal leaves a
//!    reference, even if it holds no row. While it exists, nothing else is asked:
//!    a row that is not in it, or differs from it, is `Changed`, even if the stored set MAC or
//!    the evidence of a restore would hold.
//! 2. **Verified copy in memory.** The rows that differ from the copy this process verified
//!    can be named. The rest is current. This comes before the stored set, because a stored
//!    set that matches can be a complete old state that was written back.
//! 3. **Stored set.** The set MAC over the row MACs *as stored* equals the stored set MAC. No
//!    row was added, removed or replaced; only the content of rows that fail their own MAC is
//!    wrong, and every other row is current.
//! 4. **Restore.** `serafd restore` clears the set MAC and keeps the old one in
//!    `access_integrity.restored_set_mac`. If the set MAC is all zeros and the stored row MACs
//!    give exactly `restored_set_mac` for the stored generation, the data is one whole,
//!    genuine state. That value is evidence only: it is never compared as the live set MAC and
//!    never makes the check pass. A whole older state still passes (the rollback limit of ADR
//!    0019); single old rows, or only the OIDC tables, put back do not.
//!
//! The stored set and the restore evidence hold only if every row of the seven other tables
//! passes its own MAC (and no row is unreadable). Otherwise someone may have copied old OIDC
//! tables with the old generation, the old set MAC and the old MAC columns of the other tables
//! while their content stays current; the content then fails its MAC and nothing is proven.
//!
//! **With a saved refusal (ADR 0029)** the stored set proves rows only if the refusal is a saved
//! finding and the stored generation and set MAC are exactly the ones the finding records, or
//! the ones of one of its entries (the data an `accept` was about to accept, version 2 of the
//! file), and the set verifies. Any other stored set is an older copy that verifies, or data
//! changed since. For an unusable file, or an unsaved or missing finding, nothing is proven.
//! Restore evidence never counts while a refusal is present.
//!
//! **Failed at unseal, with no refusal**: if the whole report verifies now, the data changed
//! after the check failed, so the rows are unproven. If a row still fails its content check,
//! the stored set proves the rest, as above. Restore evidence is not affected.
//!
//! If none holds, every OIDC row is in doubt, even if it passes its own MAC. A removal never
//! writes a set MAC, evidence or generation: only `accept` signs data again.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use crate::access::integrity::{Mac, Table};
use crate::access::refusal::{Note, NoteKind};
use crate::access::snapshot::{AccessData, AccessSnapshot, Loaded, hex};

/// The safe id of an OIDC row: the table name and the first 16 hex characters of a keyed hash
/// (access key, its own label) over the row's stored columns, length-prefixed. It trusts
/// nothing in the row, and stops working when the row changes after the review. The columns
/// outside the MAC (`seen_name`, `seen_at`) are not part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OidcRowId {
    table: Table,
    hash: [u8; 8],
}

impl OidcRowId {
    pub(crate) fn from_hash(table: Table, mac: &Mac) -> Self {
        let mut hash = [0_u8; 8];
        hash.copy_from_slice(&mac[..8]);
        Self { table, hash }
    }

    /// The table of the row: one of the three OIDC tables.
    #[must_use]
    pub const fn table(&self) -> Table {
        self.table
    }
}

impl fmt::Display for OidcRowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.table.name(), hex(&self.hash))
    }
}

/// A text that is not a safe id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidRowId;

impl FromStr for OidcRowId {
    type Err = InvalidRowId;

    /// `oidc_issuers:`, `oidc_repositories:` or `oidc_trust:` and 16 lowercase hex characters.
    fn from_str(s: &str) -> Result<Self, InvalidRowId> {
        let (name, digits) = s.split_once(':').ok_or(InvalidRowId)?;
        let table = [
            Table::OidcIssuers,
            Table::OidcRepositories,
            Table::OidcTrust,
        ]
        .into_iter()
        .find(|t| t.name() == name)
        .ok_or(InvalidRowId)?;
        if digits.len() != 16
            || !digits
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(InvalidRowId);
        }
        let mut hash = [0_u8; 8];
        for (byte, pair) in hash.iter_mut().zip(digits.as_bytes().chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| InvalidRowId)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| InvalidRowId)?;
        }
        Ok(Self { table, hash })
    }
}

/// What is known about one OIDC row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OidcRowState {
    /// Passes its own MAC and is proven current.
    Current,
    /// Fails its own MAC, cannot be read, or breaks a link rule.
    Failed,
    /// Differs from the copy that the server verified: added, put back or changed since.
    Changed,
    /// Passes its own MAC, but nothing proves that it is current.
    InDoubt,
}

impl OidcRowState {
    /// The state in a few words, for a person.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Failed => "failed its check",
            Self::Changed => "differs from the data the server verified",
            Self::InDoubt => "may be an old copy",
        }
    }
}

impl OidcProof {
    /// What the proof means for the rows, in a sentence for a person.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::NoRows => "there are none",
            Self::StoredSet => {
                "the stored set check covers them, so the rows listed as current are current"
            }
            Self::Reference => {
                "compared with the rows that were proven current before your last removal; run `serafd access accept` when nothing else is wrong"
            }
            Self::VerifiedCopy => {
                "compared with the data this server verified before the check failed"
            }
            Self::Restored => {
                "they come from the backup that was restored and may include rules removed since"
            }
            Self::Unproven => {
                "nothing proves that any of them is current, so each may be an old copy"
            }
        }
    }
}

/// One OIDC row in the database, as the check found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcRowInfo {
    /// Its table.
    pub table: Table,
    /// Its printable key. Shared, so that copies of the rows of a large store cost little.
    pub key: Arc<str>,
    /// Its safe id ([`OidcRowId`]), as text.
    pub safe_id: Arc<str>,
    /// What is known about it.
    pub state: OidcRowState,
    /// The row decoded, for review. Names from tokens and repositories are escaped.
    pub detail: Arc<str>,
}

/// Which proof holds that the OIDC rows are current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OidcProof {
    /// There are no OIDC rows.
    NoRows,
    /// The server holds the rows it proved current before a removal, minus the removed rows.
    Reference,
    /// The server holds the copy it verified.
    VerifiedCopy,
    /// The stored set MAC matches the stored row MACs.
    StoredSet,
    /// The data is the whole state a restore started from.
    Restored,
    /// None: every OIDC row is in doubt.
    Unproven,
}

/// What has to be the same in the database for a [`OidcReference`] to count: everything besides
/// the OIDC rows themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Moment {
    /// The stored generation.
    pub generation: u64,
    /// A MAC over the rows of the seven other tables. Kept in memory only.
    pub others: Mac,
}

/// The OIDC rows the server proved current before a removal, minus the rows it removed. Held in
/// memory next to the failed state, never stored: it is dropped by `accept`, `reset`, seal and
/// restart, and whenever the state becomes `Ready`. Only the three OIDC maps of `data` are used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OidcReference {
    data: AccessData,
    /// The database when the rows were proven; `None` if nothing was proven then, and nothing
    /// is proven from then on.
    moment: Option<Moment>,
}

impl OidcReference {
    /// The reference for the rows of `data` that `current` names, without the rows in
    /// `removed`. A mapping whose issuer is not in it, and a policy whose mapping is not in it,
    /// are left out: they could not apply without their parent.
    pub(crate) fn new(
        data: &AccessData,
        current: &BTreeSet<(Table, String)>,
        removed: &BTreeSet<(Table, String)>,
        moment: Option<Moment>,
    ) -> Self {
        let keep = |table: Table, key: String| {
            current.contains(&(table, key.clone())) && !removed.contains(&(table, key))
        };
        let mut out = AccessData::default();
        for (k, v) in &data.issuers {
            if keep(Table::OidcIssuers, v.key()) {
                out.issuers.insert(*k, v.clone());
            }
        }
        for (k, v) in &data.repositories {
            if keep(Table::OidcRepositories, v.key()) && out.issuers.contains_key(&v.issuer_id) {
                out.repositories.insert(k.clone(), v.clone());
            }
        }
        for (k, v) in &data.trust {
            if keep(Table::OidcTrust, v.key())
                && out
                    .repositories
                    .contains_key(&(v.issuer_id, v.external_id.clone()))
            {
                out.trust.insert(*k, v.clone());
            }
        }
        Self { data: out, moment }
    }
}

/// What the server holds that can prove OIDC rows current.
#[derive(Clone, Debug)]
pub(crate) enum Held {
    /// Nothing: only the database can prove the rows.
    Nothing,
    /// The copy this process verified; no row was removed since.
    Verified(Arc<AccessSnapshot>),
    /// What the last removal left.
    Removal(Arc<OidcReference>),
}

/// The OIDC rows after the proofs are applied.
pub(crate) struct Assessment {
    pub proof: OidcProof,
    pub rows: Vec<OidcRowInfo>,
}

/// What the database alone proves. With a saved refusal present (`note` is a refusal), only
/// the stored set of exactly the data the finding records does; restore evidence never does,
/// and in doubt the answer is `Unproven`.
fn stored_proof(loaded: &Loaded, note: Option<&Note>) -> OidcProof {
    let by_database = loaded.report.oidc_proof;
    // Failed at unseal and no refusal: data that verifies as a whole now was changed since.
    if note.is_some_and(|n| !n.is_refusal())
        && by_database == OidcProof::StoredSet
        // `failed_rows` holds one page of them: only the total says whether any failed.
        && !loaded.report.has_failed_rows()
        && loaded.report.set_mac_ok
    {
        return OidcProof::Unproven;
    }
    let Some(note) = note.filter(|n| n.is_refusal()) else {
        return match by_database {
            OidcProof::StoredSet => OidcProof::StoredSet,
            OidcProof::Restored => OidcProof::Restored,
            _ => OidcProof::Unproven,
        };
    };
    let NoteKind::Saved { finding, .. } = &note.kind else {
        return OidcProof::Unproven;
    };
    // The finding, or an entry of the file: the only use of the entries.
    let is_the_finding = loaded
        .stored_integrity
        .is_some_and(|(g, mac)| finding.proves_stored(g, &mac));
    if by_database == OidcProof::StoredSet && is_the_finding {
        OidcProof::StoredSet
    } else {
        OidcProof::Unproven
    }
}

/// The keys of the rows of `data` that are not the same in `held`.
fn changed_keys(data: &AccessData, held: &AccessData) -> BTreeSet<(Table, String)> {
    let mut out = BTreeSet::new();
    for (k, v) in &data.issuers {
        if held.issuers.get(k) != Some(v) {
            out.insert((Table::OidcIssuers, v.key()));
        }
    }
    for (k, v) in &data.repositories {
        if held.repositories.get(k) != Some(v) {
            out.insert((Table::OidcRepositories, v.key()));
        }
    }
    for (k, v) in &data.trust {
        if held.trust.get(k) != Some(v) {
            out.insert((Table::OidcTrust, v.key()));
        }
    }
    out
}

/// Decides which OIDC rows of `loaded` are proven current: the only place that does. What the
/// server holds always comes first: a stored set or restore evidence that matches can be a
/// complete old state that was written back.
///
/// `note` is what the failed state knows about the saved refusal, if it is failed. With a
/// refusal present, the stored set and restore evidence count only as the module header says.
pub(crate) fn assess(loaded: &Loaded, held: &Held, note: Option<&Note>) -> Assessment {
    let (rows, data) = (&loaded.report.oidc_rows, &loaded.data);
    if rows.is_empty() {
        return Assessment {
            proof: OidcProof::NoRows,
            rows: Vec::new(),
        };
    }
    let (proof, changed) = match held {
        // Exactly the moment of the proof, or nothing is proven.
        Held::Removal(r) if r.moment.is_some() && r.moment == loaded.moment => {
            (OidcProof::Reference, Some(changed_keys(data, &r.data)))
        }
        Held::Removal(_) => (OidcProof::Unproven, None),
        Held::Verified(v) => (OidcProof::VerifiedCopy, Some(changed_keys(data, &v.data))),
        Held::Nothing => (stored_proof(loaded, note), None),
    };
    let rows = rows
        .iter()
        .map(|row| {
            let mut row = row.clone();
            if row.state != OidcRowState::Failed {
                row.state = match &changed {
                    Some(changed) if changed.contains(&(row.table, row.key.to_string())) => {
                        OidcRowState::Changed
                    }
                    Some(_) => OidcRowState::Current,
                    None if matches!(proof, OidcProof::StoredSet | OidcProof::Restored) => {
                        OidcRowState::Current
                    }
                    None => OidcRowState::InDoubt,
                };
            }
            row
        })
        .collect();
    Assessment { proof, rows }
}

impl Assessment {
    /// Whether `access accept` may go on: no OIDC row failed, differs from the verified copy
    /// or is in doubt.
    pub(crate) fn gate(&self) -> Result<(), crate::access::AccessError> {
        use crate::access::AccessError;
        if self.rows.iter().any(|r| r.state == OidcRowState::Failed) {
            Err(AccessError::OidcRowsFailed)
        } else if self
            .rows
            .iter()
            .any(|r| matches!(r.state, OidcRowState::Changed | OidcRowState::InDoubt))
        {
            Err(AccessError::OidcRowsChanged)
        } else {
            Ok(())
        }
    }
}
