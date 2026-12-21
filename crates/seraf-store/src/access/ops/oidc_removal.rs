//! **A removal never signs.** It writes no set MAC, no evidence and no generation, and it never
//! makes the check pass: the state stays failed until `access accept`, which assesses the rows
//! again and signs them. Besides the deletes and the audit entry it writes only
//! `restored_set_mac = NULL`, so that the evidence of a restore cannot prove the rows that are
//! left.
//!
//! **The saved refusal (ADR 0029) is carried over unchanged.** A removal writes and deletes no
//! file; the note of the failed state stays as it was, and a later `accept` or `reset` deals with
//! the file. A removal is a write to the access data, so it first checks that the database
//! and its log are still the files this process opened, and writes nothing if they are not.
//!
//! **What proves the rows that are left.** The server keeps them in memory, next to the failed
//! state, as an [`OidcReference`]: the rows that were proven current (by the reference of an
//! earlier removal, the copy it verified, the stored set or the restore evidence) minus the
//! removed rows, with the issuer, mapping and policy cascade applied inside the reference too,
//! so that it holds no orphan. A row put back, changed or swapped afterwards differs from the
//! reference and is `Changed`; `accept` refuses it. Every removal leaves a reference, even an
//! empty one, so that the verified copy, which still has the removed rows, never counts again.
//! It holds the rows, the generation and the other tables of one moment, and only
//! [`proof::assess`] decides with it: if anything does not match, every row is in doubt. It is
//! dropped by `accept`, `reset`, seal, restart, restore and whenever the state becomes ready,
//! and it is set only after the commit succeeded, under the same lock.
//!
//! **The limit.** After a seal or restart the server remembers nothing. The rows that are left
//! are then in doubt and are removed together with [`OidcRemoval::AllInDoubt`]. But the old
//! generation and set MAC are still in the file, because a removal signs nothing: someone who
//! can write to it and puts the removed rows back (and undoes every other change) has the last
//! signed state again, and the check passes without `accept`. After a restore the old evidence
//! must be put back too, and `accept` is still needed. This is the rollback limit of ADR 0019.
//! Operators should run `accept` soon after a removal, and not seal or restart in between.
//!
//! The deletes, the audit entry and the evidence change are one immediate transaction. If a step
//! fails (an audit entry that cannot be written, a delete that does not remove exactly one row),
//! nothing is removed and the state and the reference stay as they were.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use rusqlite::TransactionBehavior;
use seraf_core::IdentityId;

use super::super::integrity::{AccessKey, Table};
use super::super::oidc::proof::{
    self, Assessment, OidcProof, OidcReference, OidcRowId, OidcRowState,
};
use super::super::oidc::rows::{self, RawRow, Stored};
use super::super::oidc::{self, links};
use super::super::snapshot::{Loaded, load};
use super::{AccessError, AccessState, Acting, AuditOutcome, Store, action, audit, file_check};
use crate::access::OidcRemovalError;

/// What to remove.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidcRemoval {
    /// The named rows, and what goes with them.
    Rows(Vec<OidcRowId>),
    /// Every issuer, mapping and policy. Allowed only while nothing proves any of them current.
    AllInDoubt,
}

/// One row in a removal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcPlannedRow {
    /// The row's safe id.
    pub id: OidcRowId,
    /// Its printable key.
    pub key: Arc<str>,
    /// The row decoded, for review. Names from tokens and repositories are escaped.
    pub detail: Arc<str>,
    /// Whether it was named, or goes with a row that was.
    pub named: bool,
    /// The row in the plan that takes this one along: for a policy its mapping, or else its
    /// issuer; for a mapping its issuer. Always a row of the plan. `None` for a named row,
    /// and for a policy that could then apply.
    pub parent: Option<OidcRowId>,
    /// How far the row can be trusted now, as `access verify` shows it.
    pub state: OidcRowState,
}

/// What a removal would do, shown before it is done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcRemovalPlan {
    /// The rows that go: policies, then mappings, then issuers.
    pub rows: Vec<OidcPlannedRow>,
    /// Policies that stay and could match a token that a removed policy matched, with another
    /// result. Only rows put in from outside can cause this.
    pub would_apply: Vec<OidcPlannedRow>,
    /// Which proof holds that the rows that stay are current.
    pub proof: OidcProof,
    /// Whether the rows come from a restore and may include rules removed since the backup.
    pub from_restore: bool,
}

/// What a removal did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcRemovalOutcome {
    /// How many rows were removed, the ones taken along included. The access check does not
    /// pass after a removal: `access accept` is still needed.
    pub removed: usize,
}

impl Store {
    /// Lists what removing `what` would remove, and what would apply that did not. Writes
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`OidcRemovalError`] (inside [`AccessError::OidcRemoval`]) if the check has not failed,
    /// no row is named, an id matches no row or two rows, or no row is in doubt for
    /// [`OidcRemoval::AllInDoubt`]; the usual refusals while sealed.
    pub fn plan_oidc_removal(&self, what: &OidcRemoval) -> Result<OidcRemovalPlan, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            if !matches!(self.access_status(), crate::access::AccessStatus::Failed(_)) {
                return Err(OidcRemovalError::CheckNotFailed.into());
            }
            file_check::read_from_disk(conn)?;
            let loaded = load(conn, &key)?;
            if let Some(limit) = loaded.report.over_limit {
                return Err(OidcRemovalError::OverLimit(limit).into());
            }
            let assessed = self.oidc_assess(&loaded);
            let raw = rows::read_raw(conn, &key)?;
            Ok(plan(what, &loaded, &raw, assessed)?.plan)
        })
    }

    /// The mappings and issuers that the rows `of` belong to, by their safe ids: first the
    /// issuers, then the mappings, each once, in the order of the rows. The parent of a row is
    /// found by the columns that tie it to its parent, in the type they are stored in, as a
    /// removal finds it; a row without a parent in the database has none. Writes nothing. Naming
    /// a parent removes its rows too, which is what the list is for.
    ///
    /// # Errors
    ///
    /// The usual refusals while sealed, and a failure to read.
    pub fn oidc_row_parents(&self, of: &[OidcRowId]) -> Result<Vec<OidcRowId>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            file_check::read_from_disk(conn)?;
            let raw = rows::read_raw(conn, &key)?;
            Ok(parents_of(&raw, of))
        })
    }

    /// Removes `what`, if the access check has failed and `reviewed` is the plan that
    /// [`Store::plan_oidc_removal`] gives now. The change is audited with the table and safe id
    /// of each row and the number taken along, never with what the rows hold. Nothing is signed
    /// and the check does not pass: see the module header.
    ///
    /// # Errors
    ///
    /// As [`Store::plan_oidc_removal`], and [`OidcRemovalError::PlanChanged`] if the plan is not
    /// `reviewed`. Nothing is removed then, or if any step fails.
    #[allow(clippy::too_many_lines, reason = "one transaction, read top to bottom")]
    pub fn remove_oidc_rows_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        what: &OidcRemoval,
        reviewed: &OidcRemovalPlan,
    ) -> Result<OidcRemovalOutcome, AccessError> {
        let actor: Acting<'_> = actor.into();
        let (actor, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            // A write that a restart would lose, or into a file that is not the one the saved
            // refusal guards, is refused before anything is written.
            self.open_files.check()?;
            file_check::read_from_disk(conn)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // The note stays as it is: nothing here writes or deletes the file.
            let Some(note) = self.failed_note() else {
                return Err(OidcRemovalError::CheckNotFailed.into());
            };
            let refused = matches!(
                self.access_status(),
                crate::access::AccessStatus::Failed(r) if r.refused
            );
            // Assessed again inside the transaction: what is current is what the proofs say now.
            let loaded = load(&tx, &key)?;
            if let Some(limit) = loaded.report.over_limit {
                return Err(OidcRemovalError::OverLimit(limit).into());
            }
            let assessed = self.oidc_assess(&loaded);
            let raw = rows::read_raw(&tx, &key)?;
            let planned = plan(what, &loaded, &raw, assessed)?;
            if &planned.plan != reviewed {
                return Err(OidcRemovalError::PlanChanged.into());
            }
            let chosen: Vec<&RawRow> = raw
                .iter()
                .filter(|r| planned.selected.contains(&r.id))
                .collect();
            // Policies first, then mappings, then issuers: the order the foreign keys need.
            for table in [
                Table::OidcTrust,
                Table::OidcRepositories,
                Table::OidcIssuers,
            ] {
                for row in chosen.iter().filter(|r| r.id.table() == table) {
                    rows::delete_raw(&tx, row)?;
                }
            }
            // What is left is exactly what was there minus what was selected, row by row (as
            // multisets of safe ids): a delete that took another row than the one it was asked
            // for is rolled back, whatever made it do so.
            let mut expected: Vec<OidcRowId> = raw
                .iter()
                .map(|r| r.id)
                .filter(|id| !planned.selected.contains(id))
                .collect();
            let mut left: Vec<OidcRowId> =
                rows::read_raw(&tx, &key)?.iter().map(|r| r.id).collect();
            expected.sort_unstable();
            left.sort_unstable();
            if expected != left {
                return Err(crate::StoreError::Integrity.into());
            }
            drop((expected, left));
            // The evidence of a restore never proves the rows that are left. The set MAC and the
            // generation are not touched.
            tx.execute("UPDATE access_integrity SET restored_set_mac = NULL", [])?;
            let rows_gone = &planned.plan.rows;
            let named = rows_gone.iter().filter(|r| r.named).count();
            let along = rows_gone.len() - named;
            let ids: Vec<String> = rows_gone
                .iter()
                .filter(|r| r.named)
                .map(|r| r.id.to_string())
                .collect();
            let proof = planned.assessed.proof;
            audit::record_as(
                &tx,
                &actor,
                action::ACCESS_OIDC_REMOVE,
                AuditOutcome::Success,
                &format!(
                    "removed {} OIDC row(s): {}; {along} taken along; proof {proof:?}; nothing signed, the check still needs `access accept`{suffix}",
                    rows_gone.len(),
                    if matches!(what, OidcRemoval::AllInDoubt) {
                        "all rows in doubt".to_owned()
                    } else {
                        ids.join(" ")
                    },
                ),
            )?;
            let removed = rows_gone.len();
            // Only the rows that were proven: the shown key of a row that is not current can be
            // the key of a genuine row (`?` is the shown key of anything that is not text, and
            // also a valid external id), which must stay proven.
            let removed_keys: BTreeSet<(Table, String)> = rows_gone
                .iter()
                .filter(|p| p.state == OidcRowState::Current)
                .map(|p| (p.id.table(), p.key.to_string()))
                .collect();
            // What the rows that are left are compared with from now on: the rows that were proven
            // at this moment, with the generation and the other tables of this moment. The
            // removal changes neither. If nothing was proven, nothing is from now on. Always
            // set, so that nothing older counts again.
            let current: BTreeSet<(Table, String)> = planned
                .assessed
                .rows
                .iter()
                .filter(|r| r.state == OidcRowState::Current)
                .map(|r| (r.table, r.key.to_string()))
                .collect();
            let moment = if proof == OidcProof::Unproven {
                None
            } else {
                loaded.moment
            };
            let reference = Arc::new(OidcReference::new(
                &loaded.data,
                &current,
                &removed_keys,
                moment,
            ));
            // What the plan and the first read held is not needed any more: the read of the
            // state after the removal is the next, and the largest, of this transaction.
            drop(chosen);
            drop(raw);
            drop(planned);
            drop(loaded);
            drop(current);
            drop(removed_keys);
            // The state after the removal. It stays failed: only `accept` signs.
            let after = load(&tx, &key)?;
            tx.commit()?;
            let assessed = proof::assess(
                &after,
                &proof::Held::Removal(Arc::clone(&reference)),
                Some(&note),
            );
            let mut report = after.report;
            report.refused = refused;
            report.oidc_rows = assessed.rows;
            report.oidc_proof = assessed.proof;
            if report.is_ok() {
                // The removed rows were added behind the server's back and the rest is as signed.
                // Still never ready: only `accept` ends the failed state.
                report.set_mac_ok = false;
            }
            self.set_state(AccessState::Failed {
                report,
                last: self.last_verified(),
                note,
                reference: Some(reference),
            });
            tracing::info!("job-token rows removed: {removed} row(s)");
            Ok(OidcRemovalOutcome { removed })
        })
    }

    /// [`Store::remove_oidc_rows_as`] as the container.
    ///
    /// # Errors
    ///
    /// As [`Store::remove_oidc_rows_as`].
    pub fn remove_oidc_rows(
        &self,
        what: &OidcRemoval,
        reviewed: &OidcRemovalPlan,
    ) -> Result<OidcRemovalOutcome, AccessError> {
        self.remove_oidc_rows_as(&seraf_auth::audit::Actor::Container, what, reviewed)
    }
}

impl From<OidcRemovalError> for AccessError {
    fn from(err: OidcRemovalError) -> Self {
        Self::OidcRemoval(err)
    }
}

/// The mapping and the issuer of each of the rows `of`, from the columns that tie them; the
/// lowest id if two rows would do. Issuers first, then mappings, each once.
fn parents_of(raw: &[RawRow], of: &[OidcRowId]) -> Vec<OidcRowId> {
    let mut issuers: HashMap<&Stored, OidcRowId> = HashMap::new();
    let mut mappings: HashMap<Link<'_>, OidcRowId> = HashMap::new();
    for row in raw {
        match row.id.table() {
            Table::OidcIssuers => {
                issuers
                    .entry(&row.first)
                    .and_modify(|id| *id = (*id).min(row.id))
                    .or_insert(row.id);
            }
            Table::OidcRepositories => {
                mappings
                    .entry((&row.first, row.external.as_ref()))
                    .and_modify(|id| *id = (*id).min(row.id))
                    .or_insert(row.id);
            }
            _ => {}
        }
    }
    let wanted: HashSet<OidcRowId> = of.iter().copied().collect();
    let (mut mapping_ids, mut issuer_ids) = (Vec::new(), Vec::new());
    let (mut seen_mappings, mut seen_issuers) = (HashSet::new(), HashSet::new());
    for row in raw.iter().filter(|r| wanted.contains(&r.id)) {
        let (mapping, issuer) = match row.id.table() {
            Table::OidcTrust => {
                let Some(issuer) = row.issuer.as_ref() else {
                    continue;
                };
                (
                    mappings.get(&(issuer, row.external.as_ref())).copied(),
                    issuers.get(issuer).copied(),
                )
            }
            Table::OidcRepositories => (None, issuers.get(&row.first).copied()),
            _ => continue,
        };
        if let Some(id) = mapping.filter(|id| seen_mappings.insert(*id)) {
            mapping_ids.push(id);
        }
        if let Some(id) = issuer.filter(|id| seen_issuers.insert(*id)) {
            issuer_ids.push(id);
        }
    }
    issuer_ids.extend(mapping_ids);
    issuer_ids
}

/// What [`plan`] works out.
struct Planned {
    plan: OidcRemovalPlan,
    /// The safe ids of every row that goes.
    selected: BTreeSet<OidcRowId>,
    /// The rows with the proofs applied, before the removal.
    assessed: Assessment,
}

/// The stored columns that link a policy to its mapping: the issuer and the external id.
type Link<'a> = (&'a Stored, Option<&'a Stored>);

/// The most pairs of a removed and a staying policy that are compared for one mapping. Policies
/// are compared only within one mapping, and a removed policy is looked up by its ref where it
/// can be, so that this is reached only by a very large mapping whose policies all differ in
/// result and overlap on the ref. Past it, a staying policy counts as one that could then apply
/// if any removed policy of its mapping gives another result: the list can then be longer than
/// it needs to be, but never shorter. The cost of a plan is bounded by it, mapping by mapping.
const TAKEOVER_PAIR_LIMIT: usize = 2_000_000;

/// The removed policies of one mapping, looked up by what decides whether a staying policy
/// overlaps them.
struct RemovedPolicies<'a> {
    rows: Vec<&'a oidc::TrustRow>,
    /// The policies without a ref condition: they overlap every ref.
    unrestricted: Vec<usize>,
    /// The policies for one exact ref, by that ref.
    exact: HashMap<&'a str, Vec<usize>>,
    /// The policies for a ref prefix, by that prefix.
    prefix: HashMap<&'a str, Vec<usize>>,
    /// How many have each result, so that a policy with the same result as all of them is
    /// settled at once.
    results: HashMap<links::ResultKey<'a>, usize>,
    /// Pairs compared so far.
    compared: usize,
}

impl<'a> RemovedPolicies<'a> {
    fn new(rows: Vec<&'a oidc::TrustRow>) -> Self {
        let mut out = Self {
            unrestricted: Vec::new(),
            exact: HashMap::new(),
            prefix: HashMap::new(),
            results: HashMap::new(),
            compared: 0,
            rows: Vec::new(),
        };
        for (i, row) in rows.iter().enumerate() {
            match links::ref_text(row) {
                None => out.unrestricted.push(i),
                Some((text, false)) => out.exact.entry(text).or_default().push(i),
                Some((text, true)) => out.prefix.entry(text).or_default().push(i),
            }
            *out.results.entry(links::result_key(row)).or_default() += 1;
        }
        out.rows = rows;
        out
    }

    /// Whether `stays` could match a token that one of these matched, with another result.
    fn takes_over(&mut self, stays: &oidc::TrustRow, limit: usize) -> bool {
        let same = self
            .results
            .get(&links::result_key(stays))
            .copied()
            .unwrap_or(0);
        if same == self.rows.len() {
            return false;
        }
        if self.compared > limit {
            return true;
        }
        let rows = &self.rows;
        let mut compared = self.compared;
        let mut check = |i: usize| {
            compared += 1;
            links::policies_overlap(rows[i], stays) && !links::same_result(rows[i], stays)
        };
        let found = match links::ref_text(stays) {
            // An exact ref overlaps the policies without a ref, the same ref, and each prefix
            // of it that is a prefix condition.
            Some((text, false)) => {
                self.unrestricted.iter().any(|i| check(*i))
                    || self
                        .exact
                        .get(text)
                        .is_some_and(|v| v.iter().any(|i| check(*i)))
                    || (!self.prefix.is_empty()
                        && text
                            .char_indices()
                            .map(|(at, _)| at)
                            .chain(std::iter::once(text.len()))
                            .filter(|at| *at > 0)
                            .any(|at| {
                                self.prefix
                                    .get(&text[..at])
                                    .is_some_and(|v| v.iter().any(|i| check(*i)))
                            }))
            }
            _ => (0..rows.len()).any(&mut check),
        };
        self.compared = compared;
        if self.compared > limit && !found {
            return true;
        }
        found
    }
}

/// Works out what `what` removes: the plan, the safe ids of every row that goes, and the proof
/// that holds for the rest. The cost is about linear in the rows: every lookup is built once.
fn plan(
    what: &OidcRemoval,
    loaded: &Loaded,
    raw: &[RawRow],
    assessed: Assessment,
) -> Result<Planned, AccessError> {
    plan_rows(
        what,
        &loaded.data.trust,
        loaded.report.restored,
        raw,
        assessed,
        TAKEOVER_PAIR_LIMIT,
    )
}

/// What `plan` works out from plain data. `pair_limit` is [`TAKEOVER_PAIR_LIMIT`], a parameter
/// so that a test can reach it.
#[allow(clippy::too_many_lines)]
fn plan_rows(
    what: &OidcRemoval,
    trust: &BTreeMap<IdentityId, oidc::TrustRow>,
    from_restore: bool,
    raw: &[RawRow],
    assessed: Assessment,
    pair_limit: usize,
) -> Result<Planned, AccessError> {
    // The first raw row of each id, and how many there are.
    let mut by_id: HashMap<OidcRowId, (usize, usize)> = HashMap::with_capacity(raw.len());
    for (at, row) in raw.iter().enumerate() {
        by_id.entry(row.id).or_insert((at, 0)).1 += 1;
    }
    // The rows that are named, and the rows they take along.
    let mut selected: BTreeSet<OidcRowId> = BTreeSet::new();
    let mut named: BTreeSet<OidcRowId> = BTreeSet::new();
    match what {
        OidcRemoval::Rows(ids) => {
            if ids.is_empty() {
                return Err(OidcRemovalError::NothingNamed.into());
            }
            for id in ids {
                match by_id.get(id).map_or(0, |(_, count)| *count) {
                    0 => return Err(OidcRemovalError::UnknownRow.into()),
                    1 => {}
                    _ => return Err(OidcRemovalError::AmbiguousRow.into()),
                }
                named.insert(*id);
            }
            selected.clone_from(&named);
            // The children of an issuer or a mapping, by the columns that link them.
            let mut mappings_of: HashMap<&Stored, Vec<OidcRowId>> = HashMap::new();
            let mut policies_of_issuer: HashMap<&Stored, Vec<OidcRowId>> = HashMap::new();
            let mut policies_of_mapping: HashMap<Link<'_>, Vec<OidcRowId>> = HashMap::new();
            for row in raw {
                match row.id.table() {
                    Table::OidcRepositories => {
                        mappings_of.entry(&row.first).or_default().push(row.id);
                    }
                    Table::OidcTrust => {
                        if let Some(issuer) = row.issuer.as_ref() {
                            policies_of_issuer.entry(issuer).or_default().push(row.id);
                            policies_of_mapping
                                .entry((issuer, row.external.as_ref()))
                                .or_default()
                                .push(row.id);
                        }
                    }
                    _ => {}
                }
            }
            for id in &named {
                let row = &raw[by_id[id].0];
                let children: Vec<&Vec<OidcRowId>> = match row.id.table() {
                    Table::OidcIssuers => mappings_of
                        .get(&row.first)
                        .into_iter()
                        .chain(policies_of_issuer.get(&row.first))
                        .collect(),
                    Table::OidcRepositories => policies_of_mapping
                        .get(&(&row.first, row.external.as_ref()))
                        .into_iter()
                        .collect(),
                    _ => Vec::new(),
                };
                selected.extend(children.into_iter().flatten().copied());
            }
        }
        OidcRemoval::AllInDoubt => {
            if assessed.proof != OidcProof::Unproven {
                return Err(OidcRemovalError::NoRowInDoubt.into());
            }
            selected = raw.iter().map(|r| r.id).collect();
            named.clone_from(&selected);
        }
    }
    // What is known of each row, by safe id and (for policies) by key. The first of two rows
    // with one id counts.
    let mut info_by_id: HashMap<OidcRowId, &oidc::proof::OidcRowInfo> =
        HashMap::with_capacity(assessed.rows.len());
    let mut trust_info_by_key: HashMap<&str, &oidc::proof::OidcRowInfo> = HashMap::new();
    for info in &assessed.rows {
        if let Ok(id) = info.safe_id.parse::<OidcRowId>() {
            info_by_id.entry(id).or_insert(info);
        }
        if info.table == Table::OidcTrust {
            trust_info_by_key.entry(&*info.key).or_insert(info);
        }
    }
    let describe = |id: &OidcRowId| {
        info_by_id.get(id).map_or_else(
            || (id.to_string().into(), Arc::from("")),
            |i| (Arc::clone(&i.key), Arc::clone(&i.detail)),
        )
    };
    let state_of = |id: &OidcRowId| info_by_id.get(id).map_or(OidcRowState::Failed, |i| i.state);
    // The closest row of the plan that takes a row along, from the stored columns and never
    // from what the row is described as. The lowest id if two rows would do.
    let mut issuer_in_plan: HashMap<&Stored, OidcRowId> = HashMap::new();
    let mut mapping_in_plan: HashMap<Link<'_>, OidcRowId> = HashMap::new();
    for row in raw.iter().filter(|r| selected.contains(&r.id)) {
        match row.id.table() {
            Table::OidcIssuers => {
                issuer_in_plan
                    .entry(&row.first)
                    .and_modify(|id| *id = (*id).min(row.id))
                    .or_insert(row.id);
            }
            Table::OidcRepositories => {
                mapping_in_plan
                    .entry((&row.first, row.external.as_ref()))
                    .and_modify(|id| *id = (*id).min(row.id))
                    .or_insert(row.id);
            }
            _ => {}
        }
    }
    let parent_of = |row: &RawRow| -> Option<OidcRowId> {
        match row.id.table() {
            Table::OidcTrust => {
                let issuer = row.issuer.as_ref()?;
                mapping_in_plan
                    .get(&(issuer, row.external.as_ref()))
                    .or_else(|| issuer_in_plan.get(issuer))
                    .copied()
            }
            Table::OidcRepositories => issuer_in_plan.get(&row.first).copied(),
            _ => None,
        }
    };
    let mut rows_out = Vec::with_capacity(selected.len());
    for table in [
        Table::OidcTrust,
        Table::OidcRepositories,
        Table::OidcIssuers,
    ] {
        for id in selected.iter().filter(|i| i.table() == table) {
            let (key, detail) = describe(id);
            // A row that is not named goes with a row that is, which is a row of the plan; a
            // row for which none is found is shown as named, never as taken along.
            let parent = if named.contains(id) {
                None
            } else {
                by_id.get(id).and_then(|(at, _)| parent_of(&raw[*at]))
            };
            rows_out.push(OidcPlannedRow {
                id: *id,
                key,
                detail,
                named: named.contains(id) || parent.is_none(),
                parent,
                state: state_of(id),
            });
        }
    }
    // Policies that stay and could take over from a removed one.
    let removed_keys: HashSet<&str> = rows_out
        .iter()
        .filter(|r| r.id.table() == Table::OidcTrust)
        .map(|r| &*r.key)
        .collect();
    let mut removed_ids: HashSet<IdentityId> = HashSet::new();
    let mut groups: HashMap<(IdentityId, &str), Vec<&oidc::TrustRow>> = HashMap::new();
    for t in trust.values() {
        if removed_keys.contains(t.key().as_str()) {
            removed_ids.insert(t.id);
            groups
                .entry((t.issuer_id, t.external_id.as_str()))
                .or_default()
                .push(t);
        }
    }
    let mut groups: HashMap<(IdentityId, &str), RemovedPolicies<'_>> = groups
        .into_iter()
        .map(|(key, rows)| (key, RemovedPolicies::new(rows)))
        .collect();
    let mut would_apply = Vec::new();
    for stays in trust.values().filter(|t| !removed_ids.contains(&t.id)) {
        let takes_over = groups
            .get_mut(&(stays.issuer_id, stays.external_id.as_str()))
            .is_some_and(|group| group.takes_over(stays, pair_limit));
        if takes_over
            && let Some(info) = trust_info_by_key.get(stays.key().as_str())
            && let Ok(id) = info.safe_id.parse::<OidcRowId>()
        {
            would_apply.push(OidcPlannedRow {
                id,
                key: Arc::clone(&info.key),
                detail: Arc::clone(&info.detail),
                named: false,
                parent: None,
                state: info.state,
            });
        }
    }
    let proof = assessed.proof;
    Ok(Planned {
        plan: OidcRemovalPlan {
            rows: rows_out,
            would_apply,
            proof,
            from_restore,
        },
        selected,
        assessed,
    })
}

#[cfg(test)]
mod tests;
