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

use std::collections::BTreeSet;
use std::sync::Arc;

use rusqlite::TransactionBehavior;

use super::super::integrity::{AccessKey, Table};
use super::super::oidc::proof::{
    self, Assessment, OidcProof, OidcReference, OidcRowId, OidcRowState,
};
use super::super::oidc::rows::{self, RawRow};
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
    pub key: String,
    /// The row decoded, for review. Names from tokens and repositories are escaped.
    pub detail: String,
    /// Whether it was named, or goes with a row that was.
    pub named: bool,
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

/// The row of `table` and `key` in a list.
fn find<'a>(
    rows: &'a [oidc::proof::OidcRowInfo],
    id: &OidcRowId,
) -> Option<&'a oidc::proof::OidcRowInfo> {
    rows.iter().find(|r| r.safe_id == id.to_string())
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
            let assessed = self.oidc_assess(&loaded);
            let raw = rows::read_raw(conn, &key)?;
            Ok(plan(what, &loaded, &raw, assessed)?.plan)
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
            // The state after the removal. It stays failed: only `accept` signs.
            let after = load(&tx, &key)?;
            tx.commit()?;
            let removed_keys: BTreeSet<(Table, String)> = rows_gone
                .iter()
                .map(|p| (p.id.table(), p.key.clone()))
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
                .map(|r| (r.table, r.key.clone()))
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
            tracing::info!("job-token rows removed: {} row(s)", rows_gone.len());
            Ok(OidcRemovalOutcome {
                removed: rows_gone.len(),
            })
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

/// What [`plan`] works out.
struct Planned {
    plan: OidcRemovalPlan,
    /// The safe ids of every row that goes.
    selected: BTreeSet<OidcRowId>,
    /// The rows with the proofs applied, before the removal.
    assessed: Assessment,
}

/// Works out what `what` removes: the plan, the safe ids of every row that goes, and the proof
/// that holds for the rest.
#[allow(clippy::too_many_lines)]
fn plan(
    what: &OidcRemoval,
    loaded: &Loaded,
    raw: &[RawRow],
    assessed: Assessment,
) -> Result<Planned, AccessError> {
    // The rows that are named, and the rows they take along.
    let mut selected: BTreeSet<OidcRowId> = BTreeSet::new();
    let mut named: BTreeSet<OidcRowId> = BTreeSet::new();
    match what {
        OidcRemoval::Rows(ids) => {
            if ids.is_empty() {
                return Err(OidcRemovalError::NothingNamed.into());
            }
            for id in ids {
                match raw.iter().filter(|r| r.id == *id).count() {
                    0 => return Err(OidcRemovalError::UnknownRow.into()),
                    1 => {}
                    _ => return Err(OidcRemovalError::AmbiguousRow.into()),
                }
                named.insert(*id);
            }
            selected.clone_from(&named);
            for row in raw.iter().filter(|r| named.contains(&r.id)) {
                for child in raw {
                    let child_of = match (row.id.table(), child.id.table()) {
                        (Table::OidcIssuers, Table::OidcRepositories) => child.first == row.first,
                        (Table::OidcIssuers, Table::OidcTrust) => {
                            child.issuer.as_deref() == Some(row.first.as_slice())
                        }
                        (Table::OidcRepositories, Table::OidcTrust) => {
                            child.issuer.as_deref() == Some(row.first.as_slice())
                                && child.external == row.external
                        }
                        _ => false,
                    };
                    if child_of {
                        selected.insert(child.id);
                    }
                }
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
    // The ids of rows with two copies of one id were refused above only if named; one that
    // is taken along by its parent is removed with it either way.
    let describe = |id: &OidcRowId| {
        find(&assessed.rows, id).map_or_else(
            || (id.to_string(), String::new()),
            |i| (i.key.clone(), i.detail.clone()),
        )
    };
    let mut rows_out = Vec::new();
    for table in [
        Table::OidcTrust,
        Table::OidcRepositories,
        Table::OidcIssuers,
    ] {
        for id in selected.iter().filter(|i| i.table() == table) {
            let (key, detail) = describe(id);
            rows_out.push(OidcPlannedRow {
                id: *id,
                key,
                detail,
                named: named.contains(id),
            });
        }
    }
    // Policies that stay and could take over from a removed one.
    let removed_policies: Vec<&oidc::TrustRow> = loaded
        .data
        .trust
        .values()
        .filter(|t| {
            rows_out
                .iter()
                .any(|r| r.id.table() == Table::OidcTrust && r.key == t.key())
        })
        .collect();
    let mut would_apply = Vec::new();
    for stays in loaded
        .data
        .trust
        .values()
        .filter(|t| !removed_policies.iter().any(|r| r.id == t.id))
    {
        let takes_over = removed_policies.iter().any(|gone| {
            gone.issuer_id == stays.issuer_id
                && gone.external_id == stays.external_id
                && links::policies_overlap(gone, stays)
                && !links::same_result(gone, stays)
        });
        if takes_over
            && let Some(info) = assessed
                .rows
                .iter()
                .find(|i| i.table == Table::OidcTrust && i.key == stays.key())
            && let Ok(id) = info.safe_id.parse::<OidcRowId>()
        {
            would_apply.push(OidcPlannedRow {
                id,
                key: info.key.clone(),
                detail: info.detail.clone(),
                named: false,
            });
        }
    }
    let from_restore = loaded.report.restored;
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
