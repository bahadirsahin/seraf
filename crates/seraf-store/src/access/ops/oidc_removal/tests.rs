//! The plan is checked against the plan as it was first written, which compares every row with
//! every other: the same answer for random rows, including duplicate ids, rows without a
//! parent and rows with damaged columns.

#![allow(clippy::unwrap_used, clippy::too_many_lines, reason = "tests")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use seraf_core::{EnvironmentName, IdentityId};

use super::{
    AccessError, Assessment, OidcPlannedRow, OidcProof, OidcRemoval, OidcRemovalError,
    OidcRemovalPlan, OidcRowId, OidcRowState, Planned, RawRow, TAKEOVER_PAIR_LIMIT, Table,
    plan_rows,
};
use crate::access::oidc::proof::OidcRowInfo;
use crate::access::oidc::rows::Stored;
use crate::access::oidc::{
    self, EnvironmentCondition, RefCondition, StepCondition, TrustRow, links,
};

/// The row of `id` in a list.
fn find<'a>(rows: &'a [OidcRowInfo], id: &OidcRowId) -> Option<&'a OidcRowInfo> {
    rows.iter().find(|r| *r.safe_id == id.to_string())
}

/// The plan as it was first written: every row is compared with every other.
/// Works out what `what` removes: the plan, the safe ids of every row that goes, and the proof
/// that holds for the rest.
fn reference_plan(
    what: &OidcRemoval,
    trust: &BTreeMap<IdentityId, oidc::TrustRow>,
    from_restore: bool,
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
                            child.issuer.as_ref() == Some(&row.first)
                        }
                        (Table::OidcRepositories, Table::OidcTrust) => {
                            child.issuer.as_ref() == Some(&row.first)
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
            || (id.to_string().into(), Arc::from("")),
            |i| (Arc::clone(&i.key), Arc::clone(&i.detail)),
        )
    };
    let state_of =
        |id: &OidcRowId| find(&assessed.rows, id).map_or(OidcRowState::Failed, |i| i.state);
    // The closest row of the plan that takes `row` along, from the stored columns and never
    // from what the row is described as. The lowest id if two rows would do.
    let parent_of = |row: &RawRow| -> Option<OidcRowId> {
        let in_plan = |t: Table, matches: &dyn Fn(&RawRow) -> bool| {
            raw.iter()
                .filter(|r| r.id.table() == t && selected.contains(&r.id) && matches(r))
                .map(|r| r.id)
                .min()
        };
        match row.id.table() {
            Table::OidcTrust => in_plan(Table::OidcRepositories, &|m| {
                Some(&m.first) == row.issuer.as_ref() && m.external == row.external
            })
            .or_else(|| {
                in_plan(Table::OidcIssuers, &|i| {
                    Some(&i.first) == row.issuer.as_ref()
                })
            }),
            Table::OidcRepositories => in_plan(Table::OidcIssuers, &|i| i.first == row.first),
            _ => None,
        }
    };
    let mut rows_out = Vec::new();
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
                raw.iter().find(|r| r.id == *id).and_then(&parent_of)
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
    let removed_policies: Vec<&oidc::TrustRow> = trust
        .values()
        .filter(|t| {
            rows_out
                .iter()
                .any(|r| r.id.table() == Table::OidcTrust && *r.key == t.key())
        })
        .collect();
    let mut would_apply = Vec::new();
    for stays in trust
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
                .find(|i| i.table == Table::OidcTrust && *i.key == stays.key())
            && let Ok(id) = info.safe_id.parse::<OidcRowId>()
        {
            would_apply.push(OidcPlannedRow {
                id,
                key: info.key.clone(),
                detail: info.detail.clone(),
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

// ---------------------------------------------------------------------------
// Random rows
// ---------------------------------------------------------------------------

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed >> 11
}

fn below(seed: &mut u64, n: usize) -> usize {
    usize::try_from(next(seed) % u64::try_from(n).unwrap()).unwrap()
}

fn chance(seed: &mut u64, percent: usize) -> bool {
    below(seed, 100) < percent
}

/// A key that is a blob, now and then stored as text with the same bytes: the other type is
/// another key.
fn keyed(seed: &mut u64, bytes: Vec<u8>) -> Stored {
    if chance(seed, 15) {
        Stored::Text(bytes)
    } else {
        Stored::Blob(bytes)
    }
}

/// A key that is text, now and then stored as a blob with the same bytes.
fn keyed_text(seed: &mut u64, bytes: Vec<u8>) -> Stored {
    if chance(seed, 15) {
        Stored::Blob(bytes)
    } else {
        Stored::Text(bytes)
    }
}

fn mac(n: u16) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out[..2].copy_from_slice(&n.to_be_bytes());
    out[2] = 0x5a;
    out
}

fn ident(b: u8) -> IdentityId {
    IdentityId::from_random([b; 16])
}

fn shuffle<T>(seed: &mut u64, list: &mut [T]) {
    for i in (1..list.len()).rev() {
        let j = below(seed, i + 1);
        list.swap(i, j);
    }
}

fn state(seed: &mut u64) -> OidcRowState {
    [
        OidcRowState::Current,
        OidcRowState::Failed,
        OidcRowState::Changed,
        OidcRowState::InDoubt,
    ][below(seed, 4)]
}

struct Case {
    trust: BTreeMap<IdentityId, TrustRow>,
    raw: Vec<RawRow>,
    infos: Vec<OidcRowInfo>,
    proof: OidcProof,
    what: OidcRemoval,
}

/// Issuers, mappings and policies, some without a parent, with a missing column, twice, or
/// without a typed row; policies with refs, environments and results that often overlap.
fn random_case(seed: &mut u64) -> Case {
    let mut raw = Vec::new();
    let mut infos = Vec::new();
    let mut trust = BTreeMap::new();
    let mut ids = Vec::new();
    let issuers = 1 + below(seed, 3);
    let add = |raw: &mut Vec<RawRow>,
               infos: &mut Vec<OidcRowInfo>,
               row: RawRow,
               key: String,
               seed: &mut u64| {
        infos.push(OidcRowInfo {
            table: row.id.table(),
            key: key.into(),
            safe_id: row.id.to_string().into(),
            state: state(seed),
            detail: format!("row {}", row.id).into(),
        });
        raw.push(row);
    };
    for i in 0..issuers {
        let issuer = ident(0x10 + u8::try_from(i).unwrap());
        let id = OidcRowId::from_hash(Table::OidcIssuers, &mac(100 + u16::try_from(i).unwrap()));
        let row = RawRow {
            id,
            first: Stored::Blob(issuer.to_bytes().to_vec()),
            issuer: None,
            external: None,
        };
        ids.push(id);
        add(&mut raw, &mut infos, row.clone(), issuer.to_string(), seed);
        if chance(seed, 10) {
            // Two rows with one id: only the first is described.
            raw.push(row.clone());
        }
        if chance(seed, 25) {
            // Another row for the same issuer, with an id of its own: the lowest id is the
            // parent that counts.
            let other =
                OidcRowId::from_hash(Table::OidcIssuers, &mac(150 + u16::try_from(i).unwrap()));
            let twin = RawRow { id: other, ..row };
            ids.push(other);
            add(&mut raw, &mut infos, twin, format!("{issuer}-twin"), seed);
        }
    }
    let issuer_of = |seed: &mut u64| -> IdentityId {
        if chance(seed, 10) {
            ident(0x99)
        } else {
            ident(0x10 + u8::try_from(below(seed, issuers)).unwrap())
        }
    };
    for k in 0..below(seed, 5) {
        let issuer = issuer_of(seed);
        let external = format!("e{}", below(seed, 3));
        let id = OidcRowId::from_hash(
            Table::OidcRepositories,
            &mac(200 + u16::try_from(k).unwrap()),
        );
        let row = RawRow {
            id,
            first: keyed(seed, issuer.to_bytes().to_vec()),
            issuer: None,
            external: Some(keyed_text(seed, external.clone().into_bytes())),
        };
        ids.push(id);
        add(
            &mut raw,
            &mut infos,
            row,
            format!("{issuer}/{external}"),
            seed,
        );
    }
    for k in 0..below(seed, 12) {
        let issuer = issuer_of(seed);
        let external = format!("e{}", below(seed, 3));
        let pid = ident(0x40 + u8::try_from(k).unwrap());
        let id = OidcRowId::from_hash(Table::OidcTrust, &mac(300 + u16::try_from(k).unwrap()));
        let row = RawRow {
            id,
            first: Stored::Blob(pid.to_bytes().to_vec()),
            issuer: (!chance(seed, 8)).then(|| keyed(seed, issuer.to_bytes().to_vec())),
            external: (!chance(seed, 8)).then(|| keyed_text(seed, external.clone().into_bytes())),
        };
        ids.push(id);
        // Refs with letters beyond ASCII too: a prefix is looked for at every place of a ref
        // where a letter ends.
        let git_ref = match below(seed, 8) {
            0 => RefCondition::Any,
            1 => RefCondition::NotNamed,
            2 => RefCondition::Prefix("refs/heads/".to_owned()),
            3 => RefCondition::Prefix("refs/heads/a/".to_owned()),
            4 => RefCondition::Prefix("refs/heads/\u{e9}/".to_owned()),
            _ => RefCondition::Exact(format!(
                "refs/heads/{}",
                ["a", "b", "a/c", "\u{e9}", "\u{e9}/\u{65e5}"][below(seed, 5)]
            )),
        };
        let environment = match below(seed, 4) {
            0 => EnvironmentCondition::Absent,
            1 => EnvironmentCondition::Exact {
                claim: format!("c{}", below(seed, 2)),
                environment: EnvironmentName::new(["prod", "dev"][below(seed, 2)]).unwrap(),
            },
            _ => EnvironmentCondition::Any,
        };
        let step = match below(seed, 4) {
            0 => Some(StepCondition::Exact("s".to_owned())),
            1 => Some(StepCondition::Prefix("s/".to_owned())),
            _ => None,
        };
        let row_trust = TrustRow {
            id: pid,
            issuer_id: issuer,
            external_id: external,
            identity_id: ident(0x70 + u8::try_from(below(seed, 2)).unwrap()),
            git_ref,
            environment,
            step,
            triggers: BTreeSet::new(),
            created_at: 1,
        };
        if chance(seed, 10) {
            // No typed row: only the raw row and what is known of it.
            add(&mut raw, &mut infos, row.clone(), pid.to_string(), seed);
        } else {
            add(&mut raw, &mut infos, row.clone(), pid.to_string(), seed);
            trust.insert(pid, row_trust);
        }
        if chance(seed, 5) {
            raw.push(row);
        }
    }
    let proof = if chance(seed, 50) {
        OidcProof::Unproven
    } else {
        OidcProof::StoredSet
    };
    let what = if chance(seed, 25) {
        OidcRemoval::AllInDoubt
    } else {
        let mut chosen: Vec<OidcRowId> = (0..=below(seed, 3))
            .map(|_| ids[below(seed, ids.len())])
            .collect();
        if chance(seed, 5) {
            chosen.push(OidcRowId::from_hash(Table::OidcTrust, &mac(999)));
        }
        if chance(seed, 3) {
            chosen.clear();
        }
        OidcRemoval::Rows(chosen)
    };
    // In no order that the ids or the table suggest: the row that comes first is rarely the
    // one with the lowest id, so that a choice by position and a choice by id differ.
    shuffle(seed, &mut raw);
    shuffle(seed, &mut infos);
    Case {
        trust,
        raw,
        infos,
        proof,
        what,
    }
}

fn assessment(case: &Case) -> Assessment {
    Assessment {
        proof: case.proof,
        rows: case.infos.clone(),
    }
}

fn fast(case: &Case, limit: usize, restored: bool) -> Result<Planned, AccessError> {
    plan_rows(
        &case.what,
        &case.trust,
        restored,
        &case.raw,
        assessment(case),
        limit,
    )
}

fn slow(case: &Case, restored: bool) -> Result<Planned, AccessError> {
    reference_plan(
        &case.what,
        &case.trust,
        restored,
        &case.raw,
        assessment(case),
    )
}

#[test]
fn the_plan_is_the_one_the_quadratic_code_gave_for_random_rows() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let (mut ok, mut refused, mut with_policies) = (0, 0, 0);
    for round in 0..4000 {
        let case = random_case(&mut seed);
        let restored = round % 2 == 0;
        let (a, b) = (
            fast(&case, TAKEOVER_PAIR_LIMIT, restored),
            slow(&case, restored),
        );
        match (a, b) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a.plan, b.plan, "round {round}: {:?}", case.what);
                assert_eq!(a.selected, b.selected, "round {round}");
                ok += 1;
                with_policies += usize::from(!a.plan.would_apply.is_empty());
            }
            (Err(a), Err(b)) => {
                assert_eq!(format!("{a:?}"), format!("{b:?}"), "round {round}");
                refused += 1;
            }
            (a, b) => panic!("round {round}: {} against {}", a.is_ok(), b.is_ok()),
        }
    }
    // The generator reaches both outcomes and the policies that could then apply.
    assert!(
        ok > 1500 && refused > 100 && with_policies > 100,
        "{ok} {refused} {with_policies}"
    );
}

/// Past the limit the list may name too many policies, never too few, and every one that is
/// named has a removed policy of another result in its mapping.
#[test]
fn past_the_pair_limit_the_list_may_be_longer_and_never_shorter() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut longer = 0;
    for round in 0..4000 {
        let case = random_case(&mut seed);
        let limit = below(&mut seed, 4);
        let (Ok(a), Ok(b)) = (fast(&case, limit, false), slow(&case, false)) else {
            continue;
        };
        assert_eq!(a.plan.rows, b.plan.rows, "round {round}");
        let listed: BTreeSet<OidcRowId> = a.plan.would_apply.iter().map(|r| r.id).collect();
        for exact in &b.plan.would_apply {
            assert!(
                listed.contains(&exact.id),
                "round {round}: {} is missing",
                exact.id
            );
        }
        longer += listed.len() - b.plan.would_apply.len();
        let removed: Vec<&TrustRow> = case
            .trust
            .values()
            .filter(|t| {
                a.plan
                    .rows
                    .iter()
                    .any(|r| r.id.table() == Table::OidcTrust && *r.key == t.key())
            })
            .collect();
        for extra in a
            .plan
            .would_apply
            .iter()
            .filter(|r| !b.plan.would_apply.contains(r))
        {
            let stays = case.trust.values().find(|t| t.key() == *extra.key).unwrap();
            assert!(
                removed.iter().any(|gone| gone.issuer_id == stays.issuer_id
                    && gone.external_id == stays.external_id
                    && !links::same_result(gone, stays)),
                "round {round}: {} has no removed policy of another result",
                extra.id
            );
        }
        // The order of the list is the order of the policies, as before.
        let order: Vec<OidcRowId> = a.plan.would_apply.iter().map(|r| r.id).collect();
        let mut sorted = order.clone();
        let rank = |id: &OidcRowId| {
            case.trust.values().position(|t| {
                t.key() == *a.plan.would_apply.iter().find(|r| r.id == *id).unwrap().key
            })
        };
        sorted.sort_by_key(rank);
        assert_eq!(order, sorted, "round {round}");
    }
    assert!(longer > 0, "the limit was never reached");
}

#[test]
fn the_pair_limit_is_the_one_documented() {
    assert_eq!(TAKEOVER_PAIR_LIMIT, 2_000_000);
    // And a plan of the sizes in the docs is exact: refs that do not overlap are never
    // compared.
    let issuer = ident(0x10);
    let mut trust = BTreeMap::new();
    let mut raw = Vec::new();
    let mut infos = Vec::new();
    for k in 0..3000_u16 {
        let pid = IdentityId::from_random({
            let mut b = [0_u8; 16];
            b[..2].copy_from_slice(&k.to_be_bytes());
            b[2] = 1;
            b
        });
        let id = OidcRowId::from_hash(Table::OidcTrust, &mac(1000 + k));
        raw.push(RawRow {
            id,
            first: Stored::Blob(pid.to_bytes().to_vec()),
            issuer: Some(Stored::Blob(issuer.to_bytes().to_vec())),
            external: Some(Stored::Text(b"e".to_vec())),
        });
        infos.push(OidcRowInfo {
            table: Table::OidcTrust,
            key: pid.to_string().into(),
            safe_id: id.to_string().into(),
            state: OidcRowState::Current,
            detail: String::new().into(),
        });
        trust.insert(
            pid,
            TrustRow {
                id: pid,
                issuer_id: issuer,
                external_id: "e".to_owned(),
                // Every policy has its own identity, so each pair has two results, and its own
                // exact ref, so that no pair overlaps.
                identity_id: pid,
                git_ref: RefCondition::Exact(format!("refs/heads/b{k}")),
                environment: EnvironmentCondition::Any,
                step: None,
                triggers: BTreeSet::new(),
                created_at: 1,
            },
        );
    }
    let ids: Vec<OidcRowId> = raw.iter().take(1500).map(|r| r.id).collect();
    let case = Case {
        trust,
        raw,
        infos,
        proof: OidcProof::StoredSet,
        what: OidcRemoval::Rows(ids),
    };
    let plan = fast(&case, TAKEOVER_PAIR_LIMIT, false).unwrap().plan;
    assert_eq!(plan.rows.len(), 1500);
    assert!(
        plan.would_apply.is_empty(),
        "nothing overlaps: nothing is listed"
    );
}

#[test]
fn nothing_is_removed_from_a_plan_with_no_named_row() {
    let case = Case {
        trust: BTreeMap::new(),
        raw: Vec::new(),
        infos: Vec::new(),
        proof: OidcProof::Unproven,
        what: OidcRemoval::Rows(Vec::new()),
    };
    assert!(matches!(
        fast(&case, 10, false),
        Err(AccessError::OidcRemoval(OidcRemovalError::NothingNamed))
    ));
    let _ = (
        OidcRemovalPlan::clone,
        OidcPlannedRow::clone,
        oidc::TrustRow::clone,
    );
}
