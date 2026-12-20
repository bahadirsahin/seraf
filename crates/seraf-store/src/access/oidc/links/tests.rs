//! The link check against the check as it was first written, which compares every policy of a
//! mapping with every other and records two violations for each pair that overlaps: the same
//! answer for random rows, a count of the violations that is linear in the rows, and a check
//! that stops at its limit by failing the policies it has not settled.

#![allow(clippy::unwrap_used, clippy::too_many_lines, reason = "tests")]

use std::collections::BTreeSet;
use std::time::Instant;

use seraf_core::{EnvironmentName, IdentityId};

use super::*;
use crate::access::oidc::testing as t;

// ---- the check as it was first written ----

fn reference_check_links(data: &AccessData) -> Vec<Violation> {
    let mut out = Vec::new();
    jobs(data, &mut out);
    issuers(data, &mut out);
    mappings(data, &mut out);
    let by_mapping = policies(data, &mut out);
    reference_overlaps_and_aliases(&by_mapping, &mut out);
    out.sort();
    out.dedup();
    out
}

fn reference_overlaps_and_aliases(by_mapping: &ByMapping<'_>, out: &mut Vec<Violation>) {
    for rows in by_mapping.values() {
        let mut claims: BTreeMap<&str, Vec<&TrustRow>> = BTreeMap::new();
        for row in rows {
            if let EnvironmentCondition::Exact { claim, .. } = &row.environment {
                claims.entry(claim.as_str()).or_default().push(row);
            }
        }
        for same_claim in claims.values() {
            let first = same_claim.first().map(|r| environment_result(r));
            if same_claim
                .iter()
                .any(|r| Some(environment_result(r)) != first)
            {
                for row in same_claim {
                    push(out, Table::OidcTrust, row.key(), LinkRule::EnvironmentAlias);
                }
            }
        }
        for (i, a) in rows.iter().enumerate() {
            for b in rows.iter().skip(i + 1) {
                if !same_result(a, b) && policies_overlap(a, b) {
                    push(out, Table::OidcTrust, a.key(), LinkRule::PoliciesOverlap);
                    push(out, Table::OidcTrust, b.key(), LinkRule::PoliciesOverlap);
                }
            }
        }
    }
}

// ---- rows ----

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed >> 11
}

fn below(seed: &mut u64, n: usize) -> usize {
    usize::try_from(next(seed) % u64::try_from(n).unwrap()).unwrap()
}

/// A valid id (version and variant bits set) that differs for every `n`.
fn ident(n: u32) -> IdentityId {
    let mut bytes = [0x5c_u8; 16];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    IdentityId::from_random(bytes)
}

fn policy(n: u32, mapping: &str, identity: u32) -> TrustRow {
    let mut row = t::policy(
        1,
        ident(1_000_000),
        mapping,
        ident(identity),
        "refs/heads/main",
    );
    row.id = ident(2_000_000 + n);
    row.git_ref = RefCondition::Any;
    row
}

fn data_of(rows: Vec<TrustRow>) -> AccessData {
    let mut data = AccessData::default();
    for row in rows {
        data.trust.insert(row.id, row);
    }
    data
}

const REFS: [&str; 9] = [
    "refs/heads/main",
    "refs/heads/ma",
    "refs/heads/m",
    "refs/heads/\u{e9}",
    "refs/heads/\u{e9}a",
    "refs/h\u{e9}ads/x",
    "refs/",
    "",
    "refs/heads/\u{65e5}\u{672c}",
];
const CLAIMS: [&str; 3] = ["Prod", "Stage", "Dev"];
const ENVIRONMENTS: [&str; 2] = ["production", "staging"];
const STEPS: [&str; 4] = ["build", "bu", "deploy", "d\u{e9}ploy"];

fn random_row(seed: &mut u64, n: u32) -> TrustRow {
    let mapping = ["1", "2", "3"][below(seed, 3)];
    let mut row = policy(n, mapping, 1 + u32::try_from(below(seed, 3)).unwrap());
    let text = REFS[below(seed, REFS.len())];
    row.git_ref = match below(seed, 5) {
        0 => RefCondition::NotNamed,
        1 => RefCondition::Any,
        2 | 3 => RefCondition::Exact(text.to_owned()),
        _ => RefCondition::Prefix(text.to_owned()),
    };
    row.environment = match below(seed, 4) {
        0 => EnvironmentCondition::Absent,
        1 => EnvironmentCondition::Any,
        _ => EnvironmentCondition::Exact {
            claim: CLAIMS[below(seed, 3)].to_owned(),
            environment: EnvironmentName::new(ENVIRONMENTS[below(seed, 2)]).unwrap(),
        },
    };
    let step = STEPS[below(seed, STEPS.len())].to_owned();
    row.step = match below(seed, 4) {
        0 => Some(StepCondition::Exact(step)),
        1 => Some(StepCondition::Prefix(step)),
        _ => None,
    };
    row
}

fn random_data(seed: &mut u64) -> AccessData {
    let n = 1 + below(seed, 40);
    data_of(
        (0..n)
            .map(|i| random_row(seed, u32::try_from(i).unwrap()))
            .collect(),
    )
}

fn overlap_keys(violations: &[Violation]) -> BTreeSet<String> {
    violations
        .iter()
        .filter(|v| v.rule == LinkRule::PoliciesOverlap)
        .map(|v| v.key.clone())
        .collect()
}

#[test]
fn the_check_gives_what_the_quadratic_check_gave_for_random_rows() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut with_overlap = 0;
    for round in 0..4000 {
        let data = random_data(&mut seed);
        let expected = reference_check_links(&data);
        if expected.iter().any(|v| v.rule == LinkRule::PoliciesOverlap) {
            with_overlap += 1;
        }
        assert_eq!(check_links(&data), expected, "round {round}");
    }
    // The rows overlap often enough for the comparison to mean something, and not always.
    assert!(with_overlap > 500 && with_overlap < 3900, "{with_overlap}");
}

#[test]
fn the_answer_does_not_depend_on_the_order_of_the_ids() {
    // Rows are visited in id order: a row that has a partner only later, and a partner that
    // comes first, give the same answer in any order of the ids.
    let mut seed = 0x1234_5678_9abc_def1_u64;
    for round in 0..500 {
        let mut data = random_data(&mut seed);
        let expected = reference_check_links(&data);
        let rows: Vec<TrustRow> = data.trust.values().cloned().collect();
        data.trust.clear();
        for (i, mut row) in rows.into_iter().enumerate().rev() {
            row.id = ident(3_000_000 + u32::try_from(i).unwrap());
            data.trust.insert(row.id, row);
        }
        let renamed: Vec<Violation> = check_links(&data);
        let reference = reference_check_links(&data);
        assert_eq!(renamed, reference, "round {round}");
        assert_eq!(renamed.len(), expected.len(), "round {round}");
    }
}

#[test]
fn past_its_limit_the_check_fails_what_it_has_not_settled_and_never_passes() {
    let mut seed = 0xdead_beef_cafe_f00d_u64;
    let mut stopped = 0;
    for round in 0..2000 {
        let data = random_data(&mut seed);
        let exact = check_links_with(&data, u64::MAX);
        assert_eq!(exact, reference_check_links(&data), "round {round}");
        let limit = u64::try_from(below(&mut seed, 40)).unwrap();
        let limited = check_links_with(&data, limit);
        // Never fewer failed rows than the exact check finds.
        for v in &exact {
            assert!(limited.contains(v), "round {round} limit {limit}: {v:?}");
        }
        // Only policies that overlap are added, and only by the overlap rule.
        for v in limited.iter().filter(|v| !exact.contains(v)) {
            assert_eq!(v.rule, LinkRule::PoliciesOverlap, "round {round}");
            assert_eq!(v.table, Table::OidcTrust);
            stopped += 1;
        }
        // A policy that is clear in the limited check is clear in the exact one.
        assert!(overlap_keys(&exact).is_subset(&overlap_keys(&limited)));
    }
    assert!(stopped > 100, "{stopped}");
}

#[test]
fn a_policy_settled_as_clear_before_the_stop_stays_clear() {
    // Two policies of one result that nothing else touches come first; then rows that overlap
    // each other with other results. With no work left for them the first two stay clear.
    let mut rows = Vec::new();
    for n in 0..2_u32 {
        let mut p = policy(n, "1", 1);
        p.git_ref = RefCondition::Exact(format!("refs/heads/only-{n}"));
        rows.push(p);
    }
    for n in 2..10_u32 {
        let mut p = policy(n, "1", 2 + n);
        p.git_ref = RefCondition::Exact("refs/heads/shared".to_owned());
        rows.push(p);
    }
    let data = data_of(rows);
    let exact = check_links_with(&data, u64::MAX);
    assert_eq!(overlap_keys(&exact).len(), 8);
    // Enough work for the first two policies (each opens a few lists), not for the others.
    let limited = overlap_keys(&check_links_with(&data, 12));
    assert_eq!(limited, overlap_keys(&exact));
    let none = overlap_keys(&check_links_with(&data, 0));
    assert!(none.len() >= 8);
    assert!(overlap_keys(&exact).is_subset(&none));
}

/// Half the policies give one identity and half another, each with a step of its own: every
/// policy compares with every policy of the other half and none overlaps. No list can be
/// skipped, so this is the most work the check does for rows that are clear.
fn clear_but_hard(n: u32) -> AccessData {
    data_of(
        (0..n)
            .map(|i| {
                let mut p = policy(i, "1", i % 2);
                p.step = Some(StepCondition::Exact(format!("step-{i}")));
                p
            })
            .collect(),
    )
}

#[test]
fn a_mapping_at_the_stores_limit_is_checked_exactly_even_in_the_hardest_case() {
    let n = u32::try_from(MAX_OIDC_POLICIES).unwrap();
    let started = Instant::now();
    let violations = check_links(&clear_but_hard(n));
    assert!(overlap_keys(&violations).is_empty());
    println!(
        "hardest case at the limit: {:.3} s",
        started.elapsed().as_secs_f64()
    );
    assert!(OVERLAP_WORK_LIMIT >= u64::from(n) * (2 * u64::from(n) + 3));
}

#[test]
fn past_the_limit_a_hard_mapping_fails_closed_and_leaves_other_mappings_alone() {
    let n = 3000_u32;
    let mut data = clear_but_hard(n);
    // Another mapping, clear and easy: it is settled before the work of the first runs out
    // and does not depend on it.
    let mut other = policy(n + 1, "2", 7);
    other.git_ref = RefCondition::Exact("refs/heads/lonely".to_owned());
    data.trust.insert(other.id, other.clone());
    // Enough work for the easy mapping and not for the hard one.
    let violations = check_links_with(&data, 200_000);
    let failed = overlap_keys(&violations);
    assert!(!failed.contains(&other.key()));
    assert!(failed.len() > 1000, "{}", failed.len());
    // With the work it needs, nothing fails.
    assert!(overlap_keys(&check_links_with(&data, u64::MAX)).is_empty());
}

// ---- size ----

/// Every policy of one mapping can match every other and gives another identity: the old check
/// kept two violations for each pair, which is gigabytes at a few thousand policies.
fn all_overlapping(n: u32, distinct_refs: bool) -> AccessData {
    data_of(
        (0..n)
            .map(|i| {
                let mut p = policy(i, "1", i);
                if distinct_refs {
                    p.git_ref = RefCondition::Exact(format!("refs/heads/branch-{i}"));
                }
                p
            })
            .collect(),
    )
}

#[test]
fn the_violations_are_kept_once_for_each_row_and_not_once_for_each_pair() {
    let n = 6000_u32;
    let data = all_overlapping(n, false);
    let violations = check_links(&data);
    let overlap = violations
        .iter()
        .filter(|v| v.rule == LinkRule::PoliciesOverlap)
        .count();
    assert_eq!(overlap, usize::try_from(n).unwrap());
    // Policies of one mapping, with a mapping missing and no job identity: two other rules.
    assert!(violations.len() <= 3 * usize::try_from(n).unwrap());
    // Nothing overlaps when no two refs can match one token.
    let apart = check_links(&all_overlapping(n, true));
    assert!(!apart.iter().any(|v| v.rule == LinkRule::PoliciesOverlap));
}

const TIME_LIMIT_SECS: f64 = 1.0;

#[test]
fn four_thousand_overlapping_policies_are_checked_in_a_second_in_a_debug_build() {
    let n = u32::try_from(MAX_OIDC_POLICIES).unwrap();
    for (name, data, expected) in [
        (
            "any ref",
            all_overlapping(n, false),
            usize::try_from(n).unwrap(),
        ),
        ("distinct refs", all_overlapping(n, true), 0),
    ] {
        let started = Instant::now();
        let violations = check_links(&data);
        let secs = started.elapsed().as_secs_f64();
        println!("{name}: {secs:.3} s");
        assert_eq!(overlap_keys(&violations).len(), expected, "{name}");
        assert!(secs < TIME_LIMIT_SECS, "{name}: {secs} s");
    }
}

#[test]
fn many_mappings_and_many_policies_in_one_are_checked_alike() {
    // Under 20 mappings of 300 policies each, and every policy of the first differing in
    // result from the next.
    let mut rows = Vec::new();
    let mut n = 0;
    for mapping in 0..20 {
        for i in 0..300 {
            rows.push(policy(n, &mapping.to_string(), i));
            n += 1;
        }
    }
    let data = data_of(rows);
    assert_eq!(overlap_keys(&check_links(&data)).len(), 6000);
}

#[test]
#[ignore = "measurement: cargo test --release -p seraf-store --lib -- --ignored --nocapture link_check_report"]
fn link_check_report() {
    for n in [4_000_u32, 10_000, 20_000, 50_000] {
        for (name, distinct) in [("any ref", false), ("different exact refs", true)] {
            let data = all_overlapping(n, distinct);
            let started = Instant::now();
            let violations = check_links(&data);
            println!(
                "{n} policies, {name}: {:.3} s, {} violations",
                started.elapsed().as_secs_f64(),
                violations.len()
            );
        }
    }
    // Half the policies for one identity and half for another, each with a step of its own: no
    // policy overlaps, and the work is past what the check may do for a mapping.
    let data = clear_but_hard(50_000);
    let started = Instant::now();
    let violations = check_links(&data);
    println!(
        "50000 policies that cannot overlap and are hard to tell: {:.3} s, {} policies failed",
        started.elapsed().as_secs_f64(),
        overlap_keys(&violations).len()
    );
}
