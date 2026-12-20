//! Attacks on the removal of job-token rows. A removal never signs; what proves the rows that
//! are left is the reference the server holds in memory. Every test ends with the same two
//! facts: the access status is failed, and only `accept` makes it verified.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::similar_names
)]

use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;

use seraf_core::{IdentityKind, IdentityName};

use super::proof::{OidcProof, OidcRowId, OidcRowState};
use super::testing::{self as t, id};
use super::tests::{
    ISSUER, JOB, POLICY, World, add_other_data, at_rest, edit, fail, integrity_row, is_failed,
    live, open, pass, plan, report, row_id, row_sql, rows_sql, world,
};
use super::*;
use crate::access::ca::ca_certificate_fingerprint;
use crate::access::integrity::Table;
use crate::access::ops::OidcRemoval;
use crate::access::{AccessError, AccessStatus, NewCertificate, PresentedCertificate};
use crate::access::{Pattern, Rule};
use crate::store::Store;

const A: u8 = POLICY;
const B: u8 = 0x78;
const C: u8 = 0x79;
const D: u8 = 0x7a;
const E: u8 = 0x7b;
const T0: i64 = 1_800_000_000;

fn ref_of(seed: u8) -> &'static str {
    match seed {
        A => "refs/heads/main",
        B => "refs/heads/b",
        C => "refs/heads/c",
        D => "refs/heads/d",
        _ => "refs/heads/e",
    }
}

fn hexid(seed: u8) -> String {
    format!("X'{}'", crate::access::snapshot::hex(&id(seed).to_bytes()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    /// A server that started with a row that fails its MAC: the stored set proves the rest.
    Stored,
    /// A server that verified the data and noticed a change behind its back.
    Verified,
    /// A restored backup.
    Restored,
}

const STARTS: [Start; 3] = [Start::Stored, Start::Verified, Start::Restored];

/// A store with a job, an issuer, a mapping, policies A, C, D and E, and policy B that was
/// changed since `old_b` was stored; data in the other tables; and a failed check.
struct Scene {
    start: Start,
    w: World,
    old_a: String,
    old_b: String,
    /// The complete state while `old_b` was current.
    older_state: String,
    /// What [`everything_else`] gives for it.
    older_rest: String,
    integrity: String,
}

fn restore_world(w: World) -> World {
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let out = tempfile::tempdir_in(base).unwrap();
    std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (file, _) = w.store.backup_into(out.path(), false).unwrap();
    drop(w.store);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("restored.db");
    crate::restore::restore(&mut std::fs::File::open(file).unwrap(), &db).unwrap();
    let store = open(&db);
    World {
        dir,
        path: db,
        store,
    }
}

fn scene(start: Start) -> Scene {
    let w = world();
    add_other_data(&w.store);
    w.store.plant(|d| {
        for seed in [B, C, D, E] {
            let p = t::policy(seed, id(ISSUER), "74", id(JOB), ref_of(seed));
            d.trust.insert(id(seed), p);
        }
    });
    let old_a = row_sql(&w.store, "oidc_trust", &format!("id = {}", hexid(A)));
    let old_b = row_sql(&w.store, "oidc_trust", &format!("id = {}", hexid(B)));
    let older_state = state_sql(&w.store);
    let older_rest = everything_else(&w.store);
    w.store.plant(|d| {
        d.trust.get_mut(&id(B)).unwrap().git_ref = RefCondition::Exact("refs/heads/b2".to_owned());
    });
    let w = match start {
        Start::Stored => at_rest(
            w,
            &format!(
                "UPDATE oidc_trust SET ref_value = 'refs/heads/zz' WHERE id = {}",
                hexid(D)
            ),
        ),
        Start::Verified => {
            fail(&w);
            w
        }
        Start::Restored => restore_world(w),
    };
    assert!(is_failed(&w.store), "{start:?}");
    let integrity = row_sql(&w.store, "access_integrity", "1 = 1");
    Scene {
        start,
        w,
        old_a,
        old_b,
        older_state,
        older_rest,
        integrity,
    }
}

/// The next step is to remove the rows, not `accept`: either the plain text, or (with a saved
/// refusal) the sentence in front, where `accept --generation` may follow only after "About the
/// refusal itself: ".
fn next_step_is_not_accept(advice: &str) -> bool {
    match advice.split_once("About the refusal itself: ") {
        Some((front, _)) => {
            front.contains("Remove the job-token rows above")
                && !front.contains("accept --generation")
        }
        None => {
            advice.contains("remove the job-token rows above")
                && !advice.contains("accept --generation")
        }
    }
}

fn state_of(store: &Store, seed: u8) -> Option<OidcRowState> {
    report(store)
        .oidc_rows
        .iter()
        .find(|r| r.table == Table::OidcTrust && *r.key == id(seed).to_string())
        .map(|r| r.state)
}

/// The ids of the policies named by `seeds`.
fn ids_of(store: &Store, seeds: &[u8]) -> Vec<OidcRowId> {
    report(store)
        .oidc_rows
        .iter()
        .filter(|r| {
            seeds
                .iter()
                .any(|s| r.table == Table::OidcTrust && *r.key == id(*s).to_string())
        })
        .map(|r| r.safe_id.parse().unwrap())
        .collect()
}

/// Removes the named policies; at the stored start also D, the row that failed its check and
/// has to go before `accept` can work.
fn remove(s: &Scene, seeds: &[u8]) {
    let mut seeds = seeds.to_vec();
    if s.start == Start::Stored {
        seeds.push(D);
    }
    remove_named(&s.w.store, &seeds);
}

fn remove_named(store: &Store, seeds: &[u8]) {
    let what = OidcRemoval::Rows(ids_of(store, seeds));
    let p = plan(store, &what);
    store.remove_oidc_rows(&what, &p).unwrap();
    assert!(is_failed(store), "a removal never makes the check pass");
}

fn accept(store: &Store) -> Result<u64, AccessError> {
    let r = report(store);
    store.accept_access(r.generation.unwrap(), &r.fingerprint())
}

fn refused(result: &Result<u64, AccessError>) -> bool {
    matches!(
        *result,
        Err(AccessError::OidcRowsChanged | AccessError::OidcRowsFailed)
    )
}

/// The refs of the policies in the access data in memory.
fn refs_in_memory(store: &Store) -> Vec<String> {
    let mut refs: Vec<String> = store
        .ready()
        .unwrap()
        .data
        .trust
        .values()
        .map(|p| match &p.git_ref {
            RefCondition::Exact(r) => r.clone(),
            other => format!("{other:?}"),
        })
        .collect();
    refs.sort();
    refs
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Change,
    Swap,
    PutBack,
}

/// Exchanges the MAC columns of policies B and E.
fn swap_sql(store: &Store) -> String {
    let mac = |seed: u8| -> String {
        store.with_conn_raw(|c| {
            c.query_row(
                &format!(
                    "SELECT quote(mac) FROM oidc_trust WHERE id = {}",
                    hexid(seed)
                ),
                [],
                |r| r.get(0),
            )
            .unwrap()
        })
    };
    let (mb, me) = (mac(B), mac(E));
    format!(
        "UPDATE oidc_trust SET mac = {me} WHERE id = {}; \
         UPDATE oidc_trust SET mac = {mb} WHERE id = {}",
        hexid(B),
        hexid(E)
    )
}

/// What an attacker with the file does to policies B and E.
fn tamper(s: &Scene, action: Action) {
    match action {
        Action::Change => live(
            &s.w,
            &format!(
                "UPDATE oidc_trust SET ref_value = 'refs/heads/evil' WHERE id = {}",
                hexid(B)
            ),
        ),
        Action::Swap => {
            let sql = swap_sql(&s.w.store);
            live(&s.w, &sql);
        }
        Action::PutBack => live(&s.w, &s.old_b),
    }
}

/// B (and E, when swapped) is never taken as current, and `accept` refuses.
fn assert_not_taken(s: &Scene, action: Action, context: &str) {
    assert!(is_failed(&s.w.store), "{context}");
    let b = state_of(&s.w.store, B);
    assert!(
        matches!(
            b,
            Some(OidcRowState::Failed | OidcRowState::Changed | OidcRowState::InDoubt)
        ),
        "{context}: B is {b:?}"
    );
    if matches!(action, Action::Swap) {
        assert_eq!(
            state_of(&s.w.store, E),
            Some(OidcRowState::Failed),
            "{context}"
        );
    }
    assert!(refused(&accept(&s.w.store)), "{context}");
    assert!(is_failed(&s.w.store), "{context}");
}

// ---- a row changed, swapped or put back: before, between and after removals ----

#[test]
fn a_row_changed_swapped_or_put_back_is_never_accepted_at_any_moment() {
    for start in STARTS {
        for action in [Action::Change, Action::Swap, Action::PutBack] {
            // Between the start (a restore, a restart, a notice) and the removal.
            let s = scene(start);
            tamper(&s, action);
            remove(&s, &[A]);
            assert_not_taken(&s, action, &format!("{start:?} {action:?} before"));

            // Between two removals.
            let s = scene(start);
            remove(&s, &[A]);
            tamper(&s, action);
            remove(&s, &[C]);
            assert_not_taken(&s, action, &format!("{start:?} {action:?} between"));

            // Between the removal and `accept`.
            let s = scene(start);
            remove(&s, &[A]);
            tamper(&s, action);
            assert_not_taken(&s, action, &format!("{start:?} {action:?} after"));
        }
    }
}

#[test]
fn a_removed_row_put_back_is_changed_even_with_the_evidence_from_before() {
    for start in STARTS {
        let s = scene(start);
        remove(&s, &[A]);
        assert_eq!(state_of(&s.w.store, A), None, "{start:?}");
        // The row alone.
        live(&s.w, &s.old_a);
        assert_eq!(
            state_of(&s.w.store, A),
            Some(OidcRowState::Changed),
            "{start:?}"
        );
        assert!(refused(&accept(&s.w.store)), "{start:?}");
        // The row with the integrity row (set MAC and evidence) from before the removal. D, the
        // failed row of the stored start, is put back by the same token.
        live(&s.w, &s.old_a);
        live(&s.w, &s.integrity);
        let r = report(&s.w.store);
        assert_eq!(r.oidc_proof, OidcProof::Reference, "{start:?}");
        assert_eq!(
            state_of(&s.w.store, A),
            Some(OidcRowState::Changed),
            "{start:?}"
        );
        assert!(refused(&accept(&s.w.store)), "{start:?}");
        assert!(is_failed(&s.w.store), "{start:?}");
    }
}

#[test]
fn the_set_mac_of_a_restore_copied_after_a_removal_does_not_pass_the_check() {
    let s = scene(Start::Restored);
    let evidence: String = s.w.store.with_conn_raw(|c| {
        c.query_row(
            "SELECT quote(restored_set_mac) FROM access_integrity",
            [],
            |r| r.get(0),
        )
        .unwrap()
    });
    assert_ne!(evidence, "NULL");
    remove(&s, &[A]);
    // A removal clears the evidence and leaves the set MAC (zeros) alone.
    let (_, set, restored) = integrity_row(&s.w.store);
    assert_eq!(restored, "NULL");
    assert!(set.contains("00000000"), "{set}");
    // The evidence from before the removal becomes the set MAC.
    live(
        &s.w,
        &format!("UPDATE access_integrity SET set_mac = {evidence}"),
    );
    assert!(is_failed(&s.w.store));
    let path = s.w.path.clone();
    drop(s.w.store);
    let again = open(&path);
    assert!(is_failed(&again));
    let r = report(&again);
    assert!(!r.is_ok());
    assert!(refused(&accept(&again)));
    assert!(matches!(again.access_status(), AccessStatus::Failed(_)));
}

#[test]
fn a_change_in_another_table_between_a_restore_and_the_removal_leaves_every_row_in_doubt() {
    for start in [Start::Restored, Start::Stored] {
        let s = scene(start);
        assert!(matches!(
            report(&s.w.store).oidc_proof,
            OidcProof::Restored | OidcProof::StoredSet
        ));
        live(
            &s.w,
            "UPDATE identities SET name = 'tampered' WHERE name = 'runner-1'",
        );
        let r = report(&s.w.store);
        assert_eq!(r.oidc_proof, OidcProof::Unproven, "{start:?}");
        assert!(
            r.oidc_rows
                .iter()
                .all(|x| matches!(x.state, OidcRowState::InDoubt | OidcRowState::Failed)),
            "{start:?}"
        );
        remove(&s, &[A]);
        let after = report(&s.w.store);
        assert_eq!(after.oidc_proof, OidcProof::Unproven, "{start:?}");
        assert!(
            after
                .oidc_rows
                .iter()
                .all(|x| x.state != OidcRowState::Current)
        );
        assert!(refused(&accept(&s.w.store)), "{start:?}");
        assert!(is_failed(&s.w.store));
    }
}

// ---- the four findings ----

/// Medium: old OIDC tables, the old generation, the old set MAC and the old MAC columns of the
/// other tables, while the content of those tables is current.
#[test]
fn old_oidc_tables_with_old_mac_columns_of_the_other_tables_prove_nothing() {
    let w = world();
    add_other_data(&w.store);
    // An identity with no token and no certificate: revoking it changes only its own row.
    let idle = IdentityName::new("idle").unwrap();
    w.store
        .create_identity(&idle, IdentityKind::Runner)
        .unwrap();
    let tables = [
        "oidc_issuers",
        "oidc_repositories",
        "oidc_trust",
        "access_integrity",
    ];
    let old: String = tables
        .iter()
        .map(|t| row_sql(&w.store, t, "1 = 1"))
        .collect::<Vec<_>>()
        .join(" ");
    let old_mac: String = w.store.with_conn_raw(|c| {
        c.query_row(
            "SELECT quote(mac) FROM identities WHERE name = 'idle'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    });
    // Newer data: another policy and a changed runner.
    w.store.plant(|d| {
        d.trust.get_mut(&id(A)).unwrap().git_ref = RefCondition::Exact("refs/heads/dev".to_owned());
    });
    w.store.revoke_identity(&idle).unwrap();
    let w = at_rest(
        w,
        &format!(
            "DELETE FROM oidc_trust; DELETE FROM oidc_repositories; DELETE FROM oidc_issuers; \
             {old} UPDATE identities SET mac = {old_mac} WHERE name = 'idle'"
        ),
    );
    let r = report(&w.store);
    assert!(!r.is_ok());
    assert_eq!(r.oidc_proof, OidcProof::Unproven);
    assert!(r.oidc_rows.iter().all(|x| x.state == OidcRowState::InDoubt));
    assert!(refused(&accept(&w.store)));
    assert!(is_failed(&w.store));
}

/// Medium: the MAC columns of two policies swapped; the operator removes only one of them; the
/// attacker deletes the other and puts the genuine first one back.
#[test]
fn swapped_mac_columns_then_one_removal_then_the_genuine_row_put_back() {
    let w = world();
    w.store.plant(|d| {
        let p = t::policy(B, id(ISSUER), "74", id(JOB), ref_of(B));
        d.trust.insert(id(B), p);
    });
    let genuine_a = row_sql(&w.store, "oidc_trust", &format!("id = {}", hexid(A)));
    let (ma, mb): (String, String) = w.store.with_conn_raw(|c| {
        let mac = |seed: u8| -> String {
            c.query_row(
                &format!(
                    "SELECT quote(mac) FROM oidc_trust WHERE id = {}",
                    hexid(seed)
                ),
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        (mac(A), mac(B))
    });
    let w = at_rest(
        w,
        &format!(
            "UPDATE oidc_trust SET mac = {mb} WHERE id = {}; UPDATE oidc_trust SET mac = {ma} WHERE id = {}",
            hexid(A),
            hexid(B)
        ),
    );
    let r = report(&w.store);
    // The multiset of the stored MACs is the one of the set MAC.
    assert_eq!(r.oidc_proof, OidcProof::StoredSet);
    assert_eq!(state_of(&w.store, A), Some(OidcRowState::Failed));
    assert_eq!(state_of(&w.store, B), Some(OidcRowState::Failed));
    let what = OidcRemoval::Rows(vec![
        r.oidc_rows
            .iter()
            .find(|x| *x.key == id(A).to_string())
            .unwrap()
            .safe_id
            .parse()
            .unwrap(),
    ]);
    let p = plan(&w.store, &what);
    w.store.remove_oidc_rows(&what, &p).unwrap();
    live(
        &w,
        &format!("DELETE FROM oidc_trust WHERE id = {}", hexid(B)),
    );
    live(&w, &genuine_a);
    assert_eq!(state_of(&w.store, A), Some(OidcRowState::Changed));
    assert!(refused(&accept(&w.store)));
    assert!(is_failed(&w.store));
}

/// Medium: a restart, a seal or an injected failure.
#[test]
fn after_a_restart_or_a_seal_the_rest_is_in_doubt_and_never_accepted() {
    for start in STARTS {
        // A restart.
        let s = scene(start);
        remove(&s, &[A]);
        let before = report(&s.w.store);
        assert_eq!(before.oidc_proof, OidcProof::Reference, "{start:?}");
        let path = s.w.path.clone();
        let dir_alive = s.w.dir;
        drop(s.w.store);
        let again = open(&path);
        let r = report(&again);
        assert_eq!(r.oidc_proof, OidcProof::Unproven, "{start:?}");
        assert!(r.oidc_rows.iter().all(|x| x.state != OidcRowState::Current));
        assert!(is_failed(&again));
        assert!(refused(&accept(&again)), "{start:?}");
        // The row that was removed, put back alone, proves nothing either.
        again.with_conn_raw(|c| c.execute_batch(&s.old_a).unwrap());
        let r = report(&again);
        assert!(
            r.oidc_rows.iter().all(|x| x.state != OidcRowState::Current),
            "{start:?}"
        );
        assert!(refused(&accept(&again)), "{start:?}");
        assert!(is_failed(&again));
        // The way out: remove all rows in doubt, then accept the rest.
        let p = plan(&again, &OidcRemoval::AllInDoubt);
        again
            .remove_oidc_rows(&OidcRemoval::AllInDoubt, &p)
            .unwrap();
        assert!(is_failed(&again));
        accept(&again).unwrap();
        assert!(report(&again).is_ok());
        drop(dir_alive);

        // A seal and an unseal.
        let s = scene(start);
        remove(&s, &[A]);
        s.w.store.seal();
        s.w.store.unseal(&pass()).unwrap();
        assert!(is_failed(&s.w.store), "{start:?}");
        let r = report(&s.w.store);
        assert_eq!(r.oidc_proof, OidcProof::Unproven, "{start:?}");
        assert!(r.oidc_rows.iter().all(|x| x.state != OidcRowState::Current));
        assert!(refused(&accept(&s.w.store)), "{start:?}");
    }
}

#[test]
fn a_failure_in_the_middle_of_a_removal_changes_nothing() {
    for start in STARTS {
        let s = scene(start);
        let what = OidcRemoval::Rows(ids_of(&s.w.store, &[A]));
        let p = plan(&s.w.store, &what);
        let tables = |store: &Store| -> Vec<String> {
            ["oidc_issuers", "oidc_repositories", "oidc_trust"]
                .iter()
                .flat_map(|t| {
                    let mut rows = rows_sql(store, t, "1 = 1");
                    rows.sort();
                    rows
                })
                .collect()
        };
        let (rows_before, integrity_before, report_before) = (
            tables(&s.w.store),
            integrity_row(&s.w.store),
            report(&s.w.store).oidc_proof,
        );
        // The audit entry cannot be written: the transaction is rolled back.
        live(
            &s.w,
            "CREATE TRIGGER boom BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'boom'); END",
        );
        let err = s.w.store.remove_oidc_rows(&what, &p);
        assert!(err.is_err(), "{start:?}");
        assert_eq!(tables(&s.w.store), rows_before, "{start:?}");
        assert_eq!(integrity_row(&s.w.store), integrity_before, "{start:?}");
        assert_eq!(report(&s.w.store).oidc_proof, report_before, "{start:?}");
        assert!(is_failed(&s.w.store));
        // Nothing was set: the same plan still goes through, with the same proof.
        live(&s.w, "DROP TRIGGER boom");
        assert_eq!(plan(&s.w.store, &what), p, "{start:?}");
        s.w.store.remove_oidc_rows(&what, &p).unwrap();
        assert_eq!(report(&s.w.store).oidc_proof, OidcProof::Reference);
        assert!(is_failed(&s.w.store));
    }
}

// ---- accept after removals, under each proof ----

#[test]
fn removing_rows_and_then_accepting_the_rest_works_under_each_proof() {
    for start in STARTS {
        for removals in [vec![vec![A]], vec![vec![A], vec![C]]] {
            let s = scene(start);
            // The failed row of the stored start goes with the first removal.
            let mut gone = if start == Start::Stored {
                vec![D]
            } else {
                vec![]
            };
            for step in &removals {
                remove(&s, step);
                gone.extend(step);
            }
            let r = report(&s.w.store);
            assert_eq!(r.oidc_proof, OidcProof::Reference, "{start:?}");
            let kept: Vec<u8> = [A, B, C, D, E]
                .into_iter()
                .filter(|x| !gone.contains(x))
                .collect();
            let generation = accept(&s.w.store).unwrap();
            assert!(generation > 0);
            assert!(matches!(
                s.w.store.access_status(),
                AccessStatus::Verified { .. }
            ));
            let mut expected: Vec<String> = kept
                .iter()
                .map(|x| if *x == B { "refs/heads/b2" } else { ref_of(*x) }.to_owned())
                .collect();
            expected.sort();
            assert_eq!(
                refs_in_memory(&s.w.store),
                expected,
                "{start:?} {removals:?}"
            );
            // The same set after a restart.
            let path = s.w.path.clone();
            let _dir = s.w.dir;
            drop(s.w.store);
            let again = open(&path);
            assert!(report(&again).is_ok(), "{start:?}");
            assert_eq!(refs_in_memory(&again), expected, "{start:?}");
        }
    }
}

// ---- a backup between the removal and accept ----

#[test]
fn a_backup_taken_between_a_removal_and_accept_is_not_trusted_when_restored() {
    for start in STARTS {
        let s = scene(start);
        remove(&s, &[A]);
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let out = tempfile::tempdir_in(base).unwrap();
        std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        // Unsealed, the server refuses to back up data that failed its check.
        assert!(matches!(
            s.w.store.backup_into(out.path(), false),
            Err(crate::StoreError::BackupAccessUnverified)
        ));
        // Sealed, it copies the file as it is.
        s.w.store.seal();
        let (file, _) = s.w.store.backup_into(out.path(), false).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("restored.db");
        crate::restore::restore(&mut std::fs::File::open(file).unwrap(), &db).unwrap();
        let restored = open(&db);
        assert!(is_failed(&restored), "{start:?}");
        let r = report(&restored);
        assert_ne!(r.oidc_rows.len(), 0);
        assert!(
            r.oidc_rows.iter().all(|x| x.state != OidcRowState::Current),
            "{start:?}"
        );
        assert!(refused(&accept(&restored)), "{start:?}");
        assert!(is_failed(&restored));
    }
}

// ---- the High finding, end to end ----

pub(super) fn state_sql(store: &Store) -> String {
    let mut out = String::from("PRAGMA foreign_keys = OFF; ");
    for table in [
        "enrollment_tokens",
        "certificates",
        "access_rules",
        "protected_environments",
        "variable_lifecycle",
        "oidc_trust",
        "oidc_repositories",
        "oidc_issuers",
        "identities",
        "certificate_authorities",
        "access_integrity",
    ] {
        let _ = write!(out, "DELETE FROM {table}; ");
    }
    for table in [
        "certificate_authorities",
        "identities",
        "oidc_issuers",
        "oidc_repositories",
        "oidc_trust",
        "access_rules",
        "protected_environments",
        "certificates",
        "enrollment_tokens",
        "variable_lifecycle",
        "access_integrity",
    ] {
        for row in rows_sql(store, table, "1 = 1") {
            out.push_str(&row);
            out.push(' ');
        }
    }
    out.push_str("PRAGMA foreign_keys = ON;");
    out
}

fn peer() -> std::net::SocketAddr {
    "127.0.0.1:4000".parse().unwrap()
}

#[test]
fn an_old_copy_written_back_under_a_running_server_gives_nothing_until_accept() {
    let w = world();
    add_other_data(&w.store);
    let machine = IdentityName::new("machine-1").unwrap();
    w.store
        .create_identity(&machine, IdentityKind::Runner)
        .unwrap();
    w.store
        .put_enrollment_token(
            &machine,
            [8; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    let new = NewCertificate {
        serial: [8; 16],
        ca_id: 1,
        issued_at: T0,
        not_after: T0 + 86_400,
    };
    let info = w
        .store
        .complete_enrollment([8; 10], &new, T0, peer())
        .unwrap();
    let cert = PresentedCertificate {
        identity: info.id,
        kind: info.kind,
        serial: [8; 16],
        not_after: new.not_after,
        issuer_fingerprint: ca_certificate_fingerprint(&[0x30, 0x03, 1]),
    };
    let rule = Rule::Repository(Pattern::Exact(
        seraf_core::RepositorySlug::new("api").unwrap(),
    ));
    w.store.add_rule(&machine, &rule).unwrap();
    w.store.plant(|d| {
        let p = t::policy(B, id(ISSUER), "74", id(JOB), ref_of(B));
        d.trust.insert(id(B), p);
    });
    assert!(w.store.authenticate(&cert, T0 + 10, peer()).is_ok());

    // A complete, valid copy of the database.
    let old_copy = state_sql(&w.store);

    // Later: the machine is revoked, the rule is deleted, a policy is changed.
    w.store.revoke_identity(&machine).unwrap();
    assert!(w.store.remove_rule(&machine, &rule).unwrap());
    w.store.plant(|d| {
        d.trust.get_mut(&id(A)).unwrap().git_ref =
            RefCondition::Exact("refs/heads/release".to_owned());
    });
    assert!(matches!(
        w.store.authenticate(&cert, T0 + 20, peer()),
        Err(AccessError::Unauthenticated(_))
    ));
    assert_eq!(w.store.list_rules(Some(&machine)).unwrap().len(), 0);

    // The complete old copy is written back under the running server, which notices.
    live(&w, &old_copy);
    let probe = IdentityName::new("probe").unwrap();
    assert!(matches!(
        w.store.create_identity(&probe, IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(is_failed(&w.store));
    // Nothing is given by the old data: not the revoked machine, not the old rule.
    assert!(matches!(
        w.store.authenticate(&cert, T0 + 30, peer()),
        Err(AccessError::AccessIntegrity)
    ));

    // The review names what differs, and the changed policy is not current.
    let AccessStatus::Failed(failed) = w.store.access_status() else {
        panic!("not failed");
    };
    let differences = failed.differences_from_memory.unwrap().join("\n");
    assert!(differences.contains("identities"), "{differences}");
    assert!(differences.contains("access_rules"), "{differences}");
    let r = report(&w.store);
    assert_eq!(r.oidc_proof, OidcProof::VerifiedCopy);
    assert_eq!(state_of(&w.store, A), Some(OidcRowState::Changed));
    assert_eq!(state_of(&w.store, B), Some(OidcRowState::Current));
    assert!(refused(&accept(&w.store)));

    // One job-token row is removed: nothing is signed, the state stays failed.
    let integrity_before = integrity_row(&w.store);
    remove_named(&w.store, &[A]);
    assert_eq!(integrity_row(&w.store), integrity_before);
    assert!(matches!(
        w.store.authenticate(&cert, T0 + 40, peer()),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(w.store.access_status(), AccessStatus::Failed(_)));
    assert_eq!(report(&w.store).oidc_proof, OidcProof::Reference);

    // `accept` is the operator's review of the whole old copy: it takes the old data of tables
    // 1 to 7 as it is in the database (the revoked machine is active again, the deleted rule is
    // back) and the one policy that the server still holds. The removed policy stays removed.
    // The review lists these differences before; accepting them is the operator's decision.
    accept(&w.store).unwrap();
    assert!(matches!(
        w.store.access_status(),
        AccessStatus::Verified { .. }
    ));
    assert!(w.store.authenticate(&cert, T0 + 50, peer()).is_ok());
    assert_eq!(w.store.list_rules(Some(&machine)).unwrap().len(), 1);
    assert_eq!(refs_in_memory(&w.store), vec!["refs/heads/b".to_owned()]);
}

// ---- the reference is tied to the generation it was proven at ----

#[test]
fn a_reference_does_not_count_when_the_database_is_at_another_generation() {
    for start in STARTS {
        let s = scene(start);
        remove(&s, &[A]);
        assert_eq!(report(&s.w.store).oidc_proof, OidcProof::Reference);
        live(
            &s.w,
            "UPDATE access_integrity SET generation = generation + 1",
        );
        let r = report(&s.w.store);
        assert_eq!(r.oidc_proof, OidcProof::Unproven, "{start:?}");
        assert!(
            r.oidc_rows.iter().all(|x| x.state != OidcRowState::Current),
            "{start:?}"
        );
        assert!(refused(&accept(&s.w.store)), "{start:?}");
        // Nothing is removed on a plan that does not hold any more, and all rows in doubt can
        // go.
        let p = plan(&s.w.store, &OidcRemoval::AllInDoubt);
        s.w.store
            .remove_oidc_rows(&OidcRemoval::AllInDoubt, &p)
            .unwrap();
        assert!(is_failed(&s.w.store));
    }
}

/// The copy the server verified comes before the stored set: a complete old state written back
/// has a stored set that matches, and must still not be taken as current.
#[test]
fn a_complete_old_state_is_not_current_while_the_server_holds_a_verified_copy() {
    let w = world();
    let old = state_sql(&w.store);
    w.store.plant(|d| {
        d.trust.get_mut(&id(A)).unwrap().git_ref =
            RefCondition::Exact("refs/heads/release".to_owned());
    });
    live(&w, &old);
    let r = report(&w.store);
    assert!(
        r.set_mac_ok && r.failed_rows.is_empty(),
        "a whole old state"
    );
    assert!(!r.is_ok());
    assert_eq!(r.oidc_proof, OidcProof::VerifiedCopy);
    assert_eq!(state_of(&w.store, A), Some(OidcRowState::Changed));
    // The next step is not `accept`, which would refuse these rows.
    assert!(next_step_is_not_accept(&r.advice()), "{}", r.advice());
    assert!(refused(&accept(&w.store)));
}

// ---- after a removal, only the reference counts ----

/// The three rows of [`world`] with their genuine MACs, parents first.
fn genuine_rows(store: &Store) -> String {
    ["oidc_issuers", "oidc_repositories", "oidc_trust"]
        .iter()
        .flat_map(|table| rows_sql(store, table, "1 = 1"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn remove_issuer(store: &Store) {
    let what = OidcRemoval::Rows(vec![row_id(&report(store), Table::OidcIssuers)]);
    let p = plan(store, &what);
    store.remove_oidc_rows(&what, &p).unwrap();
}

/// The issuer is removed and takes everything along. The copy verified before still has the
/// rows, but must not make them current when they are put back.
#[test]
fn all_rows_removed_and_put_back_are_not_current() {
    let w = world();
    let rows = genuine_rows(&w.store);
    fail(&w);
    remove_issuer(&w.store);
    assert_eq!(report(&w.store).oidc_proof, OidcProof::NoRows);

    live(&w, &rows);
    let r = report(&w.store);
    assert_eq!(r.oidc_rows.len(), 3);
    assert!(
        r.oidc_rows.iter().all(|x| x.state == OidcRowState::Changed),
        "{:?}",
        r.oidc_rows
    );
    assert!(refused(&accept(&w.store)));

    // Removed again, the rest can be accepted.
    remove_issuer(&w.store);
    accept(&w.store).unwrap();
    assert_eq!(refs_in_memory(&w.store), Vec::<String>::new());
}

/// A removal while the generation was changed proves nothing, now and later: not the copy
/// verified before, and not the rows proven at the earlier generation.
#[test]
fn a_removal_at_another_generation_leaves_everything_in_doubt() {
    for start in STARTS {
        let s = scene(start);
        remove(&s, &[A]);
        live(
            &s.w,
            "UPDATE access_integrity SET generation = generation + 1",
        );
        remove_named(&s.w.store, &[C]);
        live(&s.w, &s.old_a);
        for back in [0, 1] {
            live(
                &s.w,
                &format!("UPDATE access_integrity SET generation = generation - {back}"),
            );
            let r = report(&s.w.store);
            assert_eq!(r.oidc_proof, OidcProof::Unproven, "{start:?}, {back}");
            for seed in [A, B, E] {
                assert_eq!(
                    state_of(&s.w.store, seed),
                    Some(OidcRowState::InDoubt),
                    "{start:?}, {back}"
                );
            }
            assert!(refused(&accept(&s.w.store)), "{start:?}, {back}");
        }
    }
}

/// Everything in doubt was removed; a complete old state with a matching set MAC is put back.
#[test]
fn a_whole_state_put_back_after_removing_all_rows_in_doubt_proves_nothing() {
    let w = world();
    add_other_data(&w.store);
    let whole = state_sql(&w.store);
    let w = at_rest(w, "UPDATE access_integrity SET generation = generation + 5");
    assert_eq!(report(&w.store).oidc_proof, OidcProof::Unproven);
    let p = plan(&w.store, &OidcRemoval::AllInDoubt);
    w.store
        .remove_oidc_rows(&OidcRemoval::AllInDoubt, &p)
        .unwrap();
    live(&w, &whole);
    let r = report(&w.store);
    assert_eq!(r.oidc_proof, OidcProof::Unproven);
    assert!(
        r.oidc_rows.iter().all(|x| x.state == OidcRowState::InDoubt),
        "{:?}",
        r.oidc_rows
    );
    assert!(refused(&accept(&w.store)));
}

/// What was proven at a removal holds only with the other tables as they were then: with a
/// changed, failed or missing row in them, every job-token row is in doubt.
#[test]
fn a_change_in_another_table_after_the_removal_leaves_the_rows_in_doubt() {
    for start in STARTS {
        for change in [
            // Content of a row that then fails its MAC.
            "UPDATE identities SET name = 'renamed' WHERE name = 'runner-1'",
            // The MAC column alone.
            "UPDATE access_rules SET mac = zeroblob(32)",
            // A genuine row is missing.
            "DELETE FROM protected_environments",
        ] {
            let s = scene(start);
            remove(&s, &[A]);
            assert_eq!(state_of(&s.w.store, E), Some(OidcRowState::Current));
            let before = s.w.store.with_conn_raw(rusqlite::Connection::total_changes);
            live(&s.w, change);
            assert!(
                s.w.store.with_conn_raw(rusqlite::Connection::total_changes) > before,
                "{change} changes nothing"
            );
            let (state, proof) = (state_of(&s.w.store, E), report(&s.w.store).oidc_proof);
            assert_eq!(proof, OidcProof::Unproven, "{start:?}, {change}");
            assert_eq!(state, Some(OidcRowState::InDoubt), "{start:?}, {change}");
            assert!(refused(&accept(&s.w.store)), "{start:?}, {change}");
        }
    }
}

/// The same with a newer row that has a genuine MAC: an identity of a later state, put into a
/// restored older one.
#[test]
fn a_newer_genuine_row_in_another_table_after_a_restore_leaves_the_rows_in_doubt() {
    let w = world();
    add_other_data(&w.store);
    w.store.plant(|d| {
        let p = t::policy(E, id(ISSUER), "74", id(JOB), ref_of(E));
        d.trust.insert(id(E), p);
    });
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let out = tempfile::tempdir_in(base).unwrap();
    std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (file, _) = w.store.backup_into(out.path(), false).unwrap();
    // After the backup, under the same key: one more identity.
    w.store
        .create_identity(&IdentityName::new("later").unwrap(), IdentityKind::Runner)
        .unwrap();
    let newer = row_sql(&w.store, "identities", "name = 'later'");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("restored.db");
    crate::restore::restore(&mut std::fs::File::open(file).unwrap(), &path).unwrap();
    let store = open(&path);
    let restored = World { dir, path, store };
    remove_named(&restored.store, &[A]);
    assert_eq!(state_of(&restored.store, E), Some(OidcRowState::Current));
    live(&restored, &newer);
    assert!(
        report(&restored.store).failed_rows.is_empty(),
        "the newer row is genuine"
    );
    assert_eq!(state_of(&restored.store, E), Some(OidcRowState::InDoubt));
    assert!(refused(&accept(&restored.store)));
}

/// The known limit (ADR 0019): after a restart the server remembers nothing, so undoing the
/// removal in the file gives the old signed state back, and the check passes. The saved refusal
/// (ADR 0029) is what the server remembers, so this holds only without it: here it was deleted
/// while the server was stopped (see "What the file cannot prevent").
#[test]
fn after_a_restart_the_undone_removal_passes_the_check() {
    let w = world();
    let before = state_sql(&w.store);
    fail(&w);
    remove_issuer(&w.store);
    std::fs::remove_file(crate::access::refusal::path_for(&w.path)).unwrap();
    let w = at_rest(w, &before);
    assert!(!is_failed(&w.store));
    assert_eq!(refs_in_memory(&w.store), vec!["refs/heads/main".to_owned()]);
}

/// With the saved refusal that the detection wrote, the same undone removal is still refused
/// after a restart: one `accept` ends it.
#[test]
fn after_a_restart_the_undone_removal_is_still_refused_with_the_saved_refusal() {
    let w = world();
    let before = state_sql(&w.store);
    fail(&w);
    remove_issuer(&w.store);
    assert!(crate::access::refusal::path_for(&w.path).exists());
    let w = at_rest(w, &before);
    assert!(is_failed(&w.store));
}

/// The server holds its verified copy, so one policy that cannot be read can be removed and the
/// rest accepted.
#[test]
fn removing_an_unreadable_row_leaves_the_others_current() {
    let s = scene(Start::Verified);
    live(
        &s.w,
        &format!(
            "PRAGMA ignore_check_constraints = ON; \
             UPDATE oidc_trust SET ref_kind = 99 WHERE id = {}; \
             PRAGMA ignore_check_constraints = OFF;",
            hexid(A)
        ),
    );
    assert_eq!(state_of(&s.w.store, A), Some(OidcRowState::Failed));
    assert_eq!(state_of(&s.w.store, E), Some(OidcRowState::Current));
    remove_named(&s.w.store, &[A]);
    assert_eq!(state_of(&s.w.store, E), Some(OidcRowState::Current));
    accept(&s.w.store).unwrap();
    assert_eq!(refs_in_memory(&s.w.store).len(), 4);
}

/// A mapping is deleted through its primary key when its external id is text, and by its bytes
/// when it is not valid UTF-8; in both cases exactly that mapping goes and no other.
#[test]
fn a_mapping_is_removed_by_its_text_or_by_its_bytes_and_only_that_one() {
    let s = scene(Start::Verified);
    let mappings = |store: &Store| -> Vec<String> {
        report(store)
            .oidc_rows
            .iter()
            .filter(|r| r.table == Table::OidcRepositories)
            .map(|r| r.safe_id.to_string())
            .collect()
    };
    let before = mappings(&s.w.store);
    assert_eq!(before.len(), 1);
    // The second one is not valid UTF-8: it cannot be read as a row, only removed.
    live(
        &s.w,
        "INSERT INTO oidc_repositories (issuer_id, external_id, owner_id, repository, created_at, mac) \
         SELECT issuer_id, 'plain', owner_id, repository, created_at, mac FROM oidc_repositories; \
         INSERT INTO oidc_repositories (issuer_id, external_id, owner_id, repository, created_at, mac) \
         SELECT issuer_id, CAST(x'66ff67' AS TEXT), owner_id, repository, created_at, mac \
         FROM oidc_repositories WHERE external_id = '74';",
    );
    let after = mappings(&s.w.store);
    assert_eq!(after.len(), 3);
    let added: Vec<String> = after
        .iter()
        .filter(|id| !before.contains(id))
        .cloned()
        .collect();
    assert_eq!(added.len(), 2);
    for added_id in &added {
        let what = OidcRemoval::Rows(vec![added_id.parse().unwrap()]);
        let p = plan(&s.w.store, &what);
        assert_eq!(p.rows.len(), 1, "only the named mapping is in the plan");
        let done = s.w.store.remove_oidc_rows(&what, &p).unwrap();
        assert_eq!(done.removed, 1);
        assert!(!mappings(&s.w.store).contains(added_id));
    }
    // The genuine mapping and its policies are still there.
    assert_eq!(mappings(&s.w.store), before);
    let policies = report(&s.w.store)
        .oidc_rows
        .iter()
        .filter(|r| r.table == Table::OidcTrust)
        .count();
    assert_eq!(policies, 5);
}

/// The statements that delete a mapping by its text, or by bytes that are not valid text, search
/// the primary key; a policy and an issuer are found by their key.
#[test]
fn deleting_a_row_searches_the_primary_key() {
    let w = world();
    let plans = |row: &rows::RawRow| -> String {
        let (sql, params) = rows::delete_statement(row);
        w.store.with_conn_raw(|c| {
            let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            stmt.query_map(rusqlite::params_from_iter(params), |r| {
                r.get::<_, String>(3)
            })
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
            .join(" | ")
        })
    };
    let hash = OidcRowId::from_hash(Table::OidcRepositories, &[7; 32]);
    let mapping = |external: rows::Stored| rows::RawRow {
        id: hash,
        first: rows::Stored::Blob(vec![0; 16]),
        issuer: None,
        external: Some(external),
    };
    for external in [
        rows::Stored::Text(b"74".to_vec()),
        rows::Stored::Text(b"f\xffg".to_vec()),
        rows::Stored::Blob(b"74".to_vec()),
    ] {
        let plan = plans(&mapping(external));
        assert!(
            plan.contains("SEARCH") && plan.contains("issuer_id=? AND external_id=?"),
            "{plan}"
        );
    }
    let policy = rows::RawRow {
        id: OidcRowId::from_hash(Table::OidcTrust, &[7; 32]),
        first: rows::Stored::Blob(vec![0; 16]),
        issuer: Some(rows::Stored::Blob(vec![0; 16])),
        external: Some(rows::Stored::Text(b"74".to_vec())),
    };
    let plan = plans(&policy);
    assert!(plan.contains("SEARCH") && !plan.contains("SCAN"), "{plan}");
}

/// The storage class a key column is stored in, as `typeof` says.
const GENUINE_KEY_COUNT: &str = "SELECT count(*) FROM oidc_repositories \
     WHERE typeof(external_id) = 'text' AND typeof(issuer_id) = 'blob'";

/// Plants rows the way someone who can write the file would: the check that every column has the
/// type of its table is taken off, the rows are written, and the table's text is put back, so
/// that the store still opens.
fn plant(w: World, sql: &str) -> World {
    drop(w.store);
    let schema = |path: &std::path::Path| schema_text(&rusqlite::Connection::open(path).unwrap());
    let before = schema(&w.path);
    edit(&w.path, &strictness(false));
    assert_ne!(schema(&w.path), before, "the tables were not changed");
    edit(
        &w.path,
        &format!("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; {sql}"),
    );
    edit(&w.path, &strictness(true));
    assert_eq!(schema(&w.path), before, "the schema text was not put back");
    let store = open(&w.path);
    World { store, ..w }
}

/// The same as [`plant`], through the connection of a server that holds its verified copy: the
/// change is one that was made behind its back. The connection's defensive mode is switched off
/// for it, so that the schema text can be changed.
fn plant_live(w: &World, sql: &str) {
    use rusqlite::config::DbConfig;
    let reload = |c: &rusqlite::Connection, on: bool| {
        c.execute_batch(&strictness(on)).unwrap();
        let version: i64 = c
            .query_row("PRAGMA schema_version", [], |r| r.get(0))
            .unwrap();
        c.execute_batch(&format!(
            "PRAGMA writable_schema = ON; PRAGMA schema_version = {}; PRAGMA writable_schema = OFF;",
            version + 1
        ))
        .unwrap();
    };
    w.store.with_conn_raw(|c| {
        c.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, false)
            .unwrap();
        let before = schema_text(c);
        reload(c, false);
        c.execute_batch(&format!(
            "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; {sql} \
             PRAGMA ignore_check_constraints = OFF; PRAGMA foreign_keys = ON;"
        ))
        .unwrap();
        reload(c, true);
        assert_eq!(schema_text(c), before, "the schema text was not put back");
        c.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
            .unwrap();
    });
}

fn schema_text(c: &rusqlite::Connection) -> Vec<String> {
    let mut stmt = c
        .prepare("SELECT sql FROM sqlite_schema ORDER BY name")
        .unwrap();
    stmt.query_map([], |r| r.get::<_, Option<String>>(0))
        .unwrap()
        .map(|r| r.unwrap().unwrap_or_default())
        .collect()
}

/// The statements that take the check that every column has the type of its table off the
/// three tables (`on` false), or put it back (`on` true): only the end of each table's text
/// changes.
fn strictness(on: bool) -> String {
    let tables = [
        ("oidc_issuers", ") STRICT", ")"),
        (
            "oidc_repositories",
            ") STRICT, WITHOUT ROWID",
            ") WITHOUT ROWID",
        ),
        ("oidc_trust", ") STRICT, WITHOUT ROWID", ") WITHOUT ROWID"),
    ];
    let mut batch = String::from("PRAGMA writable_schema = ON; ");
    for (name, strict, loose) in tables {
        let (from, to) = if on { (loose, strict) } else { (strict, loose) };
        write!(
            batch,
            "UPDATE sqlite_schema SET sql = substr(sql, 1, length(sql) - length('{from}')) || '{to}' \
             WHERE name = '{name}' AND substr(sql, -length('{from}')) = '{from}'; "
        )
        .unwrap();
    }
    batch
}

fn count(store: &Store, sql: &str) -> i64 {
    store.with_conn_raw(|c| c.query_row(sql, [], |r| r.get(0)).unwrap())
}

/// The detail of the last removal in the audit log.
fn last_removal_entry(store: &Store) -> String {
    store.with_conn_raw(|c| {
        c.query_row(
            "SELECT detail FROM audit_log WHERE action = 'access.oidc_remove' \
             ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap()
    })
}

fn safe_ids(store: &Store, table: Table) -> Vec<String> {
    let mut ids: Vec<String> = report(store)
        .oidc_rows
        .iter()
        .filter(|r| r.table == table)
        .map(|r| r.safe_id.to_string())
        .collect();
    ids.sort();
    ids
}

/// A mapping whose external id is the same bytes as a genuine mapping's, stored as a blob, and a
/// policy whose id is the same bytes as a genuine policy's, stored as text: naming the planted
/// row removes that row, and the genuine one stays.
#[test]
fn naming_a_planted_row_removes_that_row_and_never_the_genuine_one() {
    for planted_kind in ["mapping", "policy", "issuer"] {
        let s = scene(Start::Stored);
        let tables = |t: Table| safe_ids(&s.w.store, t);
        let (table, genuine) = match planted_kind {
            "mapping" => (Table::OidcRepositories, tables(Table::OidcRepositories)),
            "policy" => (Table::OidcTrust, tables(Table::OidcTrust)),
            _ => (Table::OidcIssuers, tables(Table::OidcIssuers)),
        };
        let (policies, mappings, issuers) = (
            tables(Table::OidcTrust),
            tables(Table::OidcRepositories),
            tables(Table::OidcIssuers),
        );
        let sql = match planted_kind {
            "mapping" => "INSERT INTO oidc_repositories SELECT issuer_id, \
                 CAST(external_id AS BLOB), owner_id, repository, created_at, seen_name, \
                 seen_at, mac FROM oidc_repositories;"
                .to_owned(),
            "policy" => format!(
                "CREATE TEMP TABLE p AS SELECT * FROM oidc_trust WHERE id = {}; \
                 UPDATE p SET id = CAST(id AS TEXT); INSERT INTO oidc_trust SELECT * FROM p;",
                hexid(A)
            ),
            _ => "CREATE TEMP TABLE i AS SELECT * FROM oidc_issuers; \
                 UPDATE i SET id = CAST(id AS TEXT), name = name || 'x', url = url || 'x'; \
                 INSERT INTO oidc_issuers SELECT * FROM i;"
                .to_owned(),
        };
        let w = plant(s.w, &sql);
        let now = safe_ids(&w.store, table);
        let added: Vec<&String> = now.iter().filter(|id| !genuine.contains(id)).collect();
        assert_eq!(added.len(), 1, "{planted_kind}: {now:?}");
        let what = OidcRemoval::Rows(vec![added[0].parse().unwrap()]);
        let p = plan(&w.store, &what);
        assert_eq!(
            p.rows.len(),
            1,
            "{planted_kind}: only the planted row is in the plan: {:?}",
            p.rows
        );
        w.store.remove_oidc_rows(&what, &p).unwrap();
        // The genuine rows are all still there, and the planted one is gone.
        assert_eq!(
            safe_ids(&w.store, Table::OidcTrust),
            policies,
            "{planted_kind}"
        );
        assert_eq!(
            safe_ids(&w.store, Table::OidcRepositories),
            mappings,
            "{planted_kind}"
        );
        assert_eq!(
            safe_ids(&w.store, Table::OidcIssuers),
            issuers,
            "{planted_kind}"
        );
        assert_eq!(
            count(&w.store, GENUINE_KEY_COUNT),
            1,
            "{planted_kind}: the genuine mapping"
        );
        assert_eq!(
            count(
                &w.store,
                "SELECT count(*) FROM oidc_repositories WHERE typeof(external_id) <> 'text'"
            ),
            0
        );
        assert_eq!(
            count(
                &w.store,
                "SELECT count(*) FROM oidc_trust WHERE typeof(id) <> 'blob'"
            ),
            0
        );
        assert_eq!(
            count(
                &w.store,
                "SELECT count(*) FROM oidc_issuers WHERE typeof(id) <> 'blob'"
            ),
            0
        );
        // The audit entry names the planted row, and no genuine one.
        let entry = last_removal_entry(&w.store);
        assert!(entry.contains(added[0].as_str()), "{planted_kind}: {entry}");
        for genuine_id in &genuine {
            assert!(
                !entry.contains(genuine_id.as_str()),
                "{planted_kind}: {entry}"
            );
        }
        assert!(entry.contains("removed 1 OIDC row(s)"), "{entry}");
        assert!(is_failed(&w.store));
    }
}

/// A planted issuer, stored as text: it has a mapping and a policy that name it as text.
const PLANTED_ISSUER: &str = "CREATE TEMP TABLE i AS SELECT * FROM oidc_issuers; \
     UPDATE i SET id = CAST(id AS TEXT), name = name || 'x', url = url || 'x'; \
     INSERT INTO oidc_issuers SELECT * FROM i; \
     INSERT INTO oidc_repositories SELECT CAST(issuer_id AS TEXT), external_id, owner_id, \
       repository, created_at, seen_name, seen_at, mac FROM oidc_repositories \
       WHERE typeof(issuer_id) = 'blob' AND typeof(external_id) = 'text'; ";

/// A planted mapping of the genuine issuer with the external id stored as a blob.
const PLANTED_BLOB_MAPPING: &str = "INSERT INTO oidc_repositories SELECT issuer_id, \
     CAST(external_id AS BLOB), owner_id, repository, created_at, seen_name, seen_at, mac \
     FROM oidc_repositories WHERE typeof(issuer_id) = 'blob' AND typeof(external_id) = 'text'; ";

/// A row takes along only the rows that name it with the same type and the same bytes: an issuer
/// stored as text takes the mappings and policies that name it as text, and a mapping whose
/// external id is a blob takes the policies that name it as a blob. Rows with the same bytes in
/// the other type are not its children, and the genuine rows are not touched by the planted ones.
#[test]
fn a_row_takes_along_only_the_rows_that_name_it_in_the_same_type() {
    let text_policy = |of: u8, issuer: &str, external: &str, n: u8| {
        format!(
            "CREATE TEMP TABLE p{n} AS SELECT * FROM oidc_trust WHERE id = {}; \
             UPDATE p{n} SET id = CAST(id AS TEXT){issuer}{external}; \
             INSERT INTO oidc_trust SELECT * FROM p{n}; ",
            hexid(of)
        )
    };
    // The policy that names the planted issuer and its mapping; the policy that names the
    // genuine issuer and the planted blob mapping.
    let names_planted = text_policy(A, ", issuer_id = CAST(issuer_id AS TEXT)", "", 1);
    let names_blob = text_policy(B, "", ", external_id = CAST(external_id AS BLOB)", 2);
    let all = format!("{PLANTED_ISSUER}{PLANTED_BLOB_MAPPING}{names_planted}{names_blob}");
    let remaining = |w: &World| {
        (
            count(&w.store, "SELECT count(*) FROM oidc_issuers"),
            count(&w.store, "SELECT count(*) FROM oidc_repositories"),
            count(&w.store, "SELECT count(*) FROM oidc_trust"),
        )
    };
    // (what is planted, which row is named, rows in the plan, rows left: issuers, mappings,
    // policies)
    let cases: [(&str, String, Table, bool, usize, (i64, i64, i64)); 4] = [
        (
            "the planted issuer",
            all.clone(),
            Table::OidcIssuers,
            true,
            3,
            (1, 2, 6),
        ),
        (
            "the mapping of the planted issuer",
            format!("{PLANTED_ISSUER}{names_planted}"),
            Table::OidcRepositories,
            true,
            2,
            (2, 1, 5),
        ),
        (
            "the mapping whose external id is a blob",
            format!("{PLANTED_BLOB_MAPPING}{names_blob}"),
            Table::OidcRepositories,
            true,
            2,
            (1, 1, 5),
        ),
        // The genuine issuer takes its mapping, the planted blob mapping and both their
        // policies, and not what names the planted issuer.
        (
            "the genuine issuer",
            all,
            Table::OidcIssuers,
            false,
            9,
            (1, 1, 1),
        ),
    ];
    for (what, sql, table, planted, in_plan, left) in cases {
        let s = scene(Start::Stored);
        let genuine = safe_ids(&s.w.store, table);
        let w = plant(s.w, &sql);
        let now = safe_ids(&w.store, table);
        let named: Vec<&String> = now
            .iter()
            .filter(|id| genuine.contains(id) != planted)
            .collect();
        // For the mapping of the planted issuer there is one planted issuer; the mapping that is
        // named is the one that is not genuine.
        assert_eq!(named.len(), 1, "{what}: {now:?} against {genuine:?}");
        let rows = OidcRemoval::Rows(vec![named[0].parse().unwrap()]);
        let p = plan(&w.store, &rows);
        assert_eq!(p.rows.len(), in_plan, "{what}: {:?}", p.rows);
        w.store.remove_oidc_rows(&rows, &p).unwrap();
        assert_eq!(remaining(&w), left, "{what}");
    }
}

/// The mapping and the issuer of a row are the ones that hold its key in the same type: a
/// policy that names the planted issuer and mapping has those as parents, and never the genuine
/// ones with the same bytes; and a genuine policy has only the genuine ones.
#[test]
fn the_parents_of_a_row_are_found_by_key_and_type() {
    let s = scene(Start::Stored);
    let before = |t: Table| safe_ids(&s.w.store, t);
    let (policies, mappings, issuers) = (
        before(Table::OidcTrust),
        before(Table::OidcRepositories),
        before(Table::OidcIssuers),
    );
    let planted_policy = format!(
        "CREATE TEMP TABLE p AS SELECT * FROM oidc_trust WHERE id = {}; \
         UPDATE p SET id = CAST(id AS TEXT), issuer_id = CAST(issuer_id AS TEXT); \
         INSERT INTO oidc_trust SELECT * FROM p; ",
        hexid(A)
    );
    let w = plant(s.w, &format!("{PLANTED_ISSUER}{planted_policy}"));
    let fresh = |t: Table, old: &Vec<String>| -> OidcRowId {
        let now = safe_ids(&w.store, t);
        let new: Vec<&String> = now.iter().filter(|id| !old.contains(id)).collect();
        assert_eq!(new.len(), 1);
        new[0].parse().unwrap()
    };
    let (policy, mapping, issuer) = (
        fresh(Table::OidcTrust, &policies),
        fresh(Table::OidcRepositories, &mappings),
        fresh(Table::OidcIssuers, &issuers),
    );
    assert_eq!(
        w.store.oidc_row_parents(&[policy]).unwrap(),
        vec![issuer, mapping]
    );
    // A genuine policy: the genuine mapping and issuer; the mapping of the planted issuer: it.
    let genuine = |ids: &Vec<String>| -> OidcRowId { ids[0].parse().unwrap() };
    let parents = w.store.oidc_row_parents(&[genuine(&policies)]).unwrap();
    assert_eq!(parents, vec![genuine(&issuers), genuine(&mappings)]);
    assert_eq!(w.store.oidc_row_parents(&[mapping]).unwrap(), vec![issuer]);
    assert_eq!(w.store.oidc_row_parents(&[issuer]).unwrap().len(), 0);
    // Each once, issuers first.
    let both = w.store.oidc_row_parents(&[policy, mapping]).unwrap();
    assert_eq!(both, vec![issuer, mapping]);
}

/// A row whose id is NULL is named and removed like any other, alone and with everything in
/// doubt.
#[test]
fn a_row_with_a_null_id_is_removed_by_name_and_with_all_rows_in_doubt() {
    const NULL_ISSUER: &str = "CREATE TEMP TABLE i AS SELECT * FROM oidc_issuers; \
         UPDATE i SET id = NULL, name = name || 'x', url = url || 'x'; \
         INSERT INTO oidc_issuers SELECT * FROM i; ";
    let s = scene(Start::Stored);
    let genuine = safe_ids(&s.w.store, Table::OidcIssuers);
    let w = plant(s.w, NULL_ISSUER);
    let planted: Vec<String> = safe_ids(&w.store, Table::OidcIssuers)
        .into_iter()
        .filter(|id| !genuine.contains(id))
        .collect();
    assert_eq!(planted.len(), 1);
    let what = OidcRemoval::Rows(vec![planted[0].parse().unwrap()]);
    let p = plan(&w.store, &what);
    assert_eq!(p.rows.len(), 1, "{:?}", p.rows);
    w.store.remove_oidc_rows(&what, &p).unwrap();
    assert_eq!(safe_ids(&w.store, Table::OidcIssuers), genuine);
    assert_eq!(
        count(
            &w.store,
            "SELECT count(*) FROM oidc_issuers WHERE id IS NULL"
        ),
        0
    );
    assert!(last_removal_entry(&w.store).contains(planted[0].as_str()));

    let w = world();
    let w = plant(
        w,
        &format!("{NULL_ISSUER}UPDATE access_integrity SET generation = generation + 5;"),
    );
    assert_eq!(report(&w.store).oidc_proof, OidcProof::Unproven);
    let p = plan(&w.store, &OidcRemoval::AllInDoubt);
    w.store
        .remove_oidc_rows(&OidcRemoval::AllInDoubt, &p)
        .unwrap();
    assert_eq!(count(&w.store, "SELECT count(*) FROM oidc_issuers"), 0);
}

/// The shown key of a row that is not text is `?`, which is also a valid external id. Removing
/// the damaged row must not make the genuine mapping with that key doubtful: the rest is still
/// accepted.
#[test]
fn removing_a_damaged_row_leaves_a_genuine_row_with_the_same_shown_key_current() {
    let w = world();
    w.store.plant(|d| {
        for external in ["?", "x"] {
            d.repositories.insert(
                (id(ISSUER), external.to_owned()),
                t::mapping(id(ISSUER), external),
            );
        }
    });
    // The server holds the rows it verified; one mapping is damaged behind its back.
    plant_live(
        &w,
        "UPDATE oidc_repositories SET external_id = CAST(external_id AS BLOB) \
         WHERE external_id = 'x'; ",
    );
    fail(&w);
    assert_eq!(report(&w.store).oidc_proof, OidcProof::VerifiedCopy);
    let mappings = |store: &Store| -> Vec<(String, OidcRowState)> {
        report(store)
            .oidc_rows
            .iter()
            .filter(|r| r.table == Table::OidcRepositories)
            .map(|r| (r.safe_id.to_string(), r.state))
            .collect()
    };
    let damaged: Vec<(String, OidcRowState)> = mappings(&w.store)
        .into_iter()
        .filter(|(_, state)| *state != OidcRowState::Current)
        .collect();
    assert_eq!(damaged.len(), 1, "{:?}", mappings(&w.store));
    let what = OidcRemoval::Rows(vec![damaged[0].0.parse().unwrap()]);
    let p = plan(&w.store, &what);
    w.store.remove_oidc_rows(&what, &p).unwrap();
    assert!(
        mappings(&w.store)
            .iter()
            .all(|(_, state)| *state == OidcRowState::Current),
        "{:?}",
        mappings(&w.store)
    );
    accept(&w.store).unwrap();
}

/// A key stored as a number is another key than the text of that number, and a mapping is found
/// by both of its columns in the type they have.
#[test]
fn a_key_of_any_storage_class_is_removed_as_itself_and_nothing_else() {
    let s = scene(Start::Stored);
    let genuine = safe_ids(&s.w.store, Table::OidcRepositories);
    let plant_sql = |issuer: &str, external: &str| {
        format!(
            "INSERT INTO oidc_repositories SELECT {issuer}, {external}, owner_id, repository, \
             created_at, seen_name, seen_at, mac FROM oidc_repositories \
             WHERE typeof(issuer_id) = 'blob' AND typeof(external_id) = 'text' \
             AND external_id = '74' AND length(issuer_id) = 16; "
        )
    };
    let variants = [
        // A number stays a number only in the issuer id, which has no text affinity: the
        // external id column turns a number into text, so there is none to plant there.
        ("74", "external_id"),
        ("74.5", "external_id"),
        ("x''", "external_id"),
        ("issuer_id", "CAST(external_id AS BLOB)"),
        ("CAST(issuer_id AS TEXT)", "external_id"),
        ("CAST(issuer_id AS TEXT)", "CAST(external_id AS BLOB)"),
    ];
    let sql: String = variants
        .iter()
        .map(|(issuer, external)| plant_sql(issuer, external))
        .collect();
    let w = plant(s.w, &sql);
    let planted: Vec<String> = safe_ids(&w.store, Table::OidcRepositories)
        .into_iter()
        .filter(|id| !genuine.contains(id))
        .collect();
    assert_eq!(planted.len(), variants.len());
    for id in &planted {
        let what = OidcRemoval::Rows(vec![id.parse().unwrap()]);
        let p = plan(&w.store, &what);
        assert_eq!(p.rows.len(), 1, "{:?}", p.rows);
        w.store.remove_oidc_rows(&what, &p).unwrap();
        assert!(last_removal_entry(&w.store).contains(id.as_str()));
        assert!(!safe_ids(&w.store, Table::OidcRepositories).contains(id));
    }
    assert_eq!(safe_ids(&w.store, Table::OidcRepositories), genuine);
    assert_eq!(count(&w.store, GENUINE_KEY_COUNT), 1);
    assert_eq!(count(&w.store, "SELECT count(*) FROM oidc_trust"), 5);
}

/// With nothing proven every row is in doubt: the planted ones and the genuine ones all go, and
/// the check afterwards finds exactly the rows that were listed missing.
#[test]
fn all_rows_in_doubt_includes_the_planted_rows_of_the_other_types() {
    let w = world();
    add_other_data(&w.store);
    let w = plant(
        w,
        &format!(
            "{PLANTED_ISSUER}{PLANTED_BLOB_MAPPING}\
             CREATE TEMP TABLE p AS SELECT * FROM oidc_trust WHERE id = {}; \
             UPDATE p SET id = CAST(id AS TEXT); INSERT INTO oidc_trust SELECT * FROM p; \
             UPDATE access_integrity SET generation = generation + 5;",
            hexid(A)
        ),
    );
    assert_eq!(report(&w.store).oidc_proof, OidcProof::Unproven);
    let total = |w: &World| {
        count(&w.store, "SELECT count(*) FROM oidc_issuers")
            + count(&w.store, "SELECT count(*) FROM oidc_repositories")
            + count(&w.store, "SELECT count(*) FROM oidc_trust")
    };
    let before = total(&w);
    assert!(before > 5);
    let p = plan(&w.store, &OidcRemoval::AllInDoubt);
    assert_eq!(i64::try_from(p.rows.len()).unwrap(), before);
    w.store
        .remove_oidc_rows(&OidcRemoval::AllInDoubt, &p)
        .unwrap();
    assert_eq!(total(&w), 0);
    assert!(last_removal_entry(&w.store).contains("all rows in doubt"));
    assert!(is_failed(&w.store));
}

/// The check before the commit: a delete that takes another row than the one it was asked for,
/// and still reports one row, is rolled back.
#[test]
fn a_delete_that_takes_the_wrong_row_is_rolled_back() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            rows::DELETE_THE_WRONG_ROW.with(|f| f.set(false));
        }
    }
    let s = scene(Start::Stored);
    let before = state_sql(&s.w.store);
    let entries = count(&s.w.store, "SELECT count(*) FROM audit_log");
    let what = OidcRemoval::Rows(ids_of(&s.w.store, &[A]));
    let p = plan(&s.w.store, &what);
    let _reset = Reset;
    rows::DELETE_THE_WRONG_ROW.with(|f| f.set(true));
    let err = s.w.store.remove_oidc_rows(&what, &p).unwrap_err();
    rows::DELETE_THE_WRONG_ROW.with(|f| f.set(false));
    assert!(
        matches!(err, AccessError::Store(crate::StoreError::Integrity)),
        "{err:?}"
    );
    assert_eq!(state_sql(&s.w.store), before, "nothing changed");
    assert_eq!(count(&s.w.store, "SELECT count(*) FROM audit_log"), entries);
    assert!(is_failed(&s.w.store));
    // The same removal, deleting what it names, goes through.
    let p = plan(&s.w.store, &what);
    s.w.store.remove_oidc_rows(&what, &p).unwrap();
    assert_eq!(count(&s.w.store, "SELECT count(*) FROM oidc_trust"), 4);
}

/// `accept` refuses job-token rows that are not proven current in every one of these states, so
/// the next step must not be `accept`.
#[test]
fn the_next_step_is_never_an_accept_that_would_refuse() {
    for start in STARTS {
        let s = scene(start);
        remove(&s, &[A]);
        let check = |store: &Store, what: &str| {
            let advice = report(store).advice();
            assert!(
                next_step_is_not_accept(&advice),
                "{start:?}, {what}: {advice}"
            );
            assert!(refused(&accept(store)), "{start:?}, {what}");
        };
        live(&s.w, &s.old_a);
        check(&s.w.store, "an old row put back");
        tamper(&s, Action::Change);
        check(&s.w.store, "a failed row");
        let again = at_rest(s.w, "SELECT 1");
        check(&again.store, "a restart");
    }
}

// ---- any order of removals and changes ----

/// The seven other tables and the generation, as stored.
fn everything_else(store: &Store) -> String {
    let rows: String = [
        "certificate_authorities",
        "identities",
        "access_rules",
        "protected_environments",
        "certificates",
        "enrollment_tokens",
        "variable_lifecycle",
    ]
    .iter()
    .flat_map(|table| rows_sql(store, table, "1 = 1"))
    .collect();
    format!("{rows} generation {}", integrity_row(store).0)
}

/// One step of an operator or of someone who can write to the file.
#[derive(Clone, Copy, Debug)]
enum Event {
    /// The operator removes a policy.
    Remove(u8),
    /// The operator removes the issuer and all that depends on it.
    RemoveIssuer,
    /// The operator removes all rows in doubt.
    RemoveAllInDoubt,
    /// The genuine row of the start is written back.
    PutBack(u8),
    /// The issuer and the mapping are written back.
    PutParentsBack,
    /// An older genuine version of policy B is written.
    PutOldBack,
    /// The content of a policy is changed.
    Change(u8),
    /// A policy is changed so that it cannot be read.
    Garble(u8),
    /// The MAC columns of policies B and E are exchanged.
    SwapMacs,
    /// A policy disappears without the operator.
    Delete(u8),
    /// A name in another table is changed, or changed back.
    RenameRunner,
    /// A genuine row of another table disappears, or comes back.
    ToggleProtected,
    Generation(i8),
    /// The complete state of the start.
    PutAllBack,
    /// A complete, genuine state from before the start, with an older policy B.
    PutOlderStateBack,
}

const POLICIES: [u8; 5] = [A, B, C, D, E];

fn events() -> impl proptest::strategy::Strategy<Value = Vec<Event>> {
    use proptest::prelude::*;
    let policy = || proptest::sample::select(&POLICIES[..]);
    let event = prop_oneof![
        4 => policy().prop_map(Event::Remove),
        1 => Just(Event::RemoveIssuer),
        1 => Just(Event::RemoveAllInDoubt),
        3 => policy().prop_map(Event::PutBack),
        2 => Just(Event::PutParentsBack),
        1 => Just(Event::PutOldBack),
        1 => policy().prop_map(Event::Change),
        1 => policy().prop_map(Event::Garble),
        1 => Just(Event::SwapMacs),
        1 => policy().prop_map(Event::Delete),
        2 => Just(Event::RenameRunner),
        1 => Just(Event::ToggleProtected),
        2 => prop_oneof![Just(1_i8), Just(-1)].prop_map(Event::Generation),
        2 => Just(Event::PutAllBack),
        1 => Just(Event::PutOlderStateBack),
    ];
    proptest::collection::vec(event, 1..12)
}

/// What the rules allow, kept beside the store by the simplest means: texts of rows.
struct Model {
    /// The genuine rows by key; a row with other content is never current.
    genuine: std::collections::BTreeMap<(Table, String), String>,
    /// Every key the operator ever removed.
    removed: std::collections::BTreeSet<(Table, String)>,
    /// What the last removal saw besides the OIDC rows, if there was one.
    at_removal: Option<String>,
    /// A removal happened while nothing was proven.
    lost: bool,
    /// At the stored and the restored start, the database itself is the only proof until the
    /// first removal, and it proves a whole state: the one of the start or the older one.
    whole_states: Option<[String; 2]>,
    /// The row of policy B in the older one.
    old_b: String,
}

fn oidc_rows_now(store: &Store) -> std::collections::BTreeMap<(Table, String), String> {
    let hex_of = |u: &str| format!("X'{}'", u.replace('-', ""));
    report(store)
        .oidc_rows
        .iter()
        .map(|r| {
            let filter = match r.table {
                Table::OidcRepositories => "1 = 1".to_owned(),
                _ => format!("id = {}", hex_of(&r.key)),
            };
            (
                (r.table, r.key.to_string()),
                row_sql(store, r.table.name(), &filter),
            )
        })
        .collect()
}

impl Model {
    fn remove(&mut self, store: &Store, what: &OidcRemoval) {
        let before = report(store);
        let p = plan(store, what);
        let else_before = everything_else(store);
        store.remove_oidc_rows(what, &p).unwrap();
        self.removed
            .extend(p.rows.iter().map(|r| (r.id.table(), r.key.to_string())));
        self.lost |= before.oidc_proof == OidcProof::Unproven;
        // The first removal from a complete older state, at a start without a verified copy:
        // that state proved itself (the rollback limit), so its rows are the ones that count.
        if self.at_removal.is_none()
            && self
                .whole_states
                .as_ref()
                .is_some_and(|[_, older]| *older == else_before)
        {
            self.genuine
                .insert((Table::OidcTrust, id(B).to_string()), self.old_b.clone());
        }
        self.at_removal = Some(else_before);
    }

    fn check(&self, store: &Store, context: &str) {
        assert!(
            is_failed(store),
            "{context}: only accept ends the failed state"
        );
        let now = oidc_rows_now(store);
        let rest = everything_else(store);
        // Before the first removal, a database that is its own proof proves a whole state: the
        // one of the start, or a complete older one (the rollback limit of ADR 0019).
        let older = match (&self.at_removal, &self.whole_states) {
            (None, Some([start, older])) => {
                assert!(
                    rest == *start
                        || rest == *older
                        || report(store)
                            .oidc_rows
                            .iter()
                            .all(|r| r.state != OidcRowState::Current),
                    "{context}: not a whole state"
                );
                rest == *older
            }
            _ => false,
        };
        let same = self.at_removal.as_ref().is_none_or(|then| *then == rest);
        for row in report(store).oidc_rows {
            if row.state != OidcRowState::Current {
                continue;
            }
            let key = (row.table, row.key.to_string());
            assert!(!self.removed.contains(&key), "{context}: removed, {row:?}");
            let is_old_b = older && now.get(&key) == Some(&self.old_b);
            assert!(
                is_old_b || self.genuine.get(&key) == now.get(&key),
                "{context}: not genuine, {row:?}"
            );
            assert!(same, "{context}: something else changed, {row:?}");
            assert!(!self.lost, "{context}: nothing was proven, {row:?}");
        }
    }
}

/// Writes to the file without the foreign keys and the checks of the schema, as someone outside
/// the server can.
fn write_file(w: &World, sql: &str) {
    live(
        w,
        &format!(
            "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; {sql}; \
             PRAGMA ignore_check_constraints = OFF; PRAGMA foreign_keys = ON;"
        ),
    );
}

fn apply(event: Event, s: &Scene, model: &mut Model, whole: &str, protected: &str) {
    let (w, store) = (&s.w, &s.w.store);
    let policy = |seed: u8| (Table::OidcTrust, id(seed).to_string());
    let now = report(store);
    match event {
        Event::Remove(seed) => {
            let ids = ids_of(store, &[seed]);
            if !ids.is_empty() {
                model.remove(store, &OidcRemoval::Rows(ids));
            }
        }
        Event::RemoveIssuer => {
            if now.oidc_rows.iter().any(|r| r.table == Table::OidcIssuers) {
                let issuer = row_id(&now, Table::OidcIssuers);
                model.remove(store, &OidcRemoval::Rows(vec![issuer]));
            }
        }
        Event::RemoveAllInDoubt => {
            if now.oidc_proof == OidcProof::Unproven {
                model.remove(store, &OidcRemoval::AllInDoubt);
            }
        }
        Event::PutBack(seed) => write_file(w, &model.genuine[&policy(seed)]),
        Event::PutParentsBack => {
            for ((table, _), row) in &model.genuine {
                if *table != Table::OidcTrust {
                    write_file(w, row);
                }
            }
        }
        Event::PutOldBack => write_file(w, &s.old_b),
        Event::Change(seed) => write_file(
            w,
            &format!(
                "UPDATE oidc_trust SET ref_value = 'refs/heads/evil' WHERE id = {}",
                hexid(seed)
            ),
        ),
        Event::Garble(seed) => write_file(
            w,
            &format!(
                "UPDATE oidc_trust SET ref_kind = 99 WHERE id = {}",
                hexid(seed)
            ),
        ),
        Event::SwapMacs => {
            if ids_of(store, &[B, E]).len() == 2 {
                write_file(w, &swap_sql(store));
            }
        }
        Event::Delete(seed) => {
            write_file(
                w,
                &format!("DELETE FROM oidc_trust WHERE id = {}", hexid(seed)),
            );
        }
        Event::RenameRunner => write_file(
            w,
            "UPDATE identities SET name = CASE name WHEN 'runner-1' THEN 'runner-9' ELSE 'runner-1' END \
             WHERE name IN ('runner-1', 'runner-9')",
        ),
        Event::ToggleProtected => {
            if rows_sql(store, "protected_environments", "1 = 1").is_empty() {
                write_file(w, protected);
            } else {
                write_file(w, "DELETE FROM protected_environments");
            }
        }
        Event::Generation(by) => write_file(
            w,
            &format!(
                "UPDATE access_integrity SET generation = generation + {by} WHERE generation > 1"
            ),
        ),
        Event::PutAllBack => write_file(w, whole),
        Event::PutOlderStateBack => write_file(w, &s.older_state),
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(96))]

    /// Whatever the order of removals, rows put back, changes in other tables and changed
    /// generations: a row counts as current only if it is genuine, was never removed, and
    /// nothing else differs from the moment of the last removal; and `accept` takes nothing else.
    #[test]
    fn nothing_unproven_ever_counts_as_current(
        start in proptest::sample::select(&STARTS[..]),
        events in events(),
    ) {
        let s = scene(start);
        let store = &s.w.store;
        let whole = state_sql(store);
        let protected = row_sql(store, "protected_environments", "1 = 1");
        let mut model = Model {
            // Policy D was changed in the file before the stored start.
            genuine: oidc_rows_now(store)
                .into_iter()
                .map(|(k, row)| (k, row.replace("refs/heads/zz", "refs/heads/d")))
                .collect(),
            removed: std::collections::BTreeSet::new(),
            at_removal: None,
            lost: false,
            whole_states: (start != Start::Verified)
                .then(|| [everything_else(store), s.older_rest.clone()]),
            old_b: s.old_b.clone(),
        };
        model.check(store, &format!("{start:?}"));
        for (n, event) in events.iter().enumerate() {
            apply(*event, &s, &mut model, &whole, &protected);
            model.check(store, &format!("{start:?}, after {:?}", &events[..=n]));
        }
        let before = report(store);
        if accept(store).is_ok() {
            proptest::prop_assert!(
                before.oidc_rows.iter().all(|r| r.state == OidcRowState::Current),
                "{:?}", before.oidc_rows
            );
        }
    }
}
