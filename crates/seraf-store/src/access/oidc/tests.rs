//! Tests of the OIDC rows in the access data: MAC vectors, text and link rules, the three
//! sources of proof, `accept`, `reset`, rekey, restore and the removal of rows.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::format_push_string
)]

use std::path::Path;

use rusqlite::Connection;
use seraf_core::{IdentityId, IdentityKind};

use super::proof::{OidcProof, OidcRowId, OidcRowState};
use super::testing::{self as t, id};
use super::*;
use crate::access::integrity::{
    AccessKey, Table, identity_mac, issuer_mac, repository_mac, set_mac, trust_mac,
};
use crate::access::ops::{OidcRemoval, OidcRemovalPlan};
use crate::access::snapshot::{AccessData, hex};
use crate::access::{AccessError, AccessStatus, OidcRemovalError};
use crate::kdf::KdfParams;
use crate::passphrase::Passphrase;
use crate::recovery::RecoveryKey;
use crate::store::Store;

const PASS: &[u8] = b"correct horse battery staple";

pub(super) fn pass() -> Passphrase {
    Passphrase::from_bytes(PASS).unwrap()
}

fn key() -> AccessKey {
    AccessKey::from_bytes_for_tests([0x11; 32])
}

// ---- MAC vectors ----

fn golden_issuer() -> IssuerRow {
    IssuerRow {
        id: id(0x66),
        name: OidcIssuerName::new("github").unwrap(),
        url: "https://token.actions.githubusercontent.com".to_owned(),
        preset: Some(OidcPresetName::new("github-actions").unwrap()),
        enabled: true,
        audience: "https://seraf.example".to_owned(),
        algorithms: 1,
        skew: 60,
        max_token_age: 900,
        max_lifetime: 86_400,
        keys: IssuerKeys::Fetched {
            allow_private: false,
        },
        claims: t::claims(&[
            (Field::Repository, true, "repository_id"),
            (Field::Owner, true, "repository_owner_id"),
            (Field::Ref, true, "ref"),
            (Field::Environment, false, "environment"),
            (Field::Pipeline, true, "run_id"),
            (Field::Step, false, "job_workflow_ref"),
            (Field::Trigger, true, "event_name"),
            (Field::DisplayName, false, "repository"),
        ]),
        triggers: t::triggers(&["push", "release", "schedule", "workflow_dispatch"]),
        created_at: 10_000,
        updated_at: 10_001,
    }
}

fn golden_repository() -> RepositoryRow {
    RepositoryRow {
        issuer_id: id(0x66),
        external_id: "74".to_owned(),
        owner_id: "65".to_owned(),
        repository: seraf_core::RepositorySlug::new("web").unwrap(),
        created_at: 11_000,
    }
}

fn golden_trust_a() -> TrustRow {
    TrustRow {
        id: id(0x77),
        issuer_id: id(0x66),
        external_id: "74".to_owned(),
        identity_id: id(0x22),
        git_ref: RefCondition::Exact("refs/heads/main".to_owned()),
        environment: t::exact_env("Production", "production"),
        step: Some(StepCondition::Prefix(
            "octo/web/.github/workflows/deploy.yml@".to_owned(),
        )),
        triggers: t::triggers(&["pull_request"]),
        created_at: 12_000,
    }
}

#[test]
fn the_mac_vectors_of_the_oidc_rows_are_pinned() {
    let k = key();
    let h = |m: [u8; 32]| hex(&m);
    assert_eq!(
        h(identity_mac(&k, &t::job_row(0x22, "ci-job")).unwrap()),
        "867e2b7baa7a649348df5ee4b47c58c7d3c4e0753314ba237a1403689469cc69"
    );
    let fetched = golden_issuer();
    assert_eq!(
        h(issuer_mac(&k, &fetched).unwrap()),
        "d3fb87ff7c7594c2f1b17da5031a117d4a979630250d4a916eccf28dd193eec2"
    );
    let pinned = IssuerRow {
        keys: IssuerKeys::Pinned(PinnedKeys::new(br#"{"keys":[]}"#)),
        ..golden_issuer()
    };
    assert_eq!(
        h(issuer_mac(&k, &pinned).unwrap()),
        "24ace7c4af75bc7590a079cc9dff865f1afe3e31221077d0f2862e242c3577f4"
    );
    assert_eq!(
        h(repository_mac(&k, &golden_repository()).unwrap()),
        "88fdc1e210278b906c17f3f8c3efc637c4d5e65b5c01fcd772fa4b3bc2931fcc"
    );
    let a = golden_trust_a();
    assert_eq!(
        h(trust_mac(&k, &a).unwrap()),
        "b0db29edce71622fd1d0227cb63e1783d18ecf8c5ce4e7626de23bd7a3523115"
    );
    let b = TrustRow {
        git_ref: RefCondition::Any,
        environment: EnvironmentCondition::Any,
        step: None,
        triggers: BTreeSet::new(),
        ..golden_trust_a()
    };
    assert_eq!(
        h(trust_mac(&k, &b).unwrap()),
        "3ce88d8d585b4a62c916a027c4750d729e6fad353a12fb036873bb6c49d4a832"
    );
    let mut tables: [Vec<[u8; 32]>; Table::COUNT] = Default::default();
    tables[Table::OidcIssuers.index()] = vec![issuer_mac(&k, &fetched).unwrap()];
    tables[Table::OidcRepositories.index()] =
        vec![repository_mac(&k, &golden_repository()).unwrap()];
    tables[Table::OidcTrust.index()] = vec![trust_mac(&k, &a).unwrap()];
    assert_eq!(
        h(set_mac(&k, 7, &tables).unwrap()),
        "29c85f4594913a5affb7560a7c5c88c4bbeb924af229f3e3d3053a171806773e"
    );
}

#[test]
fn the_field_codes_and_algorithm_bits_are_pinned() {
    for (code, field) in [
        (1, Field::Repository),
        (2, Field::Owner),
        (3, Field::Ref),
        (4, Field::Environment),
        (5, Field::Pipeline),
        (6, Field::Step),
        (7, Field::Trigger),
        (8, Field::DisplayName),
    ] {
        assert_eq!(field_code(field), code);
        assert_eq!(field_from_code(code), Some(field));
    }
    assert_eq!(field_from_code(0), None);
    assert_eq!(field_from_code(9), None);
    assert_eq!(algorithm_bit(Algorithm::Rs256), 1);
    assert_eq!(algorithm_bit(Algorithm::Es256), 2);
    assert_eq!(algorithm_bit(Algorithm::Ps256), 4);
    assert_eq!(ALL_ALGORITHMS, 7);
}

#[test]
fn the_sql_limits_equal_the_constants_of_the_rules() {
    let sql = include_str!("../../../migrations/0009_oidc.sql");
    for needle in [
        format!("BETWEEN 1 AND {}", seraf_oidc::MAX_TEXT_BYTES),
        format!("skew BETWEEN 0 AND {}", seraf_oidc::MAX_SKEW_SECS),
        format!("BETWEEN 1 AND {}", seraf_oidc::MAX_AGE_LIMIT_SECS),
        format!("BETWEEN 1 AND {}", seraf_oidc::MAX_KEY_SET_BYTES),
        format!("BETWEEN 1 AND {}", seraf_core::MAX_OIDC_NAME_LEN),
        format!("BETWEEN 1 AND {}", text::MAX_EXTERNAL_ID_BYTES),
        format!("<= {}", text::MAX_CONDITION_BYTES),
        format!("<= {}", text::MAX_ENVIRONMENT_CLAIM_BYTES),
        format!("<= {}", text::MAX_TRIGGERS * 65),
    ] {
        assert!(sql.contains(&needle), "{needle}");
    }
}

// ---- a store with rows ----

pub(super) const JOB: u8 = 0x22;
pub(super) const ISSUER: u8 = 0x66;
pub(super) const POLICY: u8 = 0x77;

#[allow(dead_code, reason = "keeps the directory alive")]
pub(super) struct World {
    pub(super) dir: tempfile::TempDir,
    pub(super) path: std::path::PathBuf,
    pub(super) store: Store,
}

pub(super) fn open(path: &Path) -> Store {
    let store = Store::open(path).unwrap();
    store.unseal(&pass()).unwrap();
    store
}

/// A file store with an active job, an issuer, a mapping and a policy for `refs/heads/main`.
pub(super) fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = Store::open(&path).unwrap();
    store
        .initialize(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store.plant(|d| {
        d.identities.insert(id(JOB), t::job_row(JOB, "ci-job"));
        d.issuers.insert(id(ISSUER), t::issuer(ISSUER));
        let m = t::mapping(id(ISSUER), "74");
        d.repositories.insert((id(ISSUER), "74".to_owned()), m);
        let p = t::policy(POLICY, id(ISSUER), "74", id(JOB), "refs/heads/main");
        d.trust.insert(id(POLICY), p);
    });
    World { dir, path, store }
}

pub(super) fn edit(path: &Path, sql: &str) {
    Connection::open(path).unwrap().execute_batch(sql).unwrap();
}

/// Edits the database through the store's own connection, as a change made behind its back
/// while it holds the verified copy (the file is locked against other connections).
pub(super) fn live(w: &World, sql: &str) {
    w.store.with_conn_raw(|c| c.execute_batch(sql).unwrap());
}

/// Stops the store, edits the file and starts it again: the access data is failed from the
/// start, with no verified copy in memory.
pub(super) fn at_rest(w: World, sql: &str) -> World {
    drop(w.store);
    edit(&w.path, sql);
    let store = open(&w.path);
    World { store, ..w }
}

/// Makes the store notice a change behind its back: the next change fails the check, the state
/// becomes failed and the last verified copy is kept.
pub(super) fn fail(w: &World) {
    live(w, "UPDATE access_integrity SET generation = generation + 5");
    let probe = seraf_core::IdentityName::new("probe").unwrap();
    let err = w.store.create_identity(&probe, IdentityKind::Runner);
    assert!(matches!(err, Err(AccessError::AccessIntegrity)), "{err:?}");
    assert!(is_failed(&w.store));
}

pub(super) fn report(store: &Store) -> crate::access::IntegrityReport {
    store.verify_access().unwrap()
}

pub(super) fn row_id(report: &crate::access::IntegrityReport, table: Table) -> OidcRowId {
    report
        .oidc_rows
        .iter()
        .find(|r| r.table == table)
        .unwrap()
        .safe_id
        .parse()
        .unwrap()
}

pub(super) fn states(report: &crate::access::IntegrityReport) -> Vec<(Table, OidcRowState)> {
    report
        .oidc_rows
        .iter()
        .map(|r| (r.table, r.state))
        .collect()
}

pub(super) fn plan(store: &Store, what: &OidcRemoval) -> OidcRemovalPlan {
    store.plan_oidc_removal(what).unwrap()
}

pub(super) fn is_failed(store: &Store) -> bool {
    matches!(store.access_status(), AccessStatus::Failed(_))
}

#[test]
fn rows_round_trip_and_the_check_passes() {
    let w = world();
    let r = report(&w.store);
    assert!(r.is_ok());
    // The server holds the copy it verified; that comes before the stored set.
    assert_eq!(r.oidc_proof, OidcProof::VerifiedCopy);
    assert_eq!(r.oidc_rows.len(), 3);
    assert!(r.oidc_rows.iter().all(|x| x.state == OidcRowState::Current));
    // A reopened store verifies the same data.
    drop(w.store);
    let again = open(&w.path);
    let r = report(&again);
    assert!(r.is_ok());
    assert!(r.oidc_rows.iter().all(|x| x.state == OidcRowState::Current));
    assert_eq!(again.ready().unwrap().data.trust.len(), 1);
}

#[test]
fn the_review_shows_what_matters_for_each_row() {
    let w = world();
    w.store.plant(|d| {
        let p = d.trust.get_mut(&id(POLICY)).unwrap();
        p.triggers = t::triggers(&["pull_request", "release"]);
        d.issuers.get_mut(&id(ISSUER)).unwrap().keys = IssuerKeys::Fetched {
            allow_private: true,
        };
    });
    let r = report(&w.store);
    let detail = |table: Table| {
        r.oidc_rows
            .iter()
            .find(|x| x.table == table)
            .unwrap()
            .detail
            .clone()
    };
    let issuer = detail(Table::OidcIssuers);
    for needle in [
        "private addresses allowed",
        "algorithms RS256",
        "Repository=\"repository_id\" (required)",
        "Environment=\"environment\"",
        "triggers push",
    ] {
        assert!(issuer.contains(needle), "{needle}: {issuer}");
    }
    let policy = detail(Table::OidcTrust);
    assert!(
        policy.contains("extra triggers [pull_request,release]"),
        "{policy}"
    );
}

#[test]
fn a_ref_with_letters_outside_ascii_survives_write_load_and_mac() {
    let w = world();
    w.store.plant(|d| {
        d.trust.get_mut(&id(POLICY)).unwrap().git_ref =
            RefCondition::Exact("refs/heads/iş".to_owned());
    });
    drop(w.store);
    let again = open(&w.path);
    let r = report(&again);
    assert!(r.is_ok(), "{:?}", r.failed_rows);
    let snap = again.ready().unwrap();
    assert_eq!(
        snap.data.trust[&id(POLICY)].git_ref,
        RefCondition::Exact("refs/heads/iş".to_owned())
    );
}

#[test]
fn a_change_of_any_covered_column_fails_the_row_and_a_seen_column_does_not() {
    let cases = [
        "UPDATE oidc_trust SET ref_value = 'refs/heads/dev'",
        "UPDATE oidc_trust SET triggers = 'push'",
        "UPDATE oidc_trust SET step_kind = 1, step_value = 'x'",
        "UPDATE oidc_trust SET created_at = created_at + 1",
        "UPDATE oidc_repositories SET repository = 'other'",
        "UPDATE oidc_repositories SET owner_id = '66'",
        "UPDATE oidc_issuers SET enabled = 0",
        "UPDATE oidc_issuers SET audience = 'https://evil.example'",
        "UPDATE oidc_issuers SET algorithms = 2",
        "UPDATE oidc_issuers SET skew = 61",
        "UPDATE oidc_issuers SET claim_ref = 'other'",
        "UPDATE oidc_issuers SET triggers = 'push,release'",
        "UPDATE oidc_issuers SET allow_private = 1",
        "UPDATE oidc_issuers SET updated_at = 1",
    ];
    for sql in cases {
        let w = world();
        live(&w, sql);
        let r = report(&w.store);
        assert!(!r.is_ok(), "{sql}");
        assert!(!r.failed_rows.is_empty(), "{sql}");
    }
    let w = world();
    live(
        &w,
        "UPDATE oidc_repositories SET seen_name = 'renamed', seen_at = 5",
    );
    assert!(report(&w.store).is_ok());
}

#[test]
fn an_unreadable_row_is_a_failed_row_and_never_a_failed_load() {
    let cases = [
        // Over-long text, control characters, a bad trigger list, an unknown kind.
        "UPDATE oidc_repositories SET external_id = 'a b'",
        "UPDATE oidc_trust SET ref_value = 'refs/heads/' || char(7)",
        "UPDATE oidc_issuers SET triggers = 'push,push'",
        "UPDATE oidc_issuers SET triggers = 'release,push'",
        "UPDATE oidc_issuers SET url = 'http://ci.example.com'",
        "UPDATE oidc_issuers SET claim_ref = 'a b'",
        "UPDATE oidc_trust SET step_kind = 2, step_value = 'no-end'",
    ];
    for sql in cases {
        let w = world();
        drop(w.store);
        edit(&w.path, &format!("PRAGMA foreign_keys = OFF; {sql}"));
        let again = open(&w.path);
        let r = report(&again);
        assert!(!r.is_ok(), "{sql}");
        assert!(
            r.oidc_rows.iter().any(|x| x.state == OidcRowState::Failed),
            "{sql}"
        );
    }
}

#[test]
fn the_schema_refuses_a_job_that_enrolled_and_an_unknown_kind() {
    let w = world();
    let insert = |kind: i64, status: i64, enrolled: &str| {
        w.store.with_conn_raw(|conn| {
            conn.execute(
                &format!(
                    "INSERT INTO identities (id, kind, name, status, created_at, enrolled_at, mac) \
                     VALUES (randomblob(16), {kind}, 'x{kind}{status}', {status}, 1, {enrolled}, zeroblob(32))"
                ),
                [],
            )
        })
    };
    assert!(insert(4, 2, "NULL").is_err());
    assert!(insert(3, 1, "NULL").is_err());
    assert!(insert(3, 2, "5").is_err());
    assert!(insert(3, 2, "NULL").is_ok());
}

// ---- link rules ----

#[test]
fn each_link_rule_fails_on_load_and_accept_refuses_it() {
    let cases: Vec<(LinkRule, Box<dyn FnOnce(&mut AccessData)>)> = vec![
        (
            LinkRule::MappingWithoutIssuer,
            Box::new(|d| {
                d.repositories
                    .insert((id(0x99), "1".to_owned()), t::mapping(id(0x99), "1"));
            }),
        ),
        (
            LinkRule::PolicyWithoutMapping,
            Box::new(|d| {
                d.trust.insert(
                    id(0x78),
                    t::policy(0x78, id(ISSUER), "999", id(JOB), "refs/heads/x"),
                );
            }),
        ),
        (
            LinkRule::PolicyIdentityNotJob,
            Box::new(|d| d.identities.get_mut(&id(JOB)).unwrap().kind = IdentityKind::Runner),
        ),
        (
            LinkRule::OwnerIdMismatch,
            Box::new(|d| {
                d.repositories
                    .get_mut(&(id(ISSUER), "74".to_owned()))
                    .unwrap()
                    .owner_id = String::new();
            }),
        ),
        (
            LinkRule::ClaimNotRequired,
            Box::new(|d| {
                let i = d.issuers.get_mut(&id(ISSUER)).unwrap();
                i.triggers = BTreeSet::new();
                i.claims = t::claims(&[
                    (Field::Repository, true, "r"),
                    (Field::Owner, false, "o"),
                    (Field::Ref, true, "ref"),
                ]);
            }),
        ),
        (
            LinkRule::ConditionWithoutClaim,
            Box::new(|d| {
                let i = d.issuers.get_mut(&id(ISSUER)).unwrap();
                i.triggers = BTreeSet::new();
                i.claims = t::claims(&[(Field::Repository, true, "r"), (Field::Owner, true, "o")]);
            }),
        ),
        (
            LinkRule::EnvironmentAlias,
            Box::new(|d| {
                for (seed, env) in [(0x78, "staging"), (0x79, "production")] {
                    let mut p = t::policy(seed, id(ISSUER), "74", id(JOB), "refs/heads/x");
                    p.environment = t::exact_env("Prod", env);
                    p.git_ref = RefCondition::Exact(format!("refs/heads/{seed}"));
                    d.trust.insert(id(seed), p);
                }
            }),
        ),
        (
            LinkRule::PoliciesOverlap,
            Box::new(|d| {
                let mut p = t::policy(0x78, id(ISSUER), "74", id(JOB), "refs/heads/main");
                p.environment = t::exact_env("Prod", "production");
                d.trust.insert(id(0x78), p);
            }),
        ),
    ];
    for (rule, edit) in cases {
        let w = world();
        // The foreign keys would refuse a mapping without its issuer; an attacker with the
        // file does not have to ask them.
        live(&w, "PRAGMA foreign_keys = OFF");
        w.store.plant(edit);
        let found_in_memory: Vec<_> = check_links(&w.store.ready().unwrap().data)
            .into_iter()
            .map(|v| v.rule)
            .collect();
        drop(w.store);
        let store = open(&w.path);
        let w = World {
            store,
            dir: w.dir,
            path: w.path,
        };
        let r = report(&w.store);
        assert!(!r.is_ok(), "{rule:?}");
        assert!(found_in_memory.contains(&rule));
        assert!(
            r.oidc_rows.iter().any(|x| x.state == OidcRowState::Failed),
            "{rule:?}"
        );
        // A row that failed is never accepted.
        let err = w
            .store
            .accept_access(r.generation.unwrap(), &r.fingerprint());
        assert!(
            matches!(err, Err(AccessError::OidcRowsFailed)),
            "{rule:?}: {err:?}"
        );
    }
}

#[test]
fn issuer_name_and_url_are_unique_in_the_schema_and_in_the_link_check() {
    let w = world();
    let dup = |f: fn(&mut IssuerRow, &IssuerRow)| {
        let mut data = w.store.ready().unwrap().data.clone();
        let mut other = t::issuer(0x67);
        f(&mut other, &data.issuers[&id(ISSUER)]);
        data.issuers.insert(id(0x67), other);
        check_links(&data)
            .into_iter()
            .map(|v| v.rule)
            .collect::<Vec<_>>()
    };
    assert!(dup(|o, i| o.name = i.name.clone()).contains(&LinkRule::IssuerNameTaken));
    assert!(dup(|o, i| o.url = i.url.clone()).contains(&LinkRule::IssuerUrlTaken));
    // The schema refuses both too.
    let err = w.store.with_conn_raw(|c| {
        c.execute(
            "INSERT INTO oidc_issuers SELECT randomblob(16), name, 'https://x.example', preset, enabled, \
             audience, algorithms, skew, max_token_age, max_lifetime, allow_private, pinned_keys, \
             claim_repository, claim_owner, claim_ref, claim_environment, claim_pipeline, claim_step, \
             claim_trigger, claim_display_name, claims_required, triggers, created_at, updated_at, mac \
             FROM oidc_issuers",
            [],
        )
    });
    assert!(err.is_err());
}

// ---- proofs, accept, reset ----

/// A replayed old copy of the policy row, put in behind the server's back: the database has
/// the old row (valid MAC), the memory the new one. The integrity row is untouched.
pub(super) fn replay_policy() -> World {
    let w = world();
    let dump = {
        w.store.with_conn_raw(|c| {
            c.query_row(
                "SELECT quote(id), quote(ref_value), quote(mac) FROM oidc_trust",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .unwrap()
        })
    };
    w.store.plant(|d| {
        d.trust.get_mut(&id(POLICY)).unwrap().git_ref =
            RefCondition::Exact("refs/heads/dev".to_owned());
    });
    live(
        &w,
        &format!(
            "UPDATE oidc_trust SET ref_value = {}, mac = {} WHERE id = {}",
            dump.1, dump.2, dump.0
        ),
    );
    w
}

/// [`replay_policy`], and the server notices (the generation was raised too): the state is
/// failed and the last verified copy is kept.
fn replayed_policy() -> World {
    let w = replay_policy();
    fail(&w);
    w
}

#[test]
fn an_old_row_put_back_is_changed_and_accept_refuses_it() {
    let w = replayed_policy();
    let r = report(&w.store);
    assert!(!r.is_ok());
    assert_eq!(r.oidc_proof, OidcProof::VerifiedCopy);
    assert!(states(&r).contains(&(Table::OidcTrust, OidcRowState::Changed)));
    let err = w
        .store
        .accept_access(r.generation.unwrap(), &r.fingerprint());
    assert!(matches!(err, Err(AccessError::OidcRowsChanged)), "{err:?}");
}

#[test]
fn after_a_restart_an_old_row_put_back_is_in_doubt_and_removal_clears_it() {
    // Only the row is replayed: the generation and the set MAC are the ones of the new data, so
    // that the in-doubt state is the row's doing and not the generation's.
    let w = replay_policy();
    let generation_before = w.store.ready().unwrap().generation;
    drop(w.store);
    let again = open(&w.path);
    let r = report(&again);
    assert!(!r.is_ok());
    assert_eq!(r.generation, Some(generation_before));
    // The old row has a valid MAC and the stored set MAC covers the new one: nothing proves it.
    assert_eq!(r.oidc_proof, OidcProof::Unproven);
    assert!(
        r.oidc_rows
            .iter()
            .all(|x| matches!(x.state, OidcRowState::InDoubt | OidcRowState::Failed))
    );
    let err = again.accept_access(r.generation.unwrap(), &r.fingerprint());
    assert!(matches!(err, Err(AccessError::OidcRowsChanged)), "{err:?}");
    // Remove everything in doubt, then accept what is left.
    let p = plan(&again, &OidcRemoval::AllInDoubt);
    assert_eq!(p.rows.len(), 3);
    let out = again
        .remove_oidc_rows(&OidcRemoval::AllInDoubt, &p)
        .unwrap();
    assert_eq!(out.removed, 3);
    let after = report(&again);
    assert!(after.oidc_rows.is_empty());
    let generation = again
        .accept_access(after.generation.unwrap(), &after.fingerprint())
        .unwrap();
    assert!(generation > 0);
    assert!(report(&again).is_ok());
}

#[test]
fn a_deleted_row_does_not_stop_accept() {
    let w = world();
    live(&w, "DELETE FROM oidc_trust");
    fail(&w);
    let r = report(&w.store);
    assert!(!r.is_ok());
    w.store
        .accept_access(r.generation.unwrap(), &r.fingerprint())
        .unwrap();
    assert!(report(&w.store).is_ok());
    assert_eq!(report(&w.store).oidc_rows.len(), 2);
}

#[test]
fn reset_deletes_the_oidc_rows_and_the_identities() {
    let w = world();
    live(&w, "UPDATE oidc_trust SET ref_value = 'refs/heads/dev'");
    assert!(!report(&w.store).is_ok());
    w.store.reset_access().unwrap();
    let r = report(&w.store);
    assert!(r.is_ok());
    assert!(r.oidc_rows.is_empty());
    assert_eq!(r.oidc_proof, OidcProof::NoRows);
}

#[test]
fn a_rekey_keeps_the_oidc_rows_and_the_check() {
    let w = world();
    w.store
        .rekey(
            &pass(),
            &Passphrase::from_bytes(b"another long passphrase here").unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    let r = report(&w.store);
    assert!(r.is_ok());
    assert_eq!(r.oidc_rows.len(), 3);
    drop(w.store);
    let store = Store::open(&w.path).unwrap();
    store
        .unseal(&Passphrase::from_bytes(b"another long passphrase here").unwrap())
        .unwrap();
    assert!(report(&store).is_ok());
}

// ---- restore ----

fn restored() -> (tempfile::TempDir, std::path::PathBuf, Store) {
    let w = world();
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let out = tempfile::tempdir_in(base).unwrap();
    std::fs::set_permissions(
        out.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let (file, _) = w.store.backup_into(out.path(), false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("restored.db");
    crate::restore::restore(&mut std::fs::File::open(file).unwrap(), &db).unwrap();
    let store = open(&db);
    (dir, db, store)
}

#[test]
fn a_restore_with_oidc_rows_is_reviewed_and_then_accepted() {
    let (_dir, db, store) = restored();
    let r = report(&store);
    assert!(r.restored);
    assert_eq!(r.oidc_proof, OidcProof::Restored);
    assert!(r.oidc_rows.iter().all(|x| x.state == OidcRowState::Current));
    let g = store
        .accept_access(r.generation.unwrap(), &r.fingerprint())
        .unwrap();
    assert!(g > r.generation.unwrap());
    drop(store);
    let again = open(&db);
    let after = report(&again);
    assert!(after.is_ok());
    assert_eq!(after.oidc_rows.len(), 3);
    // The evidence is cleared by the write.
    assert!(!after.restored);
}

#[test]
fn a_valid_row_put_into_a_restored_database_is_not_taken_as_current() {
    let w = world();
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let out = tempfile::tempdir_in(base).unwrap();
    std::fs::set_permissions(
        out.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let (file, _) = w.store.backup_into(out.path(), false).unwrap();
    // A second policy that the backup does not have, with a valid MAC.
    w.store.plant(|d| {
        let p = t::policy(0x78, id(ISSUER), "74", id(JOB), "refs/heads/dev");
        d.trust.insert(id(0x78), p);
    });
    let insert: String = w.store.with_conn_raw(|c| {
        c.query_row(
            "SELECT 'INSERT INTO oidc_trust VALUES (' || quote(id) || ',' || quote(issuer_id) || ',' \
             || quote(external_id) || ',' || quote(identity_id) || ',' || ref_kind || ',' || quote(ref_value) \
             || ',' || environment_kind || ',' || quote(environment_claim) || ',' || quote(environment) \
             || ',' || step_kind || ',' || quote(step_value) || ',' || quote(triggers) || ',' \
             || created_at || ',' || quote(mac) || ')' FROM oidc_trust WHERE ref_value = 'refs/heads/dev'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    });
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("restored.db");
    crate::restore::restore(&mut std::fs::File::open(file).unwrap(), &db).unwrap();
    edit(&db, &insert);
    let again = open(&db);
    let r = report(&again);
    assert!(r.restored);
    assert_ne!(r.oidc_proof, OidcProof::Restored);
    assert!(r.oidc_rows.iter().all(|x| x.state != OidcRowState::Current));
    let err = again.accept_access(r.generation.unwrap(), &r.fingerprint());
    assert!(matches!(err, Err(AccessError::OidcRowsChanged)), "{err:?}");
}

// ---- ca replace ----

#[test]
fn ca_replace_keeps_a_stored_active_job_and_its_rows() {
    use crate::access::ca::CaReplacePins;
    use crate::access::{CaKey, CaRecord, CaState};
    let w = world();
    let record = |ca_id: u32| CaRecord {
        ca_id,
        state: CaState::Active,
        cert_der: vec![0x30, 0x03, u8::try_from(ca_id).unwrap()],
        created_at: 1_800_000_000,
    };
    w.store
        .put_ca(&record(1), &CaKey::new(vec![0xc1; 64]))
        .unwrap();
    let plan = w.store.ca_replace_plan().unwrap();
    assert!(
        plan.identities_to_enroll_again.is_empty(),
        "a job has no certificate to replace"
    );
    let ids: Vec<u32> = plan.cas.iter().map(|c| c.ca_id).collect();
    let pins = CaReplacePins {
        old: vec![(1, "old-pin".to_owned())],
        new: "new-pin".to_owned(),
    };
    let out = w
        .store
        .ca_replace(&record(2), &CaKey::new(vec![0xc2; 64]), &ids, &pins)
        .unwrap();
    assert_eq!(out.identities_reset, 0);
    let jobs: Vec<_> = w
        .store
        .list_identities()
        .unwrap()
        .into_iter()
        .filter(|i| i.kind == IdentityKind::Job)
        .collect();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].status, crate::access::IdentityStatus::Active);
    drop(w.store);
    let again = open(&w.path);
    let r = report(&again);
    assert!(r.is_ok(), "{:?}", r.failed_rows);
    assert_eq!(r.oidc_rows.len(), 3);
}

// ---- removal ----

#[test]
fn removing_a_failed_row_signs_nothing_and_accept_takes_the_rest() {
    let w = at_rest(
        world(),
        "UPDATE oidc_trust SET ref_value = 'refs/heads/dev'",
    );
    let r = report(&w.store);
    assert!(is_failed(&w.store));
    assert_eq!(r.oidc_proof, OidcProof::StoredSet);
    let integrity_before = integrity_row(&w.store);
    let rid = row_id(&r, Table::OidcTrust);
    let what = OidcRemoval::Rows(vec![rid]);
    let p = plan(&w.store, &what);
    assert_eq!(p.rows.len(), 1);
    assert!(p.rows[0].named);
    let out = w.store.remove_oidc_rows(&what, &p).unwrap();
    assert_eq!(out.removed, 1);
    // Nothing is signed: the integrity row is the one of before, and the check still fails.
    assert_eq!(integrity_row(&w.store), integrity_before);
    assert!(is_failed(&w.store));
    let after = report(&w.store);
    assert!(!after.is_ok());
    assert_eq!(after.oidc_proof, OidcProof::Reference);
    assert_eq!(after.oidc_rows.len(), 2);
    assert!(
        after
            .oidc_rows
            .iter()
            .all(|x| x.state == OidcRowState::Current)
    );
    // The removal is audited without the row's content.
    let events = w.store.audit_events(50).unwrap();
    let e = events
        .iter()
        .find(|e| e.action == "access.oidc_remove")
        .unwrap();
    assert!(e.detail.contains(&rid.to_string()));
    assert!(!e.detail.contains("refs/heads"));
    // Only `accept` makes the rest valid.
    w.store
        .accept_access(after.generation.unwrap(), &after.fingerprint())
        .unwrap();
    assert!(report(&w.store).is_ok());
    drop(w.store);
    assert!(report(&open(&w.path)).is_ok());
}

/// The integrity row as stored: generation, set MAC, evidence.
pub(super) fn integrity_row(store: &Store) -> (i64, String, String) {
    store.with_conn_raw(|c| {
        c.query_row(
            "SELECT generation, quote(set_mac), quote(restored_set_mac) FROM access_integrity",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    })
}

#[test]
fn removing_an_issuer_takes_its_mappings_and_policies_along_and_lists_them() {
    let w = at_rest(world(), "UPDATE oidc_issuers SET skew = 61");
    let r = report(&w.store);
    let what = OidcRemoval::Rows(vec![row_id(&r, Table::OidcIssuers)]);
    let p = plan(&w.store, &what);
    assert_eq!(p.rows.len(), 3);
    assert_eq!(p.rows.iter().filter(|x| x.named).count(), 1);
    let out = w.store.remove_oidc_rows(&what, &p).unwrap();
    assert_eq!(out.removed, 3);
    assert!(is_failed(&w.store));
    let after = report(&w.store);
    assert!(after.oidc_rows.is_empty());
    assert_eq!(after.oidc_proof, OidcProof::NoRows);
    w.store
        .accept_access(after.generation.unwrap(), &after.fingerprint())
        .unwrap();
    assert!(report(&w.store).is_ok());
}

#[test]
fn removal_is_refused_unless_the_check_failed_or_the_plan_is_stale() {
    let w = world();
    let r = report(&w.store);
    let rid = row_id(&r, Table::OidcTrust);
    let err = w.store.plan_oidc_removal(&OidcRemoval::Rows(vec![rid]));
    assert!(matches!(
        err,
        Err(AccessError::OidcRemoval(OidcRemovalError::CheckNotFailed))
    ));
    let w = at_rest(w, "UPDATE oidc_trust SET ref_value = 'refs/heads/dev'");
    let r = report(&w.store);
    let rid = row_id(&r, Table::OidcTrust);
    assert!(matches!(
        w.store.plan_oidc_removal(&OidcRemoval::Rows(vec![])),
        Err(AccessError::OidcRemoval(OidcRemovalError::NothingNamed))
    ));
    let unknown: OidcRowId = "oidc_trust:0000000000000000".parse().unwrap();
    assert!(matches!(
        w.store.plan_oidc_removal(&OidcRemoval::Rows(vec![unknown])),
        Err(AccessError::OidcRemoval(OidcRemovalError::UnknownRow))
    ));
    // Not in doubt: the stored set proves the rows.
    assert!(matches!(
        w.store.plan_oidc_removal(&OidcRemoval::AllInDoubt),
        Err(AccessError::OidcRemoval(OidcRemovalError::NoRowInDoubt))
    ));
    let what = OidcRemoval::Rows(vec![rid]);
    let p = plan(&w.store, &what);
    // The rows change between the list and the removal.
    live(&w, "UPDATE oidc_trust SET ref_value = 'refs/heads/other'");
    let _ = report(&w.store);
    let stale = w.store.remove_oidc_rows(&what, &p);
    assert!(
        matches!(
            stale,
            Err(AccessError::OidcRemoval(
                OidcRemovalError::PlanChanged | OidcRemovalError::UnknownRow
            ))
        ),
        "{stale:?}"
    );
}

/// Every row of the tables 1 to 7, every column, as text; an error is a failure of the test.
pub(super) fn dump_other_tables(c: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    for table in [
        "certificate_authorities",
        "identities",
        "access_rules",
        "protected_environments",
        "certificates",
        "enrollment_tokens",
        "variable_lifecycle",
    ] {
        let columns: Vec<String> = c
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap()
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(!columns.is_empty(), "{table}");
        let expr = columns
            .iter()
            .map(|col| format!("quote({col})"))
            .collect::<Vec<_>>()
            .join(" || ',' || ");
        let mut rows: Vec<String> = c
            .prepare(&format!("SELECT {expr} FROM {table}"))
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows.sort();
        out.push(format!("{table}: {} row(s): {rows:?}", rows.len()));
    }
    out
}

/// A runner, rules, a protected environment, a CA and an unused token: data in every table
/// that a removal must not touch.
pub(super) fn add_other_data(store: &Store) {
    use crate::access::{CaKey, CaRecord, CaState, Pattern, Rule};
    store
        .put_ca(
            &CaRecord {
                ca_id: 1,
                state: CaState::Active,
                cert_der: vec![0x30, 0x03, 1],
                created_at: 1_800_000_000,
            },
            &CaKey::new(vec![0xa1; 64]),
        )
        .unwrap();
    let runner = seraf_core::IdentityName::new("runner-1").unwrap();
    store
        .create_identity(&runner, IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &runner,
            [7; 10],
            &[9; 32],
            IdentityKind::Runner,
            1_800_000_000,
            1_800_000_900,
        )
        .unwrap();
    let web = seraf_core::RepositorySlug::new("web").unwrap();
    store
        .add_rule(&runner, &Rule::Repository(Pattern::Exact(web.clone())))
        .unwrap();
    store
        .set_environment_protected(
            &web,
            &seraf_core::EnvironmentName::new("prod").unwrap(),
            true,
        )
        .unwrap();
    // A machine with a certificate.
    let machine = seraf_core::IdentityName::new("machine-0").unwrap();
    store
        .create_identity(&machine, IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &machine,
            [6; 10],
            &[9; 32],
            IdentityKind::Runner,
            1_800_000_000,
            1_800_000_900,
        )
        .unwrap();
    store
        .complete_enrollment(
            [6; 10],
            &crate::access::NewCertificate {
                serial: [6; 16],
                ca_id: 1,
                issued_at: 1_800_000_000,
                not_after: 1_800_086_400,
            },
            1_800_000_000,
            "127.0.0.1:4000".parse().unwrap(),
        )
        .unwrap();
    // A variable with an expiry.
    store.plant(|d| {
        let key = crate::access::snapshot::LifecycleKey {
            scope: 1,
            repository: String::new(),
            environment: String::new(),
            name: "TOKEN".to_owned(),
        };
        d.lifecycle.insert(
            key.clone(),
            crate::access::snapshot::LifecycleRow {
                key,
                enabled: true,
                expires_at: Some(1_900_000_000),
                remind_mask: 0,
                updated_at: 1,
            },
        );
    });
}

#[test]
fn removing_every_row_in_doubt_leaves_the_other_tables_untouched() {
    let w = world();
    add_other_data(&w.store);
    // The old copy of the policy comes back with a valid MAC while the server is stopped.
    let old = row_sql(&w.store, "oidc_trust", "1 = 1");
    w.store.plant(|d| {
        d.trust.get_mut(&id(POLICY)).unwrap().git_ref =
            RefCondition::Exact("refs/heads/dev".to_owned());
    });
    let before = w.store.with_conn_raw(dump_other_tables);
    assert!(
        before.iter().all(|t| !t.contains(": 0 row(s)")),
        "{before:?}"
    );
    let w = at_rest(w, &old);
    let again = &w.store;
    let r = report(again);
    assert_eq!(r.oidc_proof, OidcProof::Unproven);
    let p = plan(again, &OidcRemoval::AllInDoubt);
    again
        .remove_oidc_rows(&OidcRemoval::AllInDoubt, &p)
        .unwrap();
    assert_eq!(again.with_conn_raw(dump_other_tables), before);
}

/// The SQL that puts back the rows of `table` where `cond` holds, with every column.
pub(super) fn row_sql(store: &Store, table: &str, cond: &str) -> String {
    let rows = rows_sql(store, table, cond);
    assert!(!rows.is_empty(), "{table} {cond}");
    rows.join(" ")
}

/// One `INSERT OR REPLACE` per row of `table` where `cond` holds; none if there is no such row.
pub(super) fn rows_sql(store: &Store, table: &str, cond: &str) -> Vec<String> {
    store.with_conn_raw(|c| {
        let columns: Vec<String> = c
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap()
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let expr = columns
            .iter()
            .map(|col| format!("quote({col})"))
            .collect::<Vec<_>>()
            .join(" || ',' || ");
        let list = columns.join(", ");
        let rows: Vec<String> = c
            .prepare(&format!(
                "SELECT 'INSERT OR REPLACE INTO {table} ({list}) VALUES (' || {expr} || ');' FROM {table} WHERE {cond}"
            ))
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows
    })
}

// ---- removal never widens access ----

/// What a token gets from a set of policies: nothing, or a job and an environment. Two policies
/// that match with different results leave nothing (the token is refused).
fn decide(
    set: &[TrustRow],
    ref_name: &str,
    claim: Option<&str>,
) -> Option<(IdentityId, Option<String>)> {
    let mut found: Option<(IdentityId, Option<String>)> = None;
    for p in set {
        let ref_ok = match &p.git_ref {
            RefCondition::NotNamed | RefCondition::Any => true,
            RefCondition::Exact(v) => v == ref_name,
            RefCondition::Prefix(v) => ref_name.starts_with(v.as_str()),
        };
        let (env_ok, env) = match (&p.environment, claim) {
            (EnvironmentCondition::Absent, None) => (true, None),
            (
                EnvironmentCondition::Exact {
                    claim: c,
                    environment,
                },
                Some(v),
            ) if c == v => (true, Some(environment.as_str().to_owned())),
            (EnvironmentCondition::Absent, Some(_)) | (EnvironmentCondition::Exact { .. }, _) => {
                (false, None)
            }
            (EnvironmentCondition::Any, v) => (true, v.map(str::to_owned)),
        };
        if ref_ok && env_ok {
            let result = (p.identity_id, env);
            match &found {
                None => found = Some(result),
                Some(f) if *f == result => {}
                Some(_) => return None,
            }
        }
    }
    found
}

/// The policies of the access data in the database after a removal, as the load reads them.
fn policies_in_database(store: &Store) -> Vec<TrustRow> {
    store
        .with_unsealed(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            Ok(crate::access::snapshot::load(conn, &key)?
                .data
                .trust
                .into_values()
                .collect())
        })
        .unwrap()
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]

    /// The set is removed by the store's own removal, from a store whose check failed; the
    /// policies include prefixes that contain each other and exact refs under them.
    #[test]
    fn removing_policies_from_a_valid_set_never_widens_access(
        specs in proptest::collection::vec((0_u8..6, 0_u8..3, 0_u8..2), 1..7),
        mask in 0_u32..64,
    ) {
        let refs = ["refs/heads/a", "refs/heads/b/", "refs/tags/v", "refs/heads/b/x", "refs/heads/"];
        let mut all: Vec<TrustRow> = Vec::new();
        for (i, (r, e, who)) in specs.iter().enumerate() {
            let mut p = t::policy(0x10 + u8::try_from(i).unwrap(), id(ISSUER), "74", id(JOB + who), "refs/heads/a");
            p.git_ref = match r {
                0 => RefCondition::Exact(refs[0].to_owned()),
                1 => RefCondition::Prefix(refs[1].to_owned()),
                2 => RefCondition::Exact(refs[2].to_owned()),
                3 => RefCondition::Exact(refs[3].to_owned()),
                4 => RefCondition::Prefix(refs[4].to_owned()),
                _ => RefCondition::Any,
            };
            p.environment = match e {
                0 => EnvironmentCondition::Any,
                1 => t::exact_env("Prod", "production"),
                _ => EnvironmentCondition::Absent,
            };
            all.push(p);
        }
        // Keep only a valid set: no two policies overlap with different results.
        let mut valid: Vec<TrustRow> = Vec::new();
        for p in all {
            if valid.iter().all(|q| links::same_result(q, &p) || !links::policies_overlap(q, &p)) {
                valid.push(p);
            }
        }
        // The store holds the whole valid set; its check fails because of an issuer row.
        let w = world();
        w.store.plant(|d| {
            d.trust.clear();
            d.identities.insert(id(JOB + 1), t::job_row(JOB + 1, "ci-job-2"));
            for p in &valid {
                d.trust.insert(p.id, p.clone());
            }
        });
        let w = at_rest(w, "UPDATE oidc_issuers SET skew = 61");
        let r = report(&w.store);
        let doomed: Vec<OidcRowId> = valid
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, p)| {
                r.oidc_rows
                    .iter()
                    .find(|x| x.table == Table::OidcTrust && *x.key == p.id.to_string())
                    .unwrap()
                    .safe_id
                    .parse()
                    .unwrap()
            })
            .collect();
        if !doomed.is_empty() {
            let what = OidcRemoval::Rows(doomed);
            let p = plan(&w.store, &what);
            // A valid set has no policy that could take over from a removed one.
            proptest::prop_assert!(p.would_apply.is_empty());
            w.store.remove_oidc_rows(&what, &p).unwrap();
        }
        let subset = policies_in_database(&w.store);
        for ref_name in ["refs/heads/a", "refs/heads/b/x", "refs/heads/b/", "refs/tags/v", "refs/heads/z"] {
            for claim in [None, Some("Prod"), Some("Other")] {
                let whole = decide(&valid, ref_name, claim);
                let part = decide(&subset, ref_name, claim);
                proptest::prop_assert!(part.is_none() || part == whole, "{ref_name} {claim:?}");
            }
        }
    }
}
