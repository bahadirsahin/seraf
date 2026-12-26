//! Tests of the access operations: identities, rules, reads, authentication,
//! renewal, enrollment, CA storage and the integrity of the access data.
//!
//! The MAC encodings have their known-answer tests in `integrity.rs`, the policy
//! tables in `policy.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::assert_is_empty
)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use rusqlite::Connection;
use seraf_core::{
    Context, EnvironmentName, IdentityId, IdentityKind, IdentityName, RepositorySlug, Scope,
    SecretValue, VariableName,
};

use super::policy::Pattern;
use super::snapshot::AccessSnapshot;
use super::*;
use crate::audit::AuditOutcome;
use crate::kdf::KdfParams;
use crate::passphrase::Passphrase;
use crate::recovery::RecoveryKey;
use crate::variables::{Target, Variable};

mod bounded_cases;
mod lifecycle_cases;
mod list_cases;
mod refusal_cases;
mod reset_keeps_cases;

const T0: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const PASS: &[u8] = b"correct horse battery staple";

fn peer() -> SocketAddr {
    "127.0.0.1:4000".parse().unwrap()
}

fn pass() -> Passphrase {
    Passphrase::from_bytes(PASS).unwrap()
}

fn new_store() -> Store {
    let store = Store::open_in_memory().unwrap();
    store
        .initialize(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store
}

fn file_store(path: &Path) -> Store {
    let store = Store::open(path).unwrap();
    store
        .initialize(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store
}

fn reopen(path: &Path) -> Store {
    let store = Store::open(path).unwrap();
    store.unseal(&pass()).unwrap();
    store
}

fn n(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}
fn repo(s: &str) -> RepositorySlug {
    RepositorySlug::new(s).unwrap()
}
fn envn(s: &str) -> EnvironmentName {
    EnvironmentName::new(s).unwrap()
}
fn var(s: &str) -> VariableName {
    VariableName::new(s).unwrap()
}
fn ctx(r: &str, e: Option<&str>) -> Context {
    Context {
        repository: repo(r),
        environment: e.map(envn),
    }
}
fn val(s: &str) -> SecretValue {
    SecretValue::new(s.to_owned()).unwrap()
}

fn snap(store: &Store) -> Arc<AccessSnapshot> {
    match &*store.access.read().unwrap() {
        AccessState::Ready(s) => Arc::clone(s),
        _ => panic!("the access data is not verified"),
    }
}

fn generation(store: &Store) -> u64 {
    match store.access_status() {
        AccessStatus::Verified { generation } => generation,
        AccessStatus::Empty => 0,
        other => panic!("unexpected status {other:?}"),
    }
}

fn exec(store: &Store, sql: &str) {
    store.with_conn_raw(|c| c.execute_batch(sql).unwrap());
}

fn count(store: &Store, sql: &str) -> i64 {
    store.with_conn_raw(|c| c.query_row(sql, [], |r| r.get(0)).unwrap())
}

fn blob_hex(store: &Store, sql: &str) -> String {
    let bytes: Vec<u8> = store.with_conn_raw(|c| c.query_row(sql, [], |r| r.get(0)).unwrap());
    format!("X'{}'", snapshot::hex(&bytes))
}

fn audit_actions(store: &Store, action: &str) -> Vec<crate::AuditEvent> {
    store
        .audit_events(1000)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == action)
        .collect()
}

fn add_ca(store: &Store, ca_id: u32, state: CaState) {
    let record = CaRecord {
        ca_id,
        state,
        cert_der: vec![0x30, 0x03, ca_id.to_le_bytes()[0]],
        created_at: T0,
    };
    let key = CaKey::new(vec![0xa0 + ca_id.to_le_bytes()[0]; 64]);
    if state == CaState::Next {
        // Only a rotate makes a next CA.
        let ids: Vec<u32> = store
            .ca_records()
            .unwrap()
            .iter()
            .map(|c| c.ca_id)
            .collect();
        let pins = crate::CaReplacePins {
            old: ids.iter().map(|i| (*i, format!("sha256:{i}"))).collect(),
            new: format!("sha256:{ca_id}"),
        };
        store.ca_rotate(&record, &key, &ids, &pins).unwrap();
    } else {
        store.put_ca(&record, &key).unwrap();
    }
}

fn cert(serial: u8, now: i64) -> NewCertificate {
    NewCertificate {
        serial: [serial; 16],
        ca_id: 1,
        issued_at: now,
        not_after: now + 30 * DAY,
    }
}

fn presented(info: &IdentityInfo, serial: u8, now: i64) -> PresentedCertificate {
    PresentedCertificate {
        identity: info.id,
        kind: info.kind,
        serial: [serial; 16],
        not_after: cert(serial, now).not_after,
        issuer_fingerprint: ca_certificate_fingerprint(&[0x30, 0x03, 1]),
    }
}

/// Creates the identity if needed, makes a token for it and enrolls with `serial`.
fn enroll(
    store: &Store,
    name: &str,
    kind: IdentityKind,
    serial: u8,
    now: i64,
) -> PresentedCertificate {
    if store
        .list_identities()
        .unwrap()
        .iter()
        .all(|i| i.name != n(name))
    {
        store.create_identity(&n(name), kind).unwrap();
    }
    store
        .put_enrollment_token(&n(name), [serial; 10], &[9; 32], kind, now, now + 900)
        .unwrap();
    let info = store
        .complete_enrollment([serial; 10], &cert(serial, now), now, peer())
        .unwrap();
    presented(&info, serial, now)
}

fn env_rule(r: Option<&str>, e: Option<&str>, allow: bool) -> Rule {
    Rule::Environment {
        repository: r.map_or(Pattern::Any, |s| Pattern::Exact(repo(s))),
        environment: e.map_or(Pattern::Any, |s| Pattern::Exact(envn(s))),
        allow_protected: allow,
    }
}

fn repo_rule(r: &str) -> Rule {
    Rule::Repository(Pattern::Exact(repo(r)))
}

/// A store with rows in all six tables: a CA (and a second one), a runner `r1` and a
/// personal identity `p1` (both enrolled), a pending runner `r2` and `r3` with unused
/// tokens, rules, and two protected environments.
fn populated() -> Store {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    add_ca(&store, 2, CaState::Next);
    enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    enroll(&store, "p1", IdentityKind::Personal, 2, T0);
    for (name, token) in [("r2", 0x71_u8), ("r3", 0x72)] {
        store
            .create_identity(&n(name), IdentityKind::Runner)
            .unwrap();
        store
            .put_enrollment_token(
                &n(name),
                [token; 10],
                &[8; 32],
                IdentityKind::Runner,
                T0,
                T0 + 900,
            )
            .unwrap();
    }
    for rule in [
        Rule::Global,
        repo_rule("web"),
        repo_rule("api"),
        env_rule(Some("web"), Some("prod"), true),
    ] {
        store.add_rule(&n("r1"), &rule).unwrap();
    }
    store.add_rule(&n("p1"), &repo_rule("web")).unwrap();
    store
        .set_environment_protected(&repo("web"), &envn("prod"), true)
        .unwrap();
    store
        .set_environment_protected(&repo("web"), &envn("stage"), true)
        .unwrap();
    assert!(store.verify_access().unwrap().is_ok());
    store
}

// ---- 3. identities ----

#[test]
fn identities_are_created_listed_revoked_and_deleted() {
    let store = new_store();
    assert_eq!(store.access_status(), AccessStatus::Empty);
    add_ca(&store, 1, CaState::Active);
    let info = store
        .create_identity(&n("ci-1"), IdentityKind::Runner)
        .unwrap();
    assert_eq!(info.status, IdentityStatus::Pending);
    assert_eq!(info.kind, IdentityKind::Runner);
    assert!(matches!(
        store.create_identity(&n("ci-1"), IdentityKind::Personal),
        Err(AccessError::IdentityExists)
    ));
    store
        .create_identity(&n("alice"), IdentityKind::Personal)
        .unwrap();
    let listed = store.list_identities().unwrap();
    assert_eq!(
        listed.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
        ["alice", "ci-1"]
    );

    // Revoke keeps the rules, kills certificates and the unused token.
    let cert = enroll(&store, "ci-1", IdentityKind::Runner, 5, T0);
    store.add_rule(&n("ci-1"), &repo_rule("web")).unwrap();
    store
        .put_enrollment_token(
            &n("ci-1"),
            [6; 10],
            &[1; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store.revoke_identity(&n("ci-1")).unwrap();
    let after = store.list_identities().unwrap();
    assert_eq!(after[1].status, IdentityStatus::Revoked);
    assert_eq!(store.list_rules(Some(&n("ci-1"))).unwrap().len(), 1);
    assert!(store.enrollment_token([6; 10]).unwrap().is_none());
    assert!(matches!(
        store.authenticate(&cert, T0 + 10, peer()),
        Err(AccessError::Unauthenticated(AuthFailure::Revoked))
    ));
    assert!(matches!(
        store.revoke_identity(&n("nobody")),
        Err(AccessError::NoSuchIdentity)
    ));

    // Delete removes the children first, and the set MAC still verifies.
    store.delete_identity(&n("ci-1")).unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM access_rules"), 0);
    assert_eq!(count(&store, "SELECT count(*) FROM certificates"), 0);
    assert_eq!(count(&store, "SELECT count(*) FROM enrollment_tokens"), 0);
    assert_eq!(count(&store, "SELECT count(*) FROM identities"), 1);
    assert!(store.verify_access().unwrap().is_ok());
    assert!(matches!(
        store.delete_identity(&n("ci-1")),
        Err(AccessError::NoSuchIdentity)
    ));
}

#[test]
fn delete_identity_if_removes_only_the_expected_empty_identity() {
    let store = new_store();
    let first = store
        .create_identity(&n("ci-1"), IdentityKind::Runner)
        .unwrap();
    // A token goes with it; a match with nothing attached deletes.
    store
        .put_enrollment_token(
            &n("ci-1"),
            [6; 10],
            &[1; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store.delete_identity_if(&n("ci-1"), first.id).unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM identities"), 0);
    assert_eq!(count(&store, "SELECT count(*) FROM enrollment_tokens"), 0);
    assert!(store.verify_access().unwrap().is_ok());
    assert!(
        store
            .audit_events(20)
            .unwrap()
            .iter()
            .any(|e| e.action == "identity.delete")
    );
    assert!(matches!(
        store.delete_identity_if(&n("ci-1"), first.id),
        Err(AccessError::NoSuchIdentity)
    ));

    // The name was removed and added again: the old id no longer matches.
    let second = store
        .create_identity(&n("ci-1"), IdentityKind::Runner)
        .unwrap();
    assert_ne!(first.id, second.id);
    assert!(matches!(
        store.delete_identity_if(&n("ci-1"), first.id),
        Err(AccessError::IdentityInUse)
    ));
    assert_eq!(count(&store, "SELECT count(*) FROM identities"), 1);

    // A rule attached: nothing is deleted.
    store.add_rule(&n("ci-1"), &repo_rule("web")).unwrap();
    assert!(matches!(
        store.delete_identity_if(&n("ci-1"), second.id),
        Err(AccessError::IdentityInUse)
    ));
    assert_eq!(count(&store, "SELECT count(*) FROM identities"), 1);
    assert_eq!(count(&store, "SELECT count(*) FROM access_rules"), 1);

    // A certificate attached: nothing is deleted either.
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    enroll(&store, "ci-2", IdentityKind::Runner, 5, T0);
    let ci2 = store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name == n("ci-2"))
        .unwrap();
    assert!(matches!(
        store.delete_identity_if(&n("ci-2"), ci2.id),
        Err(AccessError::IdentityInUse)
    ));
    assert_eq!(count(&store, "SELECT count(*) FROM certificates"), 1);
}

#[test]
fn delete_identity_if_bumps_the_generation_and_survives_a_reseal() {
    let store = new_store();
    let info = store
        .create_identity(&n("ci-1"), IdentityKind::Runner)
        .unwrap();
    // With a pending token, so the reseal also covers the token rows going away.
    store
        .put_enrollment_token(
            &n("ci-1"),
            [7; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    let before = generation(&store);
    store.delete_identity_if(&n("ci-1"), info.id).unwrap();
    assert_eq!(generation(&store), before + 1);
    store.seal();
    store.unseal(&pass()).unwrap();
    assert!(store.verify_access().unwrap().is_ok());
    assert_eq!(generation(&store), before + 1);
    // A refusal changes nothing, not even the generation.
    let again = store
        .create_identity(&n("ci-1"), IdentityKind::Runner)
        .unwrap();
    let g = generation(&store);
    assert!(store.delete_identity_if(&n("ci-1"), info.id).is_err());
    assert_eq!(generation(&store), g);
    assert!(store.delete_identity_if(&n("ci-1"), again.id).is_ok());
}

#[test]
fn the_first_change_writes_generation_one_and_each_change_adds_one() {
    let store = new_store();
    assert_eq!(generation(&store), 0);
    store
        .create_identity(&n("a"), IdentityKind::Runner)
        .unwrap();
    assert_eq!(generation(&store), 1);
    store
        .create_identity(&n("b"), IdentityKind::Runner)
        .unwrap();
    assert_eq!(generation(&store), 2);
    let events = audit_actions(&store, "identity.create");
    assert!(events[0].detail.ends_with("generation 2"));
    assert!(events[1].detail.ends_with("generation 1"));
    assert_eq!(events[0].actor, "container");
}

// ---- 4. rules ----

#[test]
fn rules_are_idempotent_and_can_change_allow_protected() {
    let store = new_store();
    store
        .create_identity(&n("r"), IdentityKind::Runner)
        .unwrap();
    let rule = env_rule(Some("web"), Some("prod"), false);
    assert_eq!(store.add_rule(&n("r"), &rule).unwrap(), RuleChange::Added);
    let before_gen = generation(&store);
    assert_eq!(
        store.add_rule(&n("r"), &rule).unwrap(),
        RuleChange::Unchanged
    );
    assert_eq!(
        generation(&store),
        before_gen,
        "an unchanged rule writes nothing"
    );
    let allowing = env_rule(Some("web"), Some("prod"), true);
    assert_eq!(
        store.add_rule(&n("r"), &allowing).unwrap(),
        RuleChange::Updated
    );
    assert_eq!(
        store.list_rules(None).unwrap(),
        [RuleInfo {
            identity: n("r"),
            rule: allowing.clone(),
            verified: true
        }]
    );
    // The flag is not part of the rule's identity when removing it.
    assert!(store.remove_rule(&n("r"), &rule).unwrap());
    assert!(!store.remove_rule(&n("r"), &rule).unwrap());
    assert!(matches!(
        store.add_rule(&n("nobody"), &rule),
        Err(AccessError::NoSuchIdentity)
    ));
    assert!(store.verify_access().unwrap().is_ok());
}

#[test]
fn the_rule_table_rejects_malformed_rows() {
    let store = new_store();
    store
        .create_identity(&n("r"), IdentityKind::Runner)
        .unwrap();
    let insert = |kind: i64, repository: &str, environment: &str, allow: i64| {
        store.with_conn_raw(|c| {
            c.execute(
                "INSERT INTO access_rules (identity_id, kind, repository, environment, \
                 allow_protected, created_at, mac) \
                 VALUES ((SELECT id FROM identities), ?1, ?2, ?3, ?4, 0, zeroblob(32))",
                rusqlite::params![kind, repository, environment, allow],
            )
        })
    };
    assert!(insert(1, "web", "", 0).is_err(), "global with a repository");
    assert!(insert(1, "", "", 1).is_err(), "global with allow_protected");
    assert!(
        insert(2, "", "", 0).is_err(),
        "repository rule without a repository"
    );
    assert!(
        insert(2, "web", "prod", 0).is_err(),
        "repository rule with an environment"
    );
    assert!(
        insert(2, "web", "", 1).is_err(),
        "repository rule with allow_protected"
    );
    assert!(
        insert(3, "web", "", 0).is_err(),
        "environment rule without an environment"
    );
    assert!(insert(3, "", "prod", 0).is_err());
    assert!(insert(4, "web", "", 0).is_err());
    assert!(insert(3, "web", "prod", 2).is_err());
    assert!(insert(3, "web", "prod", 1).is_ok());
    assert!(insert(3, "web", "prod", 0).is_err(), "the same rule twice");
}

// ---- 7, 8, 9. reads ----

struct Fixture {
    store: Store,
    principal: Principal,
}

/// Variables: global `G_ONLY` and `BOTH`; repository `web`: `R1` (two versions), `BOTH`,
/// secured `S_WEB`; environment `web/dev`: `E1`; global secured `S_GLOBAL`.
fn with_variables(rules: &[Rule]) -> Fixture {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "reader", IdentityKind::Runner, 1, T0);
    for rule in rules {
        store.add_rule(&n("reader"), rule).unwrap();
    }
    let web = store.ensure_repository(&repo("web")).unwrap();
    let dev = store.ensure_environment(&web, &envn("dev")).unwrap();
    let set = |t: &Target, name: &str, value: &str, secured: bool| {
        store
            .set_variable(t, &var(name), &val(value), secured)
            .unwrap();
    };
    set(&Target::Global, "G_ONLY", "global-only", false);
    set(&Target::Global, "BOTH", "from-global", false);
    set(&Target::Global, "S_GLOBAL", "secret-global", true);
    set(&Target::Repository(web.clone()), "R1", "first", false);
    set(&Target::Repository(web.clone()), "R1", "second", false);
    set(&Target::Repository(web.clone()), "BOTH", "from-repo", false);
    set(&Target::Repository(web), "S_WEB", "secret-web", true);
    set(&Target::Environment(dev), "E1", "dev-value", false);
    let principal = store.authenticate(&cert, T0 + 1, peer()).unwrap();
    Fixture { store, principal }
}

fn names(vars: &[Variable]) -> Vec<&str> {
    vars.iter().map(|v| v.name.as_str()).collect()
}

#[test]
fn a_denied_context_gets_one_answer_and_never_touches_the_variables() {
    let f = with_variables(&[repo_rule("web")]);
    f.store
        .set_environment_protected(&repo("web"), &envn("prod"), true)
        .unwrap();
    f.store
        .add_rule(&n("reader"), &env_rule(Some("web"), None, false))
        .unwrap();
    // Nothing may look at the variables table from here on.
    exec(&f.store, "ALTER TABLE variables RENAME TO variables_hidden");
    let denied = [
        ctx("other", None),
        ctx("other", Some("dev")),
        ctx("web-not-created", Some("nope")),
        ctx("web", Some("prod")),
    ];
    let mut answers = Vec::new();
    for c in &denied {
        let e1 = f
            .store
            .read_variable(&f.principal, c, &var("R1"), None, peer())
            .unwrap_err();
        let e2 = f
            .store
            .read_variable(&f.principal, c, &var("NOPE"), None, peer())
            .unwrap_err();
        let e3 = f
            .store
            .read_variables(&f.principal, c, true, &[], peer())
            .unwrap_err();
        let e4 = f
            .store
            .read_variable_names(&f.principal, c, peer())
            .unwrap_err();
        for e in [&e1, &e2, &e3, &e4] {
            assert!(matches!(e, AccessError::ContextDenied(_)), "{e:?}");
        }
        answers.push(e1.to_string());
        assert!(answers.iter().all(|a| *a == e1.to_string()));
        assert_eq!(e2.to_string(), e1.to_string());
    }
    // The reason is for the audit log only, and the protected one is recorded exactly.
    let events = audit_actions(&f.store, "access.denied");
    assert!(!events.is_empty());
    assert!(
        events
            .iter()
            .all(|e| e.actor == "identity:reader" && e.outcome == AuditOutcome::Denied)
    );
    assert!(events.iter().any(|e| e.detail.contains("no matching rule")));
    assert!(
        events
            .iter()
            .any(|e| e.detail.contains("environment is protected"))
    );
    for text in &answers {
        assert!(!text.contains("protected"));
        assert!(!text.contains("other"));
    }
    // Throttled: at most one entry a minute per identity and reason.
    assert_eq!(
        events
            .iter()
            .filter(|e| e.detail.contains("no matching rule"))
            .count(),
        1
    );
}

#[test]
fn globals_need_the_global_rule_and_a_hidden_secured_winner_has_no_fallback() {
    let without = with_variables(&[repo_rule("web")]);
    let c = ctx("web", None);
    let seen = without
        .store
        .read_variables(&without.principal, &c, true, &[], peer())
        .unwrap();
    assert_eq!(names(&seen), ["BOTH", "R1", "S_WEB"]);
    assert_eq!(seen[0].value.expose_secret(), "from-repo");
    assert_eq!(seen[0].scope, Scope::Repository);
    // A name defined only globally looks the same as a missing one.
    let g = without
        .store
        .read_variable(&without.principal, &c, &var("G_ONLY"), None, peer());
    let missing = without
        .store
        .read_variable(&without.principal, &c, &var("NOPE"), None, peer());
    assert!(matches!((g, missing), (Ok(None), Ok(None))));

    let with = with_variables(&[Rule::Global, repo_rule("web")]);
    let seen = with
        .store
        .read_variables(&with.principal, &c, true, &[], peer())
        .unwrap();
    assert_eq!(names(&seen), ["BOTH", "G_ONLY", "R1", "S_GLOBAL", "S_WEB"]);
    let plain = with
        .store
        .read_variables(&with.principal, &c, false, &[], peer())
        .unwrap();
    assert_eq!(names(&plain), ["BOTH", "G_ONLY", "R1"]);
    assert_eq!(
        with.store
            .read_variable_names(&with.principal, &c, peer())
            .unwrap()
            .len(),
        5
    );

    // A secured winner hides the name even though a plain global definition exists.
    with.store
        .set_variable(
            &Target::Repository(with.store.find_repository(&repo("web")).unwrap().unwrap()),
            &var("G_ONLY"),
            &val("shadow"),
            true,
        )
        .unwrap();
    let plain = with
        .store
        .read_variables(&with.principal, &c, false, &[], peer())
        .unwrap();
    assert_eq!(names(&plain), ["BOTH", "R1"]);
    assert!(
        without
            .store
            .read_variable_names(&without.principal, &c, peer())
            .unwrap()
            .iter()
            .all(|i| i.name.as_str() != "G_ONLY")
    );
}

#[test]
fn versions_and_name_filters() {
    let f = with_variables(&[Rule::Global, repo_rule("web")]);
    let c = ctx("web", None);
    let read = |version| {
        f.store
            .read_variable(&f.principal, &c, &var("R1"), version, peer())
            .unwrap()
    };
    assert_eq!(read(None).unwrap().value.expose_secret(), "second");
    assert_eq!(read(Some(1)).unwrap().value.expose_secret(), "first");
    assert_eq!(read(Some(2)).unwrap().version, 2);
    assert!(read(Some(3)).is_none());
    assert!(
        f.store
            .read_variable(&f.principal, &c, &var("R1"), Some(0), peer())
            .unwrap()
            .is_none()
    );

    let only = f
        .store
        .read_variables(&f.principal, &c, false, &[var("R1"), var("G_ONLY")], peer())
        .unwrap();
    assert_eq!(names(&only), ["G_ONLY", "R1"]);
    // The filter never changes which definition wins, or what is hidden.
    let only = f
        .store
        .read_variables(
            &f.principal,
            &c,
            false,
            &[var("S_WEB"), var("BOTH")],
            peer(),
        )
        .unwrap();
    assert_eq!(names(&only), ["BOTH"]);
    assert_eq!(only[0].value.expose_secret(), "from-repo");
}

#[test]
fn environment_contexts_resolve_environment_over_repository_over_global() {
    let f = with_variables(&[Rule::Global, env_rule(Some("web"), Some("dev"), false)]);
    let c = ctx("web", Some("dev"));
    let seen = f
        .store
        .read_variables(&f.principal, &c, true, &[], peer())
        .unwrap();
    assert_eq!(
        names(&seen),
        ["BOTH", "E1", "G_ONLY", "R1", "S_GLOBAL", "S_WEB"]
    );
    let info = f
        .store
        .read_variable_names(&f.principal, &c, peer())
        .unwrap();
    assert_eq!(
        info.iter().find(|i| i.name.as_str() == "E1").unwrap().scope,
        Scope::Environment
    );
    assert_eq!(
        info.iter()
            .find(|i| i.name.as_str() == "R1")
            .unwrap()
            .current_version,
        2
    );
}

#[test]
fn secured_reads_are_audited_before_the_answer_and_never_with_a_value() {
    let f = with_variables(&[Rule::Global, repo_rule("web")]);
    let c = ctx("web", None);
    let before = audit_actions(&f.store, "variable.read").len();
    // Plain values only: no entry.
    f.store
        .read_variable(&f.principal, &c, &var("R1"), None, peer())
        .unwrap();
    f.store
        .read_variables(&f.principal, &c, false, &[], peer())
        .unwrap();
    f.store
        .read_variable_names(&f.principal, &c, peer())
        .unwrap();
    assert_eq!(audit_actions(&f.store, "variable.read").len(), before);
    // A secured value: one entry that names the variable, its scope and version.
    let secret = f
        .store
        .read_variable(&f.principal, &c, &var("S_WEB"), None, peer())
        .unwrap()
        .unwrap();
    assert_eq!(secret.value.expose_secret(), "secret-web");
    let events = audit_actions(&f.store, "variable.read");
    assert_eq!(events.len(), before + 1);
    assert_eq!(events[0].actor, "identity:reader");
    assert!(events[0].detail.contains("S_WEB (Repository, version 1)"));
    assert!(events[0].detail.contains("127.0.0.1:4000"));
    f.store
        .read_variables(&f.principal, &c, true, &[], peer())
        .unwrap();
    let events = audit_actions(&f.store, "variable.read");
    assert_eq!(events.len(), before + 2);
    assert!(events[0].detail.contains("S_GLOBAL") && events[0].detail.contains("S_WEB"));
    // No value bytes anywhere in the audit log.
    for e in f.store.audit_events(1000).unwrap() {
        for needle in ["secret-web", "secret-global", "from-repo", "second"] {
            assert!(!e.detail.contains(needle) && !e.actor.contains(needle));
        }
    }
    // If the entry cannot be written, the secured value is not returned.
    exec(&f.store, "ALTER TABLE audit_log RENAME TO audit_gone");
    assert!(
        f.store
            .read_variable(&f.principal, &c, &var("S_WEB"), None, peer())
            .is_err()
    );
    assert!(
        f.store
            .read_variables(&f.principal, &c, true, &[], peer())
            .is_err()
    );
    assert!(
        f.store
            .read_variables(&f.principal, &c, false, &[], peer())
            .is_ok()
    );
}

// ---- 10. authenticate ----

#[test]
fn authenticate_refuses_what_the_records_do_not_back() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let good = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    let other = enroll(&store, "r2", IdentityKind::Runner, 2, T0);
    let fail = |c: &PresentedCertificate, now| match store.authenticate(c, now, peer()) {
        Err(AccessError::Unauthenticated(f)) => f,
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert_eq!(
        fail(
            &PresentedCertificate {
                serial: [99; 16],
                ..good
            },
            T0
        ),
        AuthFailure::UnknownCertificate {
            recorded_mismatch: false
        }
    );
    let mismatch = AuthFailure::UnknownCertificate {
        recorded_mismatch: true,
    };
    assert_eq!(
        fail(
            &PresentedCertificate {
                identity: other.identity,
                ..good
            },
            T0
        ),
        mismatch
    );
    assert_eq!(
        fail(
            &PresentedCertificate {
                kind: IdentityKind::Personal,
                ..good
            },
            T0
        ),
        mismatch
    );
    assert_eq!(
        fail(
            &PresentedCertificate {
                not_after: good.not_after + 1,
                ..good
            },
            T0
        ),
        mismatch
    );
    let ok = store.authenticate(&good, T0 + 5, peer()).unwrap();
    assert_eq!(
        (ok.name().as_str(), ok.kind(), ok.is_in_grace()),
        ("r1", IdentityKind::Runner, false)
    );

    // A revoked identity, and a revoked certificate (an earlier one after re-enrolling).
    store.revoke_identity(&n("r2")).unwrap();
    assert_eq!(fail(&other, T0 + 5), AuthFailure::Revoked);
    let again = enroll(&store, "r1", IdentityKind::Runner, 3, T0 + 100);
    assert_eq!(fail(&good, T0 + 200), AuthFailure::Revoked);
    assert!(store.authenticate(&again, T0 + 200, peer()).is_ok());
}

#[test]
fn an_expired_identity_is_refused() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "alice", IdentityKind::Personal, 1, T0);
    assert!(store.authenticate(&cert, T0 + 29 * DAY, peer()).is_ok());
    assert!(matches!(
        store.authenticate(&cert, T0 + 30 * DAY, peer()),
        Err(AccessError::Unauthenticated(AuthFailure::IdentityExpired))
    ));
}

#[test]
fn the_first_use_of_a_certificate_is_recorded_once() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    let before_gen = generation(&store);
    assert!(
        snap(&store).data.certs[&cert.serial]
            .first_used_at
            .is_none()
    );
    store.authenticate(&cert, T0 + 50, peer()).unwrap();
    assert_eq!(generation(&store), before_gen + 1);
    assert_eq!(
        snap(&store).data.certs[&cert.serial].first_used_at,
        Some(T0 + 50)
    );
    store.authenticate(&cert, T0 + 60, peer()).unwrap();
    assert_eq!(
        generation(&store),
        before_gen + 1,
        "later uses write no access data"
    );
    assert!(store.verify_access().unwrap().is_ok());
    let events = audit_actions(&store, "certificate.first_use");
    assert_eq!(events.len(), 1);
    assert!(events[0].detail.contains("serial 01010101"));
}

fn renewed_runner() -> (Store, PresentedCertificate, PresentedCertificate) {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let first = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    let principal = store.authenticate(&first, T0 + 10, peer()).unwrap();
    store
        .record_renewal(&principal, &cert(2, T0 + 1000), T0 + 1000, peer())
        .unwrap();
    let second = presented(&store.list_identities().unwrap()[0], 2, T0 + 1000);
    (store, first, second)
}

fn states(store: &Store) -> Vec<(u8, CertificateState)> {
    snap(store)
        .data
        .certs
        .values()
        .map(|c| (c.serial[0], c.state))
        .collect()
}

#[test]
fn the_listing_carries_the_serial_of_the_current_certificate_only() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    store
        .create_identity(&n("ci-1"), IdentityKind::Runner)
        .unwrap();
    let serial_of = |store: &Store| {
        let info = store.list_identities().unwrap().remove(0);
        (info.certificate_serial, info.certificate_not_after)
    };
    // Not enrolled yet: none.
    assert_eq!(serial_of(&store), (None, None));
    // One active certificate.
    enroll(&store, "ci-1", IdentityKind::Runner, 1, T0);
    assert_eq!(serial_of(&store), (Some([1; 16]), Some(T0 + 30 * DAY)));
    // A renewal leaves the older one as Previous: the new one is shown.
    let (store, _first, _second) = renewed_runner();
    assert_eq!(
        store.list_identities().unwrap()[0].certificate_serial,
        Some([2; 16])
    );
    // Revoked: no current certificate left.
    store.revoke_identity(&n("r1")).unwrap();
    assert_eq!(serial_of(&store), (None, None));
}

#[test]
fn a_replaced_certificate_works_during_its_grace_period_only() {
    let (store, first, second) = renewed_runner();
    assert_eq!(
        states(&store),
        [
            (1, CertificateState::Previous),
            (2, CertificateState::Current)
        ]
    );
    // The new certificate was never used: the old one keeps working, however late.
    let old = store.authenticate(&first, T0 + 10 * DAY, peer()).unwrap();
    assert!(old.is_in_grace());
    // First use of the new one starts the hour.
    let t = T0 + 11 * DAY;
    store.authenticate(&second, t, peer()).unwrap();
    assert!(
        store
            .authenticate(&first, t + 3599, peer())
            .unwrap()
            .is_in_grace()
    );
    let refused = store.authenticate(&first, t + 3600, peer());
    assert!(matches!(
        refused,
        Err(AccessError::Unauthenticated(AuthFailure::Superseded))
    ));
    // A renewal from the new certificate replaces the old one for good.
    let principal = store.authenticate(&second, t + 10, peer()).unwrap();
    store
        .record_renewal(&principal, &cert(3, t + 10), t + 10, peer())
        .unwrap();
    assert_eq!(
        states(&store),
        [
            (1, CertificateState::Replaced),
            (2, CertificateState::Previous),
            (3, CertificateState::Current)
        ]
    );
    assert!(matches!(
        store.authenticate(&first, t + 11, peer()),
        Err(AccessError::Unauthenticated(AuthFailure::Superseded))
    ));
    assert!(store.verify_access().unwrap().is_ok());
}

#[test]
fn reuse_of_a_replaced_certificate_is_audited_at_most_once_a_minute() {
    let (store, first, second) = renewed_runner();
    let t = T0 + 5 * DAY;
    store.authenticate(&second, t, peer()).unwrap();
    for offset in [3600, 3601, 3650] {
        assert!(store.authenticate(&first, t + offset, peer()).is_err());
    }
    let events = audit_actions(&store, "certificate.reuse");
    assert_eq!(events.len(), 1);
    assert_eq!(
        (events[0].outcome, events[0].actor.as_str()),
        (AuditOutcome::Denied, "identity:r1")
    );
    assert!(events[0].detail.contains("127.0.0.1:4000"));
    // A minute later it is written again.
    assert!(store.authenticate(&first, t + 3600 + 61, peer()).is_err());
    assert_eq!(audit_actions(&store, "certificate.reuse").len(), 2);
    // Reuse does not revoke the identity.
    assert!(store.authenticate(&second, t + 4000, peer()).is_ok());
}

// ---- 11. renewal ----

#[test]
fn renewing_from_a_previous_certificate_deletes_an_unused_current_one() {
    let (store, first, second) = renewed_runner();
    let principal = store.authenticate(&first, T0 + 2000, peer()).unwrap();
    assert!(principal.is_in_grace());
    store
        .record_renewal(&principal, &cert(3, T0 + 2000), T0 + 2000, peer())
        .unwrap();
    assert_eq!(
        states(&store),
        [
            (1, CertificateState::Previous),
            (3, CertificateState::Current)
        ]
    );
    // The unused successor was never presented: it is gone, not revoked.
    assert!(matches!(
        store.authenticate(&second, T0 + 2001, peer()),
        Err(AccessError::Unauthenticated(
            AuthFailure::UnknownCertificate { .. }
        ))
    ));
    assert_eq!(audit_actions(&store, "certificate.renew").len(), 2);
}

#[test]
fn renewing_from_a_previous_certificate_is_refused_once_its_successor_was_used() {
    let (store, first, second) = renewed_runner();
    let principal = store.authenticate(&first, T0 + 2000, peer()).unwrap();
    store.authenticate(&second, T0 + 2100, peer()).unwrap();
    let refused = store.record_renewal(&principal, &cert(3, T0 + 2200), T0 + 2200, peer());
    assert!(matches!(
        refused,
        Err(AccessError::Unauthenticated(AuthFailure::Superseded))
    ));
    assert_eq!(
        states(&store),
        [
            (1, CertificateState::Previous),
            (2, CertificateState::Current)
        ]
    );
    assert_eq!(audit_actions(&store, "certificate.reuse").len(), 1);
}

#[test]
fn a_renewal_needs_a_known_ca_and_a_new_serial() {
    let (store, _, second) = renewed_runner();
    let principal = store.authenticate(&second, T0 + 2000, peer()).unwrap();
    let before = generation(&store);
    for bad in [
        NewCertificate {
            serial: [1; 16],
            ..cert(9, T0)
        },
        NewCertificate {
            ca_id: 7,
            ..cert(9, T0)
        },
        NewCertificate {
            not_after: T0,
            ..cert(9, T0)
        },
    ] {
        assert!(
            store
                .record_renewal(&principal, &bad, T0 + 2000, peer())
                .is_err()
        );
    }
    assert_eq!(generation(&store), before);
}

#[test]
fn only_a_personal_identity_has_a_renewal_cap() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let runner = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    let person = enroll(&store, "alice", IdentityKind::Personal, 2, T0);
    let r = store.authenticate(&runner, T0 + 10, peer()).unwrap();
    let p = store.authenticate(&person, T0 + 10, peer()).unwrap();
    assert_eq!(store.renewal_cap(&r, T0 + 20 * DAY).unwrap(), None);
    assert_eq!(store.renewal_cap(&p, T0 + 10).unwrap(), Some(T0 + 30 * DAY));
    let almost = T0 + 30 * DAY - 3600;
    assert_eq!(store.renewal_cap(&p, almost).unwrap(), Some(T0 + 30 * DAY));
    let err = store.renewal_cap(&p, almost + 1).unwrap_err();
    assert!(
        matches!(err, AccessError::ReenrollmentRequired { expires_at } if expires_at == T0 + 30 * DAY)
    );
    assert!(err.to_string().contains("seraf enroll"));
}

// ---- 12. enrollment ----

#[test]
fn enrollment_is_single_use_and_atomic() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    store
        .create_identity(&n("r1"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &n("r1"),
            [1; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    // A certificate that cannot be recorded leaves the token unused.
    let bad = NewCertificate {
        ca_id: 9,
        ..cert(1, T0)
    };
    assert!(
        store
            .complete_enrollment([1; 10], &bad, T0 + 1, peer())
            .is_err()
    );
    assert!(
        store
            .enrollment_token([1; 10])
            .unwrap()
            .unwrap()
            .0
            .used_at
            .is_none()
    );
    assert_eq!(count(&store, "SELECT count(*) FROM certificates"), 0);
    let info = store
        .complete_enrollment([1; 10], &cert(1, T0), T0 + 2, peer())
        .unwrap();
    assert_eq!(
        (info.status, info.enrolled_at, info.expires_at),
        (IdentityStatus::Active, Some(T0 + 2), None)
    );
    // The second completion fails and records nothing.
    let again = store.complete_enrollment([1; 10], &cert(2, T0), T0 + 3, peer());
    assert!(
        matches!(again, Err(AccessError::EnrollmentRefused(TokenRefusal::AlreadyUsed { at })) if at == T0 + 2)
    );
    assert_eq!(count(&store, "SELECT count(*) FROM certificates"), 1);
    assert!(matches!(
        store.complete_enrollment([8; 10], &cert(3, T0), T0, peer()),
        Err(AccessError::EnrollmentRefused(TokenRefusal::Unknown))
    ));
    assert_eq!(audit_actions(&store, "identity.enroll").len(), 1);
    assert_eq!(
        audit_actions(&store, "identity.enroll")[0].actor,
        "identity:r1"
    );
}

#[test]
fn an_expired_token_fails() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    store
        .create_identity(&n("r1"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &n("r1"),
            [1; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    let late = store.complete_enrollment([1; 10], &cert(1, T0), T0 + 900, peer());
    assert!(
        matches!(late, Err(AccessError::EnrollmentRefused(TokenRefusal::Expired { at })) if at == T0 + 900)
    );
    assert!(
        store
            .complete_enrollment([1; 10], &cert(1, T0), T0 + 899, peer())
            .is_ok()
    );
    // Every refusal reads the same to the caller.
    let texts: Vec<String> = [
        TokenRefusal::Unknown,
        TokenRefusal::WrongSecret,
        TokenRefusal::AlreadyUsed { at: 1 },
        TokenRefusal::Expired { at: 1 },
    ]
    .into_iter()
    .map(|r| AccessError::EnrollmentRefused(r).to_string())
    .collect();
    assert!(texts.iter().all(|t| *t == texts[0]));
}

#[test]
fn enrolling_again_revokes_earlier_certificates_and_reactivates_a_revoked_identity() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let first = enroll(&store, "alice", IdentityKind::Personal, 1, T0);
    let info = &store.list_identities().unwrap()[0];
    assert_eq!(
        info.expires_at,
        Some(T0 + 30 * DAY),
        "a personal identity expires 30 days after enrolling"
    );
    let principal = store.authenticate(&first, T0 + 5, peer()).unwrap();
    store
        .record_renewal(
            &principal,
            &NewCertificate {
                not_after: T0 + 30 * DAY,
                ..cert(2, T0 + 100)
            },
            T0 + 100,
            peer(),
        )
        .unwrap();
    store.revoke_identity(&n("alice")).unwrap();
    assert_eq!(
        store.list_identities().unwrap()[0].status,
        IdentityStatus::Revoked
    );
    let later = T0 + 5 * DAY;
    let again = enroll(&store, "alice", IdentityKind::Personal, 3, later);
    let info = &store.list_identities().unwrap()[0];
    assert_eq!(
        (info.status, info.expires_at),
        (IdentityStatus::Active, Some(later + 30 * DAY))
    );
    assert_eq!(
        states(&store),
        [
            (1, CertificateState::Revoked),
            (2, CertificateState::Revoked),
            (3, CertificateState::Current)
        ]
    );
    assert!(store.authenticate(&again, later + 1, peer()).is_ok());
    assert!(store.verify_access().unwrap().is_ok());
}

#[test]
fn a_new_token_replaces_an_unused_one() {
    let store = new_store();
    store
        .create_identity(&n("r1"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &n("r1"),
            [1; 10],
            &[1; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
        .put_enrollment_token(
            &n("r1"),
            [2; 10],
            &[2; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    assert!(store.enrollment_token([1; 10]).unwrap().is_none());
    let (record, info) = store.enrollment_token([2; 10]).unwrap().unwrap();
    assert_eq!(
        (record.verifier.expose(), record.kind, info.name.as_str()),
        (&[2; 32], IdentityKind::Runner, "r1")
    );
    assert_eq!(record.created_by, "container");
    assert_eq!(
        format!("{:?}", record.verifier),
        "TokenVerifier([REDACTED])"
    );
    assert!(format!("{record:?}").contains("[REDACTED]"));
    // The wrong kind, an unknown identity, a reused id.
    assert!(
        store
            .put_enrollment_token(
                &n("r1"),
                [3; 10],
                &[2; 32],
                IdentityKind::Personal,
                T0,
                T0 + 9
            )
            .is_err()
    );
    assert!(matches!(
        store.put_enrollment_token(
            &n("zz"),
            [3; 10],
            &[2; 32],
            IdentityKind::Runner,
            T0,
            T0 + 9
        ),
        Err(AccessError::NoSuchIdentity)
    ));
    assert!(
        store
            .put_enrollment_token(
                &n("r1"),
                [2; 10],
                &[2; 32],
                IdentityKind::Runner,
                T0,
                T0 + 9
            )
            .is_err()
    );
    assert_eq!(audit_actions(&store, "token.create").len(), 2);
    assert!(
        audit_actions(&store, "token.create")[0]
            .detail
            .contains("token 02020202020202020202")
    );
}

#[test]
fn unenroll_revokes_the_caller() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    let principal = store.authenticate(&cert, T0 + 1, peer()).unwrap();
    let status = store.principal_status(&principal).unwrap();
    assert_eq!(
        (status.certificate.map(|c| c.state), status.status),
        (Some(CertificateState::Current), IdentityStatus::Active)
    );
    store.unenroll(&principal, T0 + 2, peer()).unwrap();
    assert!(matches!(
        store.authenticate(&cert, T0 + 3, peer()),
        Err(AccessError::Unauthenticated(AuthFailure::Revoked))
    ));
    assert!(store.principal_status(&principal).is_err());
    assert_eq!(
        audit_actions(&store, "identity.unenroll")[0].actor,
        "identity:r1"
    );
}

// ---- 13. row MACs ----

fn failed(store: &Store) -> Vec<(Table, String)> {
    store.verify_access().unwrap().failed_rows
}

#[test]
fn a_row_with_a_garbage_mac_is_named() {
    let inserts = [
        (
            Table::CertificateAuthorities,
            "INSERT INTO certificate_authorities VALUES (9, 3, x'01', x'02', 1, zeroblob(32))",
        ),
        (
            Table::Identities,
            "INSERT INTO identities VALUES (x'00000000000040008000000000000001', 1, 'g', 1, NULL, 1, NULL, NULL, zeroblob(32))",
        ),
        (
            Table::AccessRules,
            "INSERT INTO access_rules SELECT id, 2, 'zzz', '', 0, 1, zeroblob(32) FROM identities WHERE name = 'r1'",
        ),
        (
            Table::ProtectedEnvironments,
            "INSERT INTO protected_environments VALUES ('g', 'g', 1, zeroblob(32))",
        ),
        (
            Table::Certificates,
            "INSERT INTO certificates SELECT zeroblob(16), id, 1, 3, 1, 2, NULL, NULL, zeroblob(32) FROM identities WHERE name = 'r1'",
        ),
        (
            Table::EnrollmentTokens,
            "INSERT INTO enrollment_tokens SELECT zeroblob(10), id, 1, zeroblob(32), 1, 2, NULL, 'x', zeroblob(32) FROM identities WHERE name = 'r1'",
        ),
    ];
    for (table, sql) in inserts {
        let store = populated();
        exec(&store, sql);
        let report = store.verify_access().unwrap();
        assert_eq!(report.failed_rows.len(), 1, "{table}");
        assert_eq!(report.failed_rows[0].0, table);
        assert!(!report.set_mac_ok, "{table}");
    }
}

#[test]
fn changing_any_column_of_a_row_fails_that_row() {
    let changes = [
        (
            Table::CertificateAuthorities,
            "UPDATE certificate_authorities SET state = 3 WHERE ca_id = 2",
        ),
        (
            Table::CertificateAuthorities,
            "UPDATE certificate_authorities SET cert_der = x'0909' WHERE ca_id = 1",
        ),
        (
            Table::CertificateAuthorities,
            "UPDATE certificate_authorities SET key_blob = x'01' WHERE ca_id = 1",
        ),
        (
            Table::CertificateAuthorities,
            "UPDATE certificate_authorities SET created_at = created_at + 1 WHERE ca_id = 1",
        ),
        (
            Table::Identities,
            "UPDATE identities SET kind = 2 WHERE name = 'r1'",
        ),
        (
            Table::Identities,
            "UPDATE identities SET name = 'other' WHERE name = 'r1'",
        ),
        (
            Table::Identities,
            "UPDATE identities SET status = 3 WHERE name = 'r1'",
        ),
        (
            Table::Identities,
            "UPDATE identities SET expires_at = 5 WHERE name = 'r1'",
        ),
        (
            Table::Identities,
            "UPDATE identities SET created_at = created_at + 1 WHERE name = 'r1'",
        ),
        (
            Table::Identities,
            "UPDATE identities SET enrolled_at = enrolled_at + 1 WHERE name = 'r1'",
        ),
        (
            Table::AccessRules,
            "UPDATE access_rules SET allow_protected = 0 WHERE kind = 3",
        ),
        (
            Table::AccessRules,
            "UPDATE access_rules SET created_at = created_at + 1 WHERE kind = 3",
        ),
        (
            Table::AccessRules,
            "UPDATE access_rules SET environment = 'dev' WHERE kind = 3",
        ),
        (
            Table::AccessRules,
            "UPDATE access_rules SET repository = 'x' WHERE kind = 3",
        ),
        (
            Table::AccessRules,
            "UPDATE access_rules SET identity_id = (SELECT id FROM identities WHERE name = 'r2') WHERE kind = 3",
        ),
        (
            Table::ProtectedEnvironments,
            "UPDATE protected_environments SET created_at = created_at + 1 WHERE environment = 'stage'",
        ),
        (
            Table::ProtectedEnvironments,
            "UPDATE protected_environments SET repository = 'x' WHERE environment = 'stage'",
        ),
        (
            Table::Certificates,
            "UPDATE certificates SET state = 4 WHERE serial = x'01010101010101010101010101010101'",
        ),
        (
            Table::Certificates,
            "UPDATE certificates SET ca_id = 2 WHERE serial = x'01010101010101010101010101010101'",
        ),
        (
            Table::Certificates,
            "UPDATE certificates SET issued_at = issued_at + 1 WHERE serial = x'01010101010101010101010101010101'",
        ),
        (
            Table::Certificates,
            "UPDATE certificates SET not_after = not_after + 1 WHERE serial = x'01010101010101010101010101010101'",
        ),
        (
            Table::Certificates,
            "UPDATE certificates SET first_used_at = 5 WHERE serial = x'01010101010101010101010101010101'",
        ),
        (
            Table::Certificates,
            "UPDATE certificates SET revoked_at = 5 WHERE serial = x'01010101010101010101010101010101'",
        ),
        (
            Table::Certificates,
            "UPDATE certificates SET identity_id = (SELECT id FROM identities WHERE name = 'r2') WHERE serial = x'01010101010101010101010101010101'",
        ),
        (
            Table::EnrollmentTokens,
            "UPDATE enrollment_tokens SET kind = 2 WHERE id = x'71717171717171717171'",
        ),
        (
            Table::EnrollmentTokens,
            "UPDATE enrollment_tokens SET verifier = zeroblob(32) WHERE id = x'71717171717171717171'",
        ),
        (
            Table::EnrollmentTokens,
            "UPDATE enrollment_tokens SET created_at = created_at + 1 WHERE id = x'71717171717171717171'",
        ),
        (
            Table::EnrollmentTokens,
            "UPDATE enrollment_tokens SET expires_at = expires_at + 1 WHERE id = x'71717171717171717171'",
        ),
        (
            Table::EnrollmentTokens,
            "UPDATE enrollment_tokens SET used_at = 5 WHERE id = x'71717171717171717171'",
        ),
        (
            Table::EnrollmentTokens,
            "UPDATE enrollment_tokens SET created_by = 'x' WHERE id = x'71717171717171717171'",
        ),
        (
            Table::EnrollmentTokens,
            "UPDATE enrollment_tokens SET identity_id = (SELECT id FROM identities WHERE name = 'r1') WHERE id = x'71717171717171717171'",
        ),
    ];
    for (table, sql) in changes {
        let store = populated();
        exec(&store, sql);
        let rows = failed(&store);
        assert_eq!(rows.len(), 1, "{sql}");
        assert_eq!(rows[0].0, table, "{sql}");
        assert!(!store.verify_access().unwrap().set_mac_ok, "{sql}");
    }
}

#[test]
fn a_row_is_named_by_its_key() {
    let store = populated();
    let id = store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name == n("r1"))
        .unwrap()
        .id;
    exec(&store, "UPDATE identities SET status = 3 WHERE name = 'r1'");
    assert_eq!(failed(&store), [(Table::Identities, id.to_string())]);
    exec(
        &store,
        "UPDATE protected_environments SET created_at = 7 WHERE environment = 'stage'",
    );
    assert!(failed(&store).contains(&(Table::ProtectedEnvironments, "web/stage".to_owned())));
}

#[test]
fn swapping_keys_between_rows_fails_both_rows() {
    // (table, key column, SQL selecting the two key values, how many rows must fail)
    let swaps = [
        (
            Table::CertificateAuthorities,
            "certificate_authorities",
            "ca_id",
            "SELECT ca_id FROM certificate_authorities WHERE ca_id = 1",
            "SELECT ca_id FROM certificate_authorities WHERE ca_id = 2",
            "x",
        ),
        (
            Table::Identities,
            "identities",
            "id",
            "SELECT id FROM identities WHERE name = 'r1'",
            "SELECT id FROM identities WHERE name = 'p1'",
            "x'00000000000040008000000000000009'",
        ),
        (
            Table::Certificates,
            "certificates",
            "serial",
            "SELECT serial FROM certificates WHERE serial = x'01010101010101010101010101010101'",
            "SELECT serial FROM certificates WHERE serial = x'02020202020202020202020202020202'",
            "x'ffffffffffffffffffffffffffffffff'",
        ),
        (
            Table::EnrollmentTokens,
            "enrollment_tokens",
            "id",
            "SELECT id FROM enrollment_tokens WHERE id = x'71717171717171717171'",
            "SELECT id FROM enrollment_tokens WHERE id = x'72727272727272727272'",
            "x'ffffffffffffffffffff'",
        ),
    ];
    for (table, name, column, a_sql, b_sql, tmp) in swaps {
        let store = populated();
        exec(&store, "PRAGMA foreign_keys = OFF");
        let (a, b) = if column == "ca_id" {
            ("1".to_owned(), "2".to_owned())
        } else {
            (blob_hex(&store, a_sql), blob_hex(&store, b_sql))
        };
        let tmp = if column == "ca_id" { "99" } else { tmp };
        exec(
            &store,
            &format!(
                "UPDATE {name} SET {column} = {tmp} WHERE {column} = {a};
             UPDATE {name} SET {column} = {a} WHERE {column} = {b};
             UPDATE {name} SET {column} = {b} WHERE {column} = {tmp};"
            ),
        );
        let rows = failed(&store);
        assert_eq!(rows.len(), 2, "{table}");
        assert!(rows.iter().all(|(t, _)| *t == table));
    }
    // Rules and protections have composite keys.
    let store = populated();
    let mine = "identity_id = (SELECT id FROM identities WHERE name = 'r1') AND kind = 2";
    exec(
        &store,
        &format!(
            "UPDATE access_rules SET repository = 'tmp' WHERE {mine} AND repository = 'web';
                  UPDATE access_rules SET repository = 'web' WHERE {mine} AND repository = 'api';
                  UPDATE access_rules SET repository = 'api' WHERE {mine} AND repository = 'tmp';"
        ),
    );
    assert_eq!(
        failed(&store)
            .iter()
            .filter(|(t, _)| *t == Table::AccessRules)
            .count(),
        2
    );
    let store = populated();
    exec(&store, "UPDATE protected_environments SET environment = 'tmp' WHERE environment = 'prod';
                  UPDATE protected_environments SET environment = 'prod' WHERE environment = 'stage';
                  UPDATE protected_environments SET environment = 'stage' WHERE environment = 'tmp';");
    assert_eq!(failed(&store).len(), 2);
}

#[test]
fn a_mac_moved_to_a_row_of_another_table_does_not_verify() {
    let store = populated();
    exec(
        &store,
        "UPDATE protected_environments SET mac = (SELECT mac FROM identities WHERE name = 'r1') WHERE environment = 'stage'",
    );
    assert_eq!(
        failed(&store),
        [(Table::ProtectedEnvironments, "web/stage".to_owned())]
    );
}

// ---- 14. the set MAC ----

fn only_the_set_mac_fails(store: &Store) {
    let report = store.verify_access().unwrap();
    assert!(report.failed_rows.is_empty(), "{:?}", report.failed_rows);
    assert!(!report.set_mac_ok);
}

#[test]
fn deleting_a_row_fails_the_set_mac() {
    for sql in [
        "DELETE FROM access_rules WHERE kind = 2 AND repository = 'api'",
        "DELETE FROM protected_environments WHERE environment = 'stage'",
        "DELETE FROM enrollment_tokens WHERE id = x'72727272727272727272'",
        "DELETE FROM certificates WHERE serial = x'02020202020202020202020202020202'",
        "PRAGMA foreign_keys = OFF; DELETE FROM identities WHERE name = 'r3'",
        "DELETE FROM certificate_authorities WHERE ca_id = 2",
    ] {
        let store = populated();
        exec(&store, "PRAGMA foreign_keys = OFF");
        exec(&store, sql);
        only_the_set_mac_fails(&store);
    }
}

#[test]
fn replacing_a_row_with_an_older_copy_fails_the_set_mac() {
    let store = populated();
    let (status, mac): (i64, Vec<u8>) = store.with_conn_raw(|c| {
        c.query_row(
            "SELECT status, mac FROM identities WHERE name = 'r1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    });
    store.revoke_identity(&n("r1")).unwrap();
    assert!(store.verify_access().unwrap().is_ok());
    store.with_conn_raw(|c| {
        c.execute(
            "UPDATE identities SET status = ?1, mac = ?2 WHERE name = 'r1'",
            rusqlite::params![status, mac],
        )
        .unwrap();
    });
    // The old row verifies on its own: it is the set that gives it away.
    only_the_set_mac_fails(&store);
}

#[test]
fn bringing_back_a_removed_rule_or_protection_fails_the_set_mac() {
    let store = populated();
    let old: (Vec<u8>, i64, String, String, i64, i64, Vec<u8>) =
        store.with_conn_raw(|c| {
            c.query_row(
            "SELECT identity_id, kind, repository, environment, allow_protected, created_at, mac \
             FROM access_rules WHERE kind = 2 AND repository = 'api'", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        ).unwrap()
        });
    assert!(store.remove_rule(&n("r1"), &repo_rule("api")).unwrap());
    store
        .set_environment_protected(&repo("web"), &envn("stage"), false)
        .unwrap();
    assert!(store.verify_access().unwrap().is_ok());
    store.with_conn_raw(|c| {
        c.execute(
            "INSERT INTO access_rules VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![old.0, old.1, old.2, old.3, old.4, old.5, old.6],
        )
        .unwrap();
    });
    only_the_set_mac_fails(&store);
}

#[test]
fn the_integrity_row_is_part_of_the_protection() {
    let store = populated();
    exec(&store, "DELETE FROM access_integrity");
    let report = store.verify_access().unwrap();
    assert_eq!((report.generation, report.set_mac_ok), (None, false));
    assert!(report.failed_rows.is_empty());

    let store = populated();
    let (generation, mac): (i64, Vec<u8>) = store.with_conn_raw(|c| {
        c.query_row(
            "SELECT generation, set_mac FROM access_integrity",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    });
    store.add_rule(&n("r2"), &repo_rule("web")).unwrap();
    store.with_conn_raw(|c| {
        c.execute(
            "UPDATE access_integrity SET generation = ?1, set_mac = ?2",
            rusqlite::params![generation, mac],
        )
        .unwrap();
    });
    only_the_set_mac_fails(&store);
}

#[test]
fn a_complete_rollback_still_verifies() {
    // The documented limit (ADR 0019): all protected tables and the set MAC from the
    // same older copy pass. Nothing on the volume can prove freshness.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let backup = dir.path().join("backup.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    let old_generation = generation(&store);
    drop(store);
    std::fs::copy(&path, &backup).unwrap();

    let store = reopen(&path);
    store.revoke_identity(&n("r1")).unwrap();
    assert!(generation(&store) > old_generation);
    drop(store);
    std::fs::remove_file(dir.path().join("seraf.db-wal")).ok();
    std::fs::copy(&backup, &path).unwrap();

    let store = reopen(&path);
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified {
            generation: old_generation
        }
    );
    assert!(
        store.authenticate(&cert, T0 + 5, peer()).is_ok(),
        "the revoked identity is back"
    );
}

// ---- 16. changes while running ----

#[test]
fn rows_edited_behind_the_stores_back_have_no_effect_until_the_next_unseal() {
    let store = populated();
    store.revoke_identity(&n("r1")).unwrap();
    let cert = presented(
        &store
            .list_identities()
            .unwrap()
            .into_iter()
            .find(|i| i.name == n("r1"))
            .unwrap(),
        1,
        T0,
    );
    exec(
        &store,
        "UPDATE identities SET status = 2 WHERE name = 'r1'; UPDATE certificates SET state = 1 WHERE serial = x'01010101010101010101010101010101'",
    );
    assert!(matches!(
        store.authenticate(&cert, T0 + 5, peer()),
        Err(AccessError::Unauthenticated(AuthFailure::Revoked))
    ));
    // An added identity is not listed either.
    exec(
        &store,
        "INSERT INTO identities VALUES (x'00000000000040008000000000000001', 1, 'sneaky', 2, NULL, 1, 1, NULL, zeroblob(32))",
    );
    assert!(
        store
            .list_identities()
            .unwrap()
            .iter()
            .all(|i| i.name != n("sneaky"))
    );
    // Without a `verify` the state stays as it was.
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified {
            generation: generation(&store)
        }
    );
    // `verify` names the difference from the copy in memory, and the state is failed.
    let report = store.verify_access().unwrap();
    let diffs = report.differences_from_memory.unwrap();
    assert!(diffs.iter().any(|d| d.starts_with("identities ")));
    assert!(diffs.iter().any(|d| d.starts_with("certificates ")));
    assert_eq!(report.failed_rows.len(), 3);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
}

#[test]
fn a_touched_integrity_row_fails_the_next_change() {
    let store = populated();
    exec(
        &store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    assert!(matches!(
        store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    match store.access_status() {
        AccessStatus::Failed(report) => {
            assert!(!report.set_mac_ok);
            assert!(report.differences_from_memory.is_some());
        }
        other => panic!("{other:?}"),
    }
    // Everything refuses now.
    let cert = presented(&store.list_identities().unwrap()[0], 1, T0);
    assert!(matches!(
        store.authenticate(&cert, T0, peer()),
        Err(AccessError::AccessIntegrity)
    ));
    assert_eq!(
        count(&store, "SELECT count(*) FROM identities WHERE name = 'x'"),
        0
    );
}

/// A store whose database holds a complete older copy of the access data, from before `r1` was
/// revoked, written back while the store runs. Returns the older and the verified generation.
fn rolled_back_while_running() -> (Store, u64, u64) {
    let store = populated();
    let old_generation = generation(&store);
    exec(
        &store,
        "CREATE TEMP TABLE old_ids AS SELECT * FROM identities; \
         CREATE TEMP TABLE old_certs AS SELECT * FROM certificates; \
         CREATE TEMP TABLE old_tokens AS SELECT * FROM enrollment_tokens; \
         CREATE TEMP TABLE old_rules AS SELECT * FROM access_rules; \
         CREATE TEMP TABLE old_set AS SELECT * FROM access_integrity",
    );
    store.revoke_identity(&n("r1")).unwrap();
    let verified = generation(&store);
    exec(
        &store,
        "PRAGMA foreign_keys = OFF; \
         DELETE FROM enrollment_tokens; DELETE FROM certificates; DELETE FROM access_rules; \
         DELETE FROM identities; DELETE FROM access_integrity; \
         INSERT INTO identities SELECT * FROM old_ids; \
         INSERT INTO access_rules SELECT * FROM old_rules; \
         INSERT INTO certificates SELECT * FROM old_certs; \
         INSERT INTO enrollment_tokens SELECT * FROM old_tokens; \
         INSERT INTO access_integrity SELECT * FROM old_set; \
         PRAGMA foreign_keys = ON",
    );
    (store, old_generation, verified)
}

fn assert_refused_as_not_the_verified_data(store: &Store) -> IntegrityReport {
    let report = store.verify_access().unwrap();
    // The database itself is consistent: only the comparison can tell.
    assert!(report.failed_rows.is_empty() && report.set_mac_ok);
    assert!(report.refused && !report.is_ok());
    let advice = report.advice();
    assert!(advice.contains(&report.fingerprint()), "{advice}");
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    report
}

#[test]
fn verify_never_passes_an_older_copy_that_the_server_refused() {
    let (store, old, _) = rolled_back_while_running();
    assert!(matches!(
        store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    let report = assert_refused_as_not_the_verified_data(&store);
    assert_eq!(report.generation, Some(old));
    let diffs = report.differences_from_memory.unwrap();
    assert!(
        diffs.iter().any(|d| d.starts_with("identities ")),
        "{diffs:?}"
    );
    // Asking again gives the same answer.
    assert_refused_as_not_the_verified_data(&store);
}

#[test]
fn verify_notices_an_older_copy_before_any_change_does() {
    let (store, _, _) = rolled_back_while_running();
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
    let report = assert_refused_as_not_the_verified_data(&store);
    assert!(!report.differences_from_memory.unwrap().is_empty());
}

#[test]
fn verify_fails_without_a_copy_to_compare_with_while_the_server_refuses_the_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    drop(store);
    let store = Store::open(&path).unwrap();
    exec(
        &store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    store.unseal(&pass()).unwrap();
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    exec(
        &store,
        "UPDATE access_integrity SET generation = generation - 5",
    );
    let report = assert_refused_as_not_the_verified_data(&store);
    assert!(report.differences_from_memory.is_none());
}

/// `accept` with the fingerprint of an older copy does what the operator asked: the older
/// data is used. The generation still rises above the one that was verified last.
#[test]
fn accepting_an_older_copy_never_repeats_a_generation() {
    let (store, old, verified) = rolled_back_while_running();
    assert!(verified > old);
    let report = assert_refused_as_not_the_verified_data(&store);
    let new = store.accept_access(old, &report.fingerprint()).unwrap();
    assert!(new > verified, "{new} {verified}");
    assert!(store.verify_access().unwrap().is_ok());
}

fn backup_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let dir = tempfile::tempdir_in(base).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn files_in(dir: &Path) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

#[test]
fn a_normal_backup_is_verified_and_audited() {
    let store = populated();
    let dir = backup_dir();
    let (path, summary) = store.backup_into(dir.path(), false).unwrap();
    assert!(path.exists());
    assert_eq!(summary.generation_verified, Some(true));
    let events = audit_actions(&store, "store.backup");
    assert_eq!(events.len(), 1);
    assert!(events[0].detail.contains("(verified)"), "{events:?}");
}

#[test]
fn a_backup_is_refused_while_the_access_data_has_failed() {
    let (store, _, _) = rolled_back_while_running();
    assert!(
        store
            .create_identity(&n("x"), IdentityKind::Runner)
            .is_err()
    );
    let dir = backup_dir();
    for staging in [false, true] {
        assert!(matches!(
            store.backup_into(dir.path(), staging),
            Err(StoreError::BackupAccessUnverified)
        ));
    }
    assert_eq!(files_in(dir.path()), 0);
    assert!(audit_actions(&store, "store.backup").is_empty());
    assert_eq!(
        StoreError::BackupAccessUnverified.to_string(),
        "the server does not trust its access data now, so it makes no backup that would look verified: run `serafd access verify` and do what it says; do not seal the server if it warns against that"
    );
}

#[test]
fn a_backup_refuses_an_older_copy_the_server_has_not_noticed_yet() {
    let (store, _, _) = rolled_back_while_running();
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
    let dir = backup_dir();
    assert!(matches!(
        store.backup_into(dir.path(), false),
        Err(StoreError::BackupAccessUnverified)
    ));
    assert_eq!(files_in(dir.path()), 0);
    assert!(audit_actions(&store, "store.backup").is_empty());
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
}

#[test]
fn lists_mark_the_rows_that_differ_from_the_held_copy() {
    let (store, _, _) = rolled_back_while_running();
    assert!(
        store
            .create_identity(&n("x"), IdentityKind::Runner)
            .is_err()
    );
    let ids = store.list_identities().unwrap();
    let verified = |name: &str| ids.iter().find(|i| i.name == n(name)).unwrap().verified;
    assert!(!verified("r1"));
    assert!(verified("p1"));
}

#[test]
fn lists_mark_every_row_when_no_copy_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let store = failed_file_store(
        dir.path(),
        "UPDATE identities SET created_at = created_at + 1",
    );
    assert!(store.list_identities().unwrap().iter().all(|i| !i.verified));
    assert!(store.list_rules(None).unwrap().iter().all(|r| !r.verified));
    assert!(
        store
            .list_protected_environments()
            .unwrap()
            .iter()
            .all(|p| !p.verified)
    );
}

#[test]
fn lists_mark_nothing_when_all_is_well() {
    let store = populated();
    assert!(store.list_identities().unwrap().iter().all(|i| i.verified));
    assert!(store.list_rules(None).unwrap().iter().all(|r| r.verified));
    assert!(
        store
            .list_protected_environments()
            .unwrap()
            .iter()
            .all(|p| p.verified)
    );
}

#[test]
fn the_advice_for_data_that_differs_from_the_held_copy() {
    let (store, _, _) = rolled_back_while_running();
    let report = assert_refused_as_not_the_verified_data(&store);
    assert!(!report.differences_from_memory.as_ref().unwrap().is_empty());
    let (g, f) = (report.generation.unwrap(), report.fingerprint());
    assert_eq!(
        report.advice(),
        format!(
            "the data verifies on its own, but it is not the data this server verified last, so it may be an older copy that someone put back: do not seal or restart the server, because it would then use this data; first stop whoever can write to the volume, then run `serafd access reset` (every machine must enroll again), or, only if you can explain the differences above, first block the runners' access to the port, then run `serafd access accept --generation {g} --fingerprint {f}` and then at once revoke again what was revoked since"
        )
    );
}

#[test]
fn the_advice_for_data_that_is_the_held_copy_again() {
    let store = populated();
    exec(
        &store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    assert!(
        store
            .create_identity(&n("x"), IdentityKind::Runner)
            .is_err()
    );
    exec(
        &store,
        "UPDATE access_integrity SET generation = generation - 5",
    );
    let report = assert_refused_as_not_the_verified_data(&store);
    assert_eq!(report.differences_from_memory, Some(Vec::new()));
    let (g, f) = (report.generation.unwrap(), report.fingerprint());
    assert_eq!(
        report.advice(),
        format!(
            "the data is again the data this server verified last, but it was changed in between: find out who can write to the volume, then run `serafd access accept --generation {g} --fingerprint {f}`"
        )
    );
}

#[test]
fn the_advice_for_data_without_a_held_copy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    drop(store);
    let store = Store::open(&path).unwrap();
    exec(
        &store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    store.unseal(&pass()).unwrap();
    exec(
        &store,
        "UPDATE access_integrity SET generation = generation - 5",
    );
    let report = assert_refused_as_not_the_verified_data(&store);
    assert!(report.differences_from_memory.is_none());
    let (g, f) = (report.generation.unwrap(), report.fingerprint());
    assert_eq!(
        report.advice(),
        format!(
            "the data verifies now, but it did not when the server was unsealed, and there is no verified copy to compare it with: review it with `serafd identity ls` and `serafd rule ls`, compare the generation with the highest one in the server's log, then run `serafd access accept --generation {g} --fingerprint {f}` if it is right, or `serafd access reset` if it is not"
        )
    );
}

#[test]
fn a_difference_shows_both_sides_and_no_secret() {
    let (store, _, _) = rolled_back_while_running();
    let report = assert_refused_as_not_the_verified_data(&store);
    let diffs = report.differences_from_memory.unwrap();
    let line = diffs.iter().find(|d| d.contains("name r1")).unwrap();
    assert!(
        line.starts_with("identities ")
            && line.contains(": now name r1, kind runner, status active")
            && line.contains("; verified last: name r1, kind runner, status revoked"),
        "{line}"
    );
    // The tokens of the older copy are listed without their verifiers.
    let text = diffs.join("\n");
    assert!(!text.contains(&"08".repeat(32)), "{text}");
    assert!(!text.contains("verifier"), "{text}");
}

#[test]
fn a_difference_in_a_field_that_is_not_shown_says_so() {
    let store = populated();
    exec(
        &store,
        "UPDATE certificate_authorities SET key_blob = zeroblob(80) WHERE ca_id = 1",
    );
    let diffs = store
        .verify_access()
        .unwrap()
        .differences_from_memory
        .unwrap();
    assert!(
        diffs.len() == 1 && diffs[0].ends_with(" (a field that is not shown differs)"),
        "{diffs:?}"
    );
}

/// Only the stored MAC of a row is changed: the row fails, so the server must refuse the data,
/// and the advised `accept` must work.
#[test]
fn a_changed_row_mac_alone_fails_verify_and_can_be_accepted() {
    let store = populated();
    exec(
        &store,
        "UPDATE identities SET mac = zeroblob(32) WHERE name = 'r1'",
    );
    let report = store.verify_access().unwrap();
    assert!(!report.is_ok() && report.failed_rows.len() == 1);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    assert!(store.verify_access().unwrap().is_ok());
}

#[test]
fn a_row_on_one_side_only_says_which_side() {
    let store = populated();
    exec(
        &store,
        "INSERT INTO identities VALUES (x'00000000000040008000000000000001', 1, 'sneaky', 2, NULL, 1, 1, NULL, zeroblob(32)); \
         DELETE FROM access_rules",
    );
    let diffs = store
        .verify_access()
        .unwrap()
        .differences_from_memory
        .unwrap();
    assert!(
        diffs
            .iter()
            .any(|d| d.contains("only in the database: name sneaky")),
        "{diffs:?}"
    );
    assert!(
        diffs.iter().any(|d| d.starts_with("access_rules ")
            && d.contains("only in the data this server verified last")),
        "{diffs:?}"
    );
}

#[test]
fn rows_edited_with_an_untouched_integrity_row_fail_verify_and_can_be_accepted() {
    let store = populated();
    exec(&store, "UPDATE identities SET created_at = created_at + 1");
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
    let report = store.verify_access().unwrap();
    assert!(!report.is_ok());
    assert!(!report.failed_rows.is_empty());
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    let (g, f) = (report.generation.unwrap(), report.fingerprint());
    let new = store.accept_access(g, &f).unwrap();
    assert!(new > g);
    assert!(store.verify_access().unwrap().is_ok());
}

#[test]
fn last_seen_updates_and_an_empty_store_never_fail_verify() {
    let store = populated();
    exec(&store, "UPDATE identities SET last_seen_at = 12345");
    assert!(store.verify_access().unwrap().is_ok());
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
    let empty = new_store();
    assert!(empty.verify_access().unwrap().is_ok());
    assert!(matches!(empty.access_status(), AccessStatus::Empty));
}

#[test]
fn the_audit_entry_of_accept_says_when_the_generation_is_below_the_verified_one() {
    let (store, old, verified) = rolled_back_while_running();
    let report = assert_refused_as_not_the_verified_data(&store);
    store.accept_access(old, &report.fingerprint()).unwrap();
    let events = audit_actions(&store, "access.accept");
    assert_eq!(events.len(), 1);
    assert!(
        events[0].detail.contains(&format!(
            "the accepted generation is below generation {verified}, which this server verified last"
        )),
        "{events:?}"
    );
}

#[test]
fn the_audit_entry_of_accept_has_no_note_for_data_that_is_not_older() {
    let store = populated();
    exec(&store, "UPDATE identities SET created_at = created_at + 1");
    let report = store.verify_access().unwrap();
    store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    let events = audit_actions(&store, "access.accept");
    assert!(!events[0].detail.contains("below"), "{events:?}");
}

#[test]
fn a_tampered_database_unseals_with_the_access_data_failed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    drop(store);
    Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE identities SET kind = 2")
        .unwrap();

    let store = reopen(&path);
    assert_eq!(store.state(), crate::SealState::Unsealed);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!("expected a failure")
    };
    assert_eq!(report.failed_rows.len(), 1);
    assert_eq!(report.failed_rows[0].0, Table::Identities);
    assert!(matches!(
        store.authenticate(&cert, T0, peer()),
        Err(AccessError::AccessIntegrity)
    ));
    // Operators can still work: listing marks the failing row.
    let listed = store.list_identities().unwrap();
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].verified);
    assert!(matches!(store.cas(), Err(AccessError::AccessIntegrity)));
}

// ---- 17. accept and reset ----

#[test]
fn accepting_reviewed_data_makes_the_store_verify_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    drop(store);
    Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE identities SET created_at = created_at + 1")
        .unwrap();

    let store = reopen(&path);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!("expected a failure")
    };
    let reviewed = report.generation.unwrap();
    // Everything but the two recovery commands is refused while the check has failed.
    assert!(matches!(
        store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(
        store.add_rule(&n("r1"), &Rule::Global),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(
        store.set_environment_protected(&repo("a"), &envn("b"), true),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(
        store.revoke_identity(&n("r1")),
        Err(AccessError::AccessIntegrity)
    ));
    let fingerprint = report.fingerprint();
    assert!(matches!(
        store.accept_access(reviewed + 1, &fingerprint),
        Err(AccessError::GenerationMismatch { current }) if current == reviewed
    ));
    assert!(matches!(
        store.accept_access(0, &fingerprint),
        Err(AccessError::GenerationMismatch { .. })
    ));
    let new = store.accept_access(reviewed, &fingerprint).unwrap();
    assert_eq!(new, reviewed + 1);
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified { generation: new }
    );
    assert!(store.verify_access().unwrap().is_ok());
    assert!(store.authenticate(&cert, T0 + 1, peer()).is_ok());
    let events = audit_actions(&store, "access.accept");
    assert_eq!(events.len(), 1);
    assert!(events[0].detail.ends_with(&format!("generation {new}")));
    drop(store);
    // And it survives an unseal.
    let store = reopen(&path);
    assert!(
        matches!(store.access_status(), AccessStatus::Verified { generation } if generation >= new)
    );
}

#[test]
fn resetting_keeps_the_cas_and_the_variables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    store.add_rule(&n("r1"), &repo_rule("web")).unwrap();
    store
        .set_environment_protected(&repo("web"), &envn("prod"), true)
        .unwrap();
    store
        .set_variable(&Target::Global, &var("KEEP"), &val("kept"), true)
        .unwrap();
    let ca_key = store.cas().unwrap().remove(0).1.as_bytes().to_vec();
    drop(store);
    Connection::open(&path)
        .unwrap()
        .execute_batch("DELETE FROM access_rules")
        .unwrap();

    let store = reopen(&path);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    let generation_before = match store.access_status() {
        AccessStatus::Failed(r) => r.generation.unwrap(),
        _ => unreachable!(),
    };
    let outcome = store.reset_access().unwrap();
    let new = outcome.generation;
    assert!(new > generation_before);
    assert!(outcome.dropped_cas.is_empty());
    // Nothing proves that no lifecycle row was deleted.
    let notice = outcome.notice().unwrap();
    assert!(
        notice.starts_with("the reset had no verified data"),
        "{notice}"
    );
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified { generation: new }
    );
    assert!(store.list_identities().unwrap().is_empty());
    assert!(store.list_protected_environments().unwrap().is_empty());
    assert_eq!(count(&store, "SELECT count(*) FROM certificates"), 0);
    assert_eq!(count(&store, "SELECT count(*) FROM enrollment_tokens"), 0);
    let cas = store.cas().unwrap();
    assert_eq!(cas.len(), 1);
    assert!(cas[0].1.as_bytes() == ca_key.as_slice());
    assert_eq!(
        store
            .get_variable(&Target::Global, &var("KEEP"), None)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "kept"
    );
    assert_eq!(audit_actions(&store, "access.reset").len(), 1);
    drop(store);
    assert!(matches!(
        reopen(&path).access_status(),
        AccessStatus::Verified { .. }
    ));
}

#[test]
fn accepting_data_without_an_integrity_row_uses_generation_zero() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    store
        .create_identity(&n("r1"), IdentityKind::Runner)
        .unwrap();
    drop(store);
    Connection::open(&path)
        .unwrap()
        .execute_batch("DELETE FROM access_integrity")
        .unwrap();
    let store = reopen(&path);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!()
    };
    assert_eq!(report.generation, None);
    assert_eq!(store.accept_access(0, &report.fingerprint()).unwrap(), 1);
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { generation: 1 }
    ));
}

// ---- 17b. review fixes: fingerprint, review in Failed, reset, messages ----

/// A file store with a CA, an enrolled runner, rules and protections, tampered with
/// `sql` while closed, and reopened: its access data is `Failed`.
fn failed_file_store(dir: &Path, sql: &str) -> Store {
    let path = dir.join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    add_ca(&store, 2, CaState::Next);
    enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    store.add_rule(&n("r1"), &repo_rule("web")).unwrap();
    store.add_rule(&n("r1"), &repo_rule("api")).unwrap();
    store
        .set_environment_protected(&repo("web"), &envn("prod"), true)
        .unwrap();
    store
        .set_environment_protected(&repo("web"), &envn("stage"), true)
        .unwrap();
    drop(store);
    Connection::open(&path).unwrap().execute_batch(sql).unwrap();
    let store = reopen(&path);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    store
}

#[test]
fn accept_is_bound_to_the_rows_that_were_reviewed() {
    let dir = tempfile::tempdir().unwrap();
    let store = failed_file_store(
        dir.path(),
        "UPDATE identities SET created_at = created_at + 1",
    );
    let report = store.verify_access().unwrap();
    let reviewed = report.generation.unwrap();
    let fingerprint = report.fingerprint();
    assert_eq!(fingerprint.len(), 32);
    assert!(fingerprint.bytes().all(|b| b.is_ascii_hexdigit()));
    // The same rows give the same fingerprint.
    assert_eq!(store.verify_access().unwrap().fingerprint(), fingerprint);
    // The rows change again after the review, with the generation untouched.
    exec(&store, "UPDATE identities SET created_at = created_at + 1");
    let again = store.verify_access().unwrap();
    assert_eq!(again.generation, Some(reviewed));
    assert_ne!(again.fingerprint(), fingerprint);
    assert!(matches!(
        store.accept_access(reviewed, &fingerprint),
        Err(AccessError::FingerprintMismatch)
    ));
    assert!(matches!(
        store.accept_access(reviewed, &"0".repeat(32)),
        Err(AccessError::FingerprintMismatch)
    ));
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    // Reviewing the new rows lets the operator accept them, in either case of hex.
    let new = store
        .accept_access(reviewed, &again.fingerprint().to_uppercase())
        .unwrap();
    assert_eq!(new, reviewed + 1);
    assert!(store.verify_access().unwrap().is_ok());
}

#[test]
fn a_fingerprint_must_have_the_form_verify_shows() {
    let dir = tempfile::tempdir().unwrap();
    let store = failed_file_store(
        dir.path(),
        "UPDATE identities SET created_at = created_at + 1",
    );
    let report = store.verify_access().unwrap();
    let generation = report.generation.unwrap();
    for bad in [
        "",
        "abcd",
        &report.fingerprint()[..16],
        &format!("{}00", report.fingerprint()),
        &format!("{}zz", &report.fingerprint()[..30]),
    ] {
        assert!(
            matches!(
                store.accept_access(generation, bad),
                Err(AccessError::InvalidFingerprint)
            ),
            "{bad}"
        );
    }
}

#[test]
fn accept_is_refused_unless_the_check_failed() {
    let store = populated();
    let report = store.verify_access().unwrap();
    assert!(matches!(
        store.accept_access(report.generation.unwrap(), &report.fingerprint()),
        Err(AccessError::NothingToAccept)
    ));
    let text = AccessError::NothingToAccept.to_string();
    assert!(text.contains("serafd access verify"), "{text}");
    // Not even a tampered database changes that, until the state has failed: that is, until
    // `verify` or a change has found it.
    exec(&store, "UPDATE identities SET created_at = created_at + 1");
    assert!(matches!(
        store.accept_access(report.generation.unwrap(), &report.fingerprint()),
        Err(AccessError::NothingToAccept)
    ));
    assert!(matches!(
        new_store().seal_and_accept(),
        Err(AccessError::Sealed)
    ));
}

impl Store {
    fn seal_and_accept(self) -> Result<u64, AccessError> {
        self.seal();
        self.accept_access(0, &"0".repeat(32))
    }
}

#[test]
fn rules_and_protections_can_be_reviewed_while_the_check_has_failed() {
    let dir = tempfile::tempdir().unwrap();
    let store = failed_file_store(
        dir.path(),
        "UPDATE access_rules SET created_at = created_at + 1 WHERE repository = 'web'; \
         UPDATE protected_environments SET created_at = created_at + 1 WHERE environment = 'stage'",
    );
    let rules = store.list_rules(None).unwrap();
    assert_eq!(rules.len(), 2);
    let verified = |repository: &str| {
        rules
            .iter()
            .find(|r| r.rule == repo_rule(repository))
            .unwrap()
            .verified
    };
    // No copy was held, so every row is marked.
    assert!(!verified("web"));
    assert!(!verified("api"));
    assert_eq!(store.list_rules(Some(&n("r1"))).unwrap().len(), 2);
    assert!(matches!(
        store.list_rules(Some(&n("nobody"))),
        Err(AccessError::NoSuchIdentity)
    ));
    let protected = store.list_protected_environments().unwrap();
    assert_eq!(
        protected
            .iter()
            .map(|p| (p.environment.to_string(), p.verified))
            .collect::<Vec<_>>(),
        [("prod".to_owned(), false), ("stage".to_owned(), false)]
    );
    // The report says what the failed rows contain.
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!()
    };
    assert_eq!(report.failed_details.len(), report.failed_rows.len());
    assert!(
        report
            .failed_details
            .iter()
            .any(|d| d.contains("web/stage is protected"))
    );
    // Everything that changes or reads secrets stays refused.
    assert!(matches!(
        store.add_rule(&n("r1"), &Rule::Global),
        Err(AccessError::AccessIntegrity)
    ));
}

#[test]
fn a_failed_row_is_reported_with_its_decoded_contents() {
    let cases = [
        (
            "UPDATE certificate_authorities SET state = 3 WHERE ca_id = 2",
            ["state Retired", "certificate fingerprint"],
        ),
        (
            "UPDATE identities SET status = 3 WHERE name = 'r2'",
            ["name r2", "status revoked"],
        ),
        (
            "UPDATE access_rules SET created_at = created_at + 1 WHERE repository = 'api'",
            ["rule", "api"],
        ),
        (
            "UPDATE protected_environments SET created_at = 1 WHERE environment = 'stage'",
            ["web/stage is protected", "created"],
        ),
        (
            "UPDATE certificates SET state = 4 WHERE serial = x'01010101010101010101010101010101'",
            ["state Revoked", "not after"],
        ),
        (
            "UPDATE enrollment_tokens SET used_at = 5 WHERE id = x'72727272727272727272'",
            ["identity ", "used 1970"],
        ),
    ];
    for (sql, expected) in cases {
        let store = populated();
        exec(&store, sql);
        let report = store.verify_access().unwrap();
        assert_eq!(report.failed_rows.len(), 1, "{sql}");
        assert_eq!(report.failed_details.len(), 1, "{sql}");
        for needle in expected {
            assert!(
                report.failed_details[0].contains(needle),
                "{sql}: {}",
                report.failed_details[0]
            );
        }
    }
    // An unreadable row says so.
    let store = populated();
    exec(
        &store,
        "INSERT INTO identities VALUES (x'00000000000040008000000000000001', 1, 'Bad Name', 1, NULL, 1, NULL, NULL, zeroblob(32))",
    );
    let report = store.verify_access().unwrap();
    assert!(report.failed_details[0].contains("cannot be read"));
}

#[test]
fn a_set_mac_only_failure_advises_reset_over_accept() {
    let store = populated();
    exec(
        &store,
        "DELETE FROM access_rules WHERE kind = 2 AND repository = 'api'",
    );
    let report = store.verify_access().unwrap();
    assert!(report.failed_rows.is_empty() && !report.set_mac_ok);
    let advice = report.advice();
    assert!(advice.contains("deleted or rolled back"), "{advice}");
    assert!(advice.contains("serafd access reset"), "{advice}");
    // A failed row asks for a review and names the generation and fingerprint to accept.
    let store = populated();
    exec(&store, "UPDATE identities SET created_at = created_at + 1");
    let report = store.verify_access().unwrap();
    let advice = report.advice();
    assert!(advice.contains(&report.fingerprint()), "{advice}");
    assert!(advice.contains("serafd access reset"), "{advice}");
}

#[test]
fn resetting_deletes_cas_that_failed_their_check() {
    let dir = tempfile::tempdir().unwrap();
    let store = failed_file_store(
        dir.path(),
        "UPDATE certificate_authorities SET state = 3 WHERE ca_id = 2",
    );
    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.dropped_cas, [2]);
    let notice = outcome.notice().unwrap();
    assert!(notice.contains("serafd ca init"), "{notice}");
    assert_eq!(
        count(&store, "SELECT count(*) FROM certificate_authorities"),
        1
    );
    let cas = store.cas().unwrap();
    assert_eq!(cas.len(), 1);
    assert_eq!(cas[0].0.ca_id, 1);
    assert!(store.verify_access().unwrap().is_ok());
    assert_eq!(audit_actions(&store, "access.reset").len(), 1);
}

#[test]
fn a_refusal_prints_only_its_name_in_debug() {
    assert_eq!(
        format!("{:?}", AccessError::ContextDenied(DenyReason::NoRule)),
        "ContextDenied"
    );
    assert_eq!(
        format!(
            "{:?}",
            AccessError::EnrollmentRefused(TokenRefusal::AlreadyUsed { at: 5 })
        ),
        "EnrollmentRefused"
    );
    assert!(
        format!("{:?}", AccessError::Unauthenticated(AuthFailure::Revoked)).contains("Revoked")
    );
}

#[test]
fn a_principal_that_is_no_longer_accepted_learns_nothing_about_the_rules() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    let principal = store.authenticate(&cert, T0 + 1, peer()).unwrap();
    // No rule at all: the context is denied.
    assert!(matches!(
        store.read_variables(&principal, &ctx("web", None), true, &[], peer()),
        Err(AccessError::ContextDenied(_))
    ));
    store.revoke_identity(&n("r1")).unwrap();
    assert!(matches!(
        store.read_variables(&principal, &ctx("web", None), true, &[], peer()),
        Err(AccessError::Unauthenticated(AuthFailure::Revoked))
    ));
}

#[test]
fn a_personal_certificate_may_not_outlive_its_identity() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    store
        .create_identity(&n("alice"), IdentityKind::Personal)
        .unwrap();
    store
        .put_enrollment_token(
            &n("alice"),
            [5; 10],
            &[9; 32],
            IdentityKind::Personal,
            T0,
            T0 + 900,
        )
        .unwrap();
    let mut too_long = cert(5, T0);
    too_long.not_after = T0 + 30 * DAY + 1;
    assert!(matches!(
        store.complete_enrollment([5; 10], &too_long, T0, peer()),
        Err(AccessError::Store(StoreError::Integrity))
    ));
    // The token was not used by the refused attempt.
    let ok = cert(5, T0);
    store.complete_enrollment([5; 10], &ok, T0, peer()).unwrap();
    // Renewing: up to the identity's expiry, not beyond it.
    let presented = PresentedCertificate {
        identity: store.list_identities().unwrap()[0].id,
        kind: IdentityKind::Personal,
        serial: [5; 16],
        not_after: ok.not_after,
        issuer_fingerprint: ca_certificate_fingerprint(&[0x30, 0x03, 1]),
    };
    let principal = store.authenticate(&presented, T0 + DAY, peer()).unwrap();
    let mut renewal = cert(6, T0 + DAY);
    assert!(matches!(
        store.record_renewal(&principal, &renewal, T0 + DAY, peer()),
        Err(AccessError::Store(StoreError::Integrity))
    ));
    renewal.not_after = T0 + 30 * DAY;
    store
        .record_renewal(&principal, &renewal, T0 + DAY, peer())
        .unwrap();
    // A runner has no such cap.
    let runner = enroll(&store, "r1", IdentityKind::Runner, 7, T0);
    let principal = store.authenticate(&runner, T0 + 1, peer()).unwrap();
    store
        .record_renewal(&principal, &cert(8, T0 + 1000 * DAY), T0 + 1, peer())
        .unwrap();
}

// ---- 20. CA storage ----

#[test]
fn cas_round_trip_and_are_bound_to_their_number() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    add_ca(&store, 2, CaState::Next);
    let cas = store.cas().unwrap();
    assert_eq!(cas.len(), 2);
    assert_eq!((cas[0].0.ca_id, cas[0].0.state), (1, CaState::Active));
    assert_eq!(cas[0].0.cert_der, vec![0x30, 0x03, 1]);
    assert!(cas[0].1.as_bytes() == [0xa1; 64].as_slice());
    assert!(cas[1].1.as_bytes() == [0xa2; 64].as_slice());
    assert_eq!(format!("{:?}", cas[0].1), "CaKey([REDACTED])");
    // The key is stored encrypted, in the ADR 0015 format.
    let blob: Vec<u8> = store.with_conn_raw(|c| {
        c.query_row(
            "SELECT key_blob FROM certificate_authorities WHERE ca_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap()
    });
    assert_eq!(blob[0], 1);
    assert!(!blob.windows(8).any(|w| w == [0xa1; 8]));
    // Another CA number, or another active CA, is refused.
    let rec = |ca_id, state| CaRecord {
        ca_id,
        state,
        cert_der: vec![1],
        created_at: 0,
    };
    assert!(matches!(
        store.put_ca(&rec(1, CaState::Retired), &CaKey::new(vec![1])),
        Err(AccessError::CaExists)
    ));
    assert!(matches!(
        store.put_ca(&rec(3, CaState::Active), &CaKey::new(vec![1])),
        Err(AccessError::CaExists)
    ));
    assert!(
        store
            .put_ca(&rec(0, CaState::Next), &CaKey::new(vec![1]))
            .is_err()
    );
    assert!(
        store
            .put_ca(&rec(4, CaState::Next), &CaKey::new(vec![]))
            .is_err()
    );
    assert_eq!(audit_actions(&store, "ca.create").len(), 1);
    assert_eq!(audit_actions(&store, "ca.rotate").len(), 1);
}

#[test]
fn a_ca_key_swapped_to_another_ca_does_not_decrypt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    add_ca(&store, 2, CaState::Next);
    drop(store);
    // The MACs would catch this; the operator accepts the data to show that the key
    // encryption itself binds each key to its CA number.
    let conn = Connection::open(&path).unwrap();
    let blob = |id: i64| -> Vec<u8> {
        conn.query_row(
            "SELECT key_blob FROM certificate_authorities WHERE ca_id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
    };
    let (one, two) = (blob(1), blob(2));
    for (id, new) in [(1_i64, two), (2, one)] {
        conn.execute(
            "UPDATE certificate_authorities SET key_blob = ?2 WHERE ca_id = ?1",
            rusqlite::params![id, new],
        )
        .unwrap();
    }
    drop(conn);
    let store = reopen(&path);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!()
    };
    assert_eq!(report.failed_rows.len(), 2);
    // `access accept` never accepts CA rows (ADR 0023).
    assert!(matches!(
        store.accept_access(report.generation.unwrap(), &report.fingerprint()),
        Err(AccessError::CaRowsFailed)
    ));
    // Someone holding the master key can write valid MACs for the swapped rows.
    store
        .with_unsealed(|mk, conn| {
            let key = integrity::AccessKey::derive(mk)?;
            let loaded = snapshot::load(conn, &key)?;
            let generation = loaded.report.generation.unwrap() + 1;
            let tx = conn.transaction()?;
            snapshot::rewrite_all_macs(&tx, &loaded.data, &key)?;
            let set = integrity::set_mac(&key, generation, &loaded.data.macs(&key)?)?;
            snapshot::write_integrity(&tx, generation, &set, T0)?;
            tx.commit()?;
            Ok(())
        })
        .unwrap();
    drop(store);
    let store = reopen(&path);
    assert!(matches!(
        store.cas(),
        Err(AccessError::Store(StoreError::Integrity))
    ));
}

#[test]
fn ca_and_key_operations_are_refused_while_sealed() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    store.seal();
    let rec = CaRecord {
        ca_id: 5,
        state: CaState::Next,
        cert_der: vec![1],
        created_at: 0,
    };
    assert!(matches!(
        store.put_ca(&rec, &CaKey::new(vec![1])),
        Err(AccessError::Sealed)
    ));
    assert!(matches!(store.cas(), Err(AccessError::Sealed)));
    assert!(matches!(
        store.enrollment_token_key(),
        Err(AccessError::Sealed)
    ));
    assert!(matches!(
        store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::Sealed)
    ));
    assert!(store.verify_access().is_err());
}

#[test]
fn the_token_key_is_stable_per_store_and_not_the_access_key() {
    let store = new_store();
    let a = store.enrollment_token_key().unwrap();
    let b = store.enrollment_token_key().unwrap();
    assert!(a.as_bytes().eq(b.as_bytes()));
    assert_eq!(format!("{a:?}"), "TokenKey([REDACTED])");
    assert!(a.as_bytes().iter().any(|byte| *byte != 0));
    let other = new_store().enrollment_token_key().unwrap();
    assert!(a.as_bytes().ne(other.as_bytes()));
}

// ---- 21. last seen ----

#[test]
fn last_seen_is_outside_the_mac_and_written_at_most_hourly() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    let seen = |s: &Store| s.list_identities().unwrap()[0].last_seen_at;
    assert_eq!(seen(&store), None);
    store.authenticate(&cert, T0 + 10, peer()).unwrap();
    assert_eq!(seen(&store), Some(T0 + 10));
    let before_gen = generation(&store);
    store.authenticate(&cert, T0 + 20, peer()).unwrap();
    assert_eq!(seen(&store), Some(T0 + 10));
    store.authenticate(&cert, T0 + 10 + 3600, peer()).unwrap();
    assert_eq!(seen(&store), Some(T0 + 10), "not older than an hour yet");
    store.authenticate(&cert, T0 + 10 + 3601, peer()).unwrap();
    assert_eq!(seen(&store), Some(T0 + 3611));
    assert_eq!(
        generation(&store),
        before_gen,
        "last_seen_at never changes the generation"
    );
    assert!(
        store.verify_access().unwrap().is_ok(),
        "and is not covered by the row MAC"
    );
    // Enrolling or renewing keeps the stored value.
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM identities WHERE last_seen_at IS NOT NULL"
        ),
        1
    );
}

// ---- 22. pruning ----

#[test]
fn old_certificate_and_token_records_are_pruned_at_the_next_change() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let now = crate::keystore::now();
    let late = |s: u8, at: i64| NewCertificate {
        serial: [s; 16],
        ca_id: 1,
        issued_at: at,
        not_after: at + 100,
    };
    for (name, token) in [("a", 1_u8), ("b", 2)] {
        store
            .create_identity(&n(name), IdentityKind::Runner)
            .unwrap();
        let expires = if name == "a" {
            now + 100
        } else {
            now + 10 * DAY
        };
        store
            .put_enrollment_token(
                &n(name),
                [token; 10],
                &[1; 32],
                IdentityKind::Runner,
                now,
                expires,
            )
            .unwrap();
    }
    store
        .complete_enrollment([1; 10], &late(1, now), now + 10, peer())
        .unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM certificates"), 1);
    assert_eq!(count(&store, "SELECT count(*) FROM enrollment_tokens"), 2);
    // Six days after expiry nothing is deleted; after seven, the next change deletes it.
    store
        .complete_enrollment(
            [2; 10],
            &late(2, now + 3 * DAY),
            now + 100 + 6 * DAY,
            peer(),
        )
        .unwrap();
    assert_eq!(count(&store, "SELECT count(*) FROM certificates"), 2);
    assert_eq!(count(&store, "SELECT count(*) FROM enrollment_tokens"), 2);
    store
        .put_enrollment_token(
            &n("a"),
            [3; 10],
            &[1; 32],
            IdentityKind::Runner,
            now,
            now + 20 * DAY,
        )
        .unwrap();
    let t = now + 200 + 7 * DAY + 1;
    store
        .complete_enrollment([3; 10], &late(3, t), t, peer())
        .unwrap();
    let serials: Vec<u8> = snap(&store).data.certs.keys().map(|k| k[0]).collect();
    assert_eq!(
        serials,
        [2, 3],
        "the first certificate expired more than 7 days ago"
    );
    let tokens: Vec<u8> = snap(&store).data.tokens.keys().map(|k| k[0]).collect();
    assert_eq!(tokens, [2, 3], "and so did the first token");
    assert!(store.verify_access().unwrap().is_ok());
}

// ---- 23. protection by name ----

#[test]
fn environments_are_protected_by_name_before_they_exist() {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    store
        .add_rule(&n("r1"), &env_rule(Some("web"), None, false))
        .unwrap();
    let principal = store.authenticate(&cert, T0 + 1, peer()).unwrap();
    let read =
        |p: &Principal| store.read_variables(p, &ctx("web", Some("prod")), true, &[], peer());
    assert!(
        read(&principal).unwrap().is_empty(),
        "unprotected: the wildcard reaches it"
    );
    assert!(
        store
            .set_environment_protected(&repo("web"), &envn("prod"), true)
            .unwrap()
    );
    assert!(
        !store
            .set_environment_protected(&repo("web"), &envn("prod"), true)
            .unwrap()
    );
    assert_eq!(
        store.list_protected_environments().unwrap(),
        [ProtectedEnvironmentInfo {
            repository: repo("web"),
            environment: envn("prod"),
            verified: true
        }]
    );
    assert!(matches!(
        read(&principal),
        Err(AccessError::ContextDenied(DenyReason::ProtectedNeedsAllow))
    ));
    // Creating the environment afterwards changes nothing.
    let web = store.ensure_repository(&repo("web")).unwrap();
    store.ensure_environment(&web, &envn("prod")).unwrap();
    assert!(matches!(
        read(&principal),
        Err(AccessError::ContextDenied(DenyReason::ProtectedNeedsAllow))
    ));
    // A runner's exact rule reaches it; a personal identity's does not.
    store
        .add_rule(&n("r1"), &env_rule(Some("web"), Some("prod"), false))
        .unwrap();
    assert!(read(&principal).is_ok());
    let person = enroll(&store, "alice", IdentityKind::Personal, 2, T0);
    store
        .add_rule(&n("alice"), &env_rule(Some("web"), Some("prod"), false))
        .unwrap();
    let alice = store.authenticate(&person, T0 + 1, peer()).unwrap();
    assert!(matches!(
        read(&alice),
        Err(AccessError::ContextDenied(DenyReason::PersonalNeedsAllow))
    ));
    store
        .add_rule(&n("alice"), &env_rule(Some("web"), Some("prod"), true))
        .unwrap();
    assert!(read(&alice).is_ok());
    // Unprotecting.
    assert!(
        store
            .set_environment_protected(&repo("web"), &envn("prod"), false)
            .unwrap()
    );
    assert!(
        !store
            .set_environment_protected(&repo("web"), &envn("prod"), false)
            .unwrap()
    );
    assert_eq!(audit_actions(&store, "environment.protect").len(), 1);
    assert_eq!(audit_actions(&store, "environment.unprotect").len(), 1);
}

// ---- 24. seal ----

#[test]
fn sealing_clears_the_access_data_and_unsealing_verifies_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    let before_gen = generation(&store);
    store.seal();
    assert_eq!(store.access_status(), AccessStatus::Sealed);
    assert!(matches!(
        store.authenticate(&cert, T0 + 1, peer()),
        Err(AccessError::Sealed)
    ));
    assert!(store.access.read().unwrap().is_sealed());
    store.unseal(&pass()).unwrap();
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified {
            generation: before_gen
        }
    );
    assert!(store.authenticate(&cert, T0 + 1, peer()).is_ok());
}

impl AccessState {
    fn is_sealed(&self) -> bool {
        matches!(self, Self::Sealed)
    }
}

#[test]
fn a_fresh_store_has_empty_access_data_and_an_uninitialized_one_is_sealed() {
    let fresh = Store::open_in_memory().unwrap();
    assert_eq!(fresh.access_status(), AccessStatus::Sealed);
    assert!(
        fresh
            .create_identity(&n("x"), IdentityKind::Runner)
            .is_err()
    );
    assert_eq!(new_store().access_status(), AccessStatus::Empty);
}

// ---- messages ----

#[test]
fn every_error_says_what_to_do_next_and_never_why_a_context_was_refused() {
    let errors = [
        AccessError::Sealed,
        AccessError::AccessIntegrity,
        AccessError::Unauthenticated(AuthFailure::UnknownCertificate {
            recorded_mismatch: true,
        }),
        AccessError::Unauthenticated(AuthFailure::Revoked),
        AccessError::Unauthenticated(AuthFailure::Superseded),
        AccessError::Unauthenticated(AuthFailure::IdentityExpired),
        AccessError::ContextDenied(DenyReason::NoRule),
        AccessError::ContextDenied(DenyReason::ProtectedNeedsAllow),
        AccessError::ContextDenied(DenyReason::PersonalNeedsAllow),
        AccessError::ReenrollmentRequired { expires_at: T0 },
        AccessError::EnrollmentRefused(TokenRefusal::WrongSecret),
        AccessError::NoSuchIdentity,
        AccessError::IdentityExists,
        AccessError::IdentityInUse,
        AccessError::CaExists,
        AccessError::GenerationMismatch { current: 3 },
        AccessError::FingerprintMismatch,
        AccessError::InvalidFingerprint,
        AccessError::NothingToAccept,
    ];
    for e in &errors {
        let text = e.to_string();
        assert!(text.contains(": "), "{text}");
        let next = text.split_once(": ").unwrap().1;
        assert!(next.len() > 8, "{text}");
        assert!(!text.to_lowercase().contains("protected"), "{text}");
    }
    let denied: Vec<String> = errors
        .iter()
        .filter(|e| matches!(e, AccessError::ContextDenied(_)))
        .map(ToString::to_string)
        .collect();
    assert!(denied.iter().all(|t| *t == denied[0]));
    assert!(
        AccessError::ReenrollmentRequired { expires_at: T0 }
            .to_string()
            .contains("2027-01-15")
    );
}

#[test]
fn identity_ids_are_the_ones_the_store_hands_out() {
    let store = new_store();
    let info = store
        .create_identity(&n("a"), IdentityKind::Runner)
        .unwrap();
    assert_eq!(info.id.to_string().parse::<IdentityId>().unwrap(), info.id);
}

// ---- initialize_with_ca (PR 4, test 29) ----

fn initial_ca(ca_id: u32, state: CaState) -> (CaRecord, CaKey) {
    (
        CaRecord {
            ca_id,
            state,
            cert_der: vec![0x30, 0x03, 0x01],
            created_at: T0,
        },
        CaKey::new(vec![0xa1; 64]),
    )
}

#[test]
fn initialize_with_ca_stores_one_active_ca_at_generation_1() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = Store::open(&path).unwrap();
    let (record, key) = initial_ca(1, CaState::Active);
    store
        .initialize_with_ca(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
            Some((&record, &key)),
        )
        .unwrap();
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified { generation: 1 }
    );
    let cas = store.cas().unwrap();
    assert_eq!(cas.len(), 1);
    assert_eq!(cas[0].0, record);
    assert!(cas[0].1.as_bytes().eq(key.as_bytes()));
    assert_eq!(audit_actions(&store, "ca.create").len(), 1);
    drop(store);

    // After a restart the access data verifies again, at the same generation.
    let store = reopen(&path);
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified { generation: 1 }
    );
    assert_eq!(store.cas().unwrap().len(), 1);
    // The CA is the active one: a second active CA is refused.
    let (second, second_key) = initial_ca(2, CaState::Active);
    assert!(matches!(
        store.put_ca(&second, &second_key),
        Err(AccessError::CaExists)
    ));
}

#[test]
fn a_failed_initialize_with_ca_leaves_no_keystore() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = Store::open(&path).unwrap();
    let invalid: Vec<(CaRecord, CaKey)> = vec![
        initial_ca(0, CaState::Active),
        initial_ca(1, CaState::Next),
        initial_ca(1, CaState::Retired),
        (
            CaRecord {
                cert_der: Vec::new(),
                ..initial_ca(1, CaState::Active).0
            },
            CaKey::new(vec![1; 8]),
        ),
        (initial_ca(1, CaState::Active).0, CaKey::new(Vec::new())),
    ];
    for (record, key) in &invalid {
        let result = store.initialize_with_ca(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
            Some((record, key)),
        );
        assert!(matches!(result, Err(StoreError::Integrity)));
        assert_eq!(store.state(), crate::SealState::Uninitialized);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM keystore"), 0);
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM certificate_authorities"),
            0
        );
        assert_eq!(count(&store, "SELECT COUNT(*) FROM access_integrity"), 0);
        assert!(store.audit_events(100).unwrap().is_empty());
    }
    // The failures did not use the store up: it can still be initialized, with a CA.
    let (record, key) = initial_ca(1, CaState::Active);
    store
        .initialize_with_ca(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
            Some((&record, &key)),
        )
        .unwrap();
    assert_eq!(store.cas().unwrap().len(), 1);
    drop(store);
    // And what is on disk is one keystore with one CA.
    assert_eq!(reopen(&path).cas().unwrap().len(), 1);
}

#[test]
fn initialize_without_a_ca_is_unchanged() {
    let store = new_store();
    assert!(store.cas().unwrap().is_empty());
    assert_eq!(store.access_status(), AccessStatus::Empty);
}
