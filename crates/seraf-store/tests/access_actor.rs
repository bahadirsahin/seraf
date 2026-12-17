//! Actor-aware access writes, as the admin UI will use them: one audit entry in the
//! write's own transaction, with the given actor, and none for a refused write.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::assert_is_empty)]

mod common;

use common::{edit, env, new_db, reopen, slug, unsealed};
use seraf_auth::audit::Actor;
use seraf_auth::types::Username;
use seraf_core::{IdentityKind, IdentityName};
use seraf_store::{AccessError, AccessStatus, Rule, Store};

const T0: i64 = 1_800_000_000;

fn alice() -> Actor {
    Actor::User(Username::parse("alice").unwrap())
}

fn iname(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

/// `(actor, action)` of every audit entry, oldest first.
fn trail(store: &Store) -> Vec<(String, String)> {
    let mut e = store.audit_events(1000).unwrap();
    e.reverse();
    e.into_iter().map(|e| (e.actor, e.action)).collect()
}

/// Runs `f` and returns the audit entries it added.
fn added<T>(store: &Store, f: impl FnOnce() -> T) -> (T, Vec<(String, String)>) {
    let before = trail(store).len();
    let out = f();
    let rows = trail(store).split_off(before);
    (out, rows)
}

fn one(rows: &[(String, String)], actor: &str, action: &str) {
    assert_eq!(rows, [(actor.to_owned(), action.to_owned())]);
}

#[test]
fn identity_writes_record_the_actor_once() {
    let store = unsealed();
    let (info, rows) = added(&store, || {
        store
            .create_identity_as(&alice(), &iname("r1"), IdentityKind::Runner)
            .unwrap()
    });
    one(&rows, "user:alice", "identity.create");

    // A taken name is refused: no row.
    let (res, rows) = added(&store, || {
        store.create_identity_as(&alice(), &iname("r1"), IdentityKind::Runner)
    });
    assert!(matches!(res, Err(AccessError::IdentityExists)));
    assert!(rows.is_empty());

    let (res, rows) = added(&store, || store.revoke_identity_as(&alice(), &iname("r1")));
    res.unwrap();
    one(&rows, "user:alice", "identity.revoke");
    let (res, rows) = added(&store, || {
        store.revoke_identity_as(&alice(), &iname("nope"))
    });
    assert!(matches!(res, Err(AccessError::NoSuchIdentity)));
    assert!(rows.is_empty());

    // delete_identity_if: refused for another id, done for the expected one.
    let other = seraf_core::IdentityId::generate().unwrap();
    let (res, rows) = added(&store, || {
        store.delete_identity_if_as(&alice(), &iname("r1"), other)
    });
    assert!(matches!(res, Err(AccessError::IdentityInUse)));
    assert!(rows.is_empty());
    let (res, rows) = added(&store, || {
        store.delete_identity_if_as(&alice(), &iname("r1"), info.id)
    });
    res.unwrap();
    one(&rows, "user:alice", "identity.delete");

    store
        .create_identity_as(&alice(), &iname("r2"), IdentityKind::Runner)
        .unwrap();
    let (res, rows) = added(&store, || store.delete_identity_as(&alice(), &iname("r2")));
    res.unwrap();
    one(&rows, "user:alice", "identity.delete");
    let (res, rows) = added(&store, || store.delete_identity_as(&alice(), &iname("r2")));
    assert!(matches!(res, Err(AccessError::NoSuchIdentity)));
    assert!(rows.is_empty());
}

#[test]
fn rule_and_protection_writes_record_the_actor_once() {
    let store = unsealed();
    store
        .create_identity(&iname("r1"), IdentityKind::Runner)
        .unwrap();

    let (res, rows) = added(&store, || {
        store.add_rule_as(&alice(), &iname("r1"), &Rule::Global)
    });
    res.unwrap();
    one(&rows, "user:alice", "rule.add");
    // The same rule again changes nothing: no row.
    let (res, rows) = added(&store, || {
        store.add_rule_as(&alice(), &iname("r1"), &Rule::Global)
    });
    res.unwrap();
    assert!(rows.is_empty());
    let (res, rows) = added(&store, || {
        store.add_rule_as(&alice(), &iname("nope"), &Rule::Global)
    });
    assert!(matches!(res, Err(AccessError::NoSuchIdentity)));
    assert!(rows.is_empty());

    let (res, rows) = added(&store, || {
        store.remove_rule_as(&alice(), &iname("r1"), &Rule::Global)
    });
    assert!(res.unwrap());
    one(&rows, "user:alice", "rule.remove");
    let (res, rows) = added(&store, || {
        store.remove_rule_as(&alice(), &iname("r1"), &Rule::Global)
    });
    assert!(!res.unwrap());
    assert!(rows.is_empty());

    let (res, rows) = added(&store, || {
        store.set_environment_protected_as(&alice(), &slug("web"), &env("prod"), true)
    });
    assert!(res.unwrap());
    one(&rows, "user:alice", "environment.protect");
    let (res, rows) = added(&store, || {
        store.set_environment_protected_as(&alice(), &slug("web"), &env("prod"), true)
    });
    assert!(!res.unwrap());
    assert!(rows.is_empty());
    let (res, rows) = added(&store, || {
        store.set_environment_protected_as(&alice(), &slug("web"), &env("prod"), false)
    });
    assert!(res.unwrap());
    one(&rows, "user:alice", "environment.unprotect");
}

#[test]
fn token_writes_record_the_actor_once() {
    let store = unsealed();
    let info = store
        .create_identity(&iname("r1"), IdentityKind::Runner)
        .unwrap();

    let (res, rows) = added(&store, || {
        store.put_enrollment_token_as(
            &alice(),
            &iname("r1"),
            [1; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
    });
    res.unwrap();
    one(&rows, "user:alice", "token.create");
    // The actor is the token's `created_by`, covered by the row MAC.
    let (token, _) = store.enrollment_token([1; 10]).unwrap().unwrap();
    assert_eq!(token.created_by, "user:alice");
    assert!(store.verify_access().unwrap().is_ok());

    let (res, rows) = added(&store, || {
        store.put_enrollment_token_for_as(
            &alice(),
            &iname("r1"),
            info.id,
            [2; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
    });
    res.unwrap();
    one(&rows, "user:alice", "token.create");

    // Another id, a wrong kind and a taken token id are refused: no row.
    let other = seraf_core::IdentityId::generate().unwrap();
    let (res, rows) = added(&store, || {
        store.put_enrollment_token_for_as(
            &alice(),
            &iname("r1"),
            other,
            [3; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
    });
    assert!(matches!(res, Err(AccessError::NoSuchIdentity)));
    let (res, rows2) = added(&store, || {
        store.put_enrollment_token_as(
            &alice(),
            &iname("r1"),
            [2; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
    });
    assert!(res.is_err());
    assert!(rows.is_empty() && rows2.is_empty());
}

#[test]
fn accept_and_reset_record_the_actor_once() {
    let (_dir, path) = new_db();
    let store = initialized_at(&path);
    store
        .create_identity(&iname("r1"), IdentityKind::Runner)
        .unwrap();
    // Nothing to accept while the check passes: refused, no row.
    let (res, rows) = added(&store, || store.accept_access_as(&alice(), 1, "00"));
    assert!(res.is_err());
    assert!(rows.is_empty());
    drop(store);

    edit(&path, "UPDATE identities SET status = 3 WHERE name = 'r1'");
    let store = reopen(&path);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!("expected a failed check");
    };
    // A wrong fingerprint is refused: no row.
    let (res, rows) = added(&store, || {
        store.accept_access_as(&alice(), report.generation.unwrap(), &"0".repeat(32))
    });
    assert!(res.is_err());
    assert!(rows.is_empty());
    let (res, rows) = added(&store, || {
        store.accept_access_as(&alice(), report.generation.unwrap(), &report.fingerprint())
    });
    res.unwrap();
    one(&rows, "user:alice", "access.accept");

    let (res, rows) = added(&store, || store.reset_access_as(&alice()));
    res.unwrap();
    one(&rows, "user:alice", "access.reset");
}

#[test]
fn the_old_names_still_record_the_container() {
    let store = unsealed();
    let (res, rows) = added(&store, || {
        store.create_identity(&iname("r1"), IdentityKind::Runner)
    });
    res.unwrap();
    one(&rows, "container", "identity.create");
    let (res, rows) = added(&store, || store.add_rule(&iname("r1"), &Rule::Global));
    res.unwrap();
    one(&rows, "container", "rule.add");
    let (res, rows) = added(&store, || {
        store.put_enrollment_token(
            &iname("r1"),
            [3; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
    });
    res.unwrap();
    one(&rows, "container", "token.create");
    let (token, _) = store.enrollment_token([3; 10]).unwrap().unwrap();
    assert_eq!(token.created_by, "container");
    let (res, rows) = added(&store, || store.reset_access());
    res.unwrap();
    one(&rows, "container", "access.reset");
}

fn initialized_at(path: &std::path::Path) -> Store {
    let store = Store::open(path).unwrap();
    store
        .initialize(&common::pass(), &common::recovery(), common::params())
        .unwrap();
    store
}
