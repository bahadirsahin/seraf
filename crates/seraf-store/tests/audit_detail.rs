//! The optional detail suffix of the actor-aware writes: appended after the store's own
//! detail, absent without it, and validated when built.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::{edit, env, name, new_db, reopen, slug, unsealed, val};
use seraf_auth::audit::Actor;
use seraf_auth::types::Username;
use seraf_core::{IdentityKind, IdentityName};
use seraf_store::{
    AccessStatus, Acting, AuditDetail, AuditDetailError, Rule, SecuredChoice, Store, TargetName,
};

const T0: i64 = 1_800_000_000;

fn alice() -> Actor {
    Actor::User(Username::parse("alice").unwrap())
}

fn iname(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

fn detail() -> AuditDetail {
    AuditDetail::new([("uid", "501"), ("session", "ab12-cd")]).unwrap()
}

const SUFFIX: &str = " uid=501 session=ab12-cd";

/// `(action, detail)` of the entries `f` adds, oldest first.
fn added<T>(store: &Store, f: impl FnOnce() -> T) -> (T, Vec<(String, String)>) {
    let count = |s: &Store| s.audit_events(1000).unwrap().len();
    let before = count(store);
    let out = f();
    let mut all = store.audit_events(1000).unwrap();
    all.reverse();
    let rows = all
        .into_iter()
        .skip(before)
        .map(|e| (e.action, e.detail))
        .collect();
    (out, rows)
}

/// Runs the same write with and without the suffix; the one row differs by the suffix only.
fn pair(
    plain: impl FnOnce(&Actor, &Store),
    suffixed: impl FnOnce(Acting<'_>, &Store),
    setup: impl Fn(&Store),
    action: &str,
) {
    let actor = alice();
    let a = unsealed();
    setup(&a);
    let ((), rows_a) = added(&a, || plain(&actor, &a));
    let b = unsealed();
    setup(&b);
    let ((), rows_b) = added(&b, || suffixed(Acting::with_detail(&actor, detail()), &b));
    assert_eq!(rows_a.len(), 1);
    assert_eq!(rows_a[0].0, action);
    assert_eq!(rows_b[0].0, action);
    assert_eq!(rows_b.len(), 1);
    // Identity ids are random; mask them.
    let mask = |d: &str| match d.find(" id ") {
        Some(i) => format!("{}<id>{}", &d[..i], &d[d.find(';').unwrap()..]),
        None => d.to_owned(),
    };
    assert_eq!(
        mask(&rows_b[0].1),
        format!("{}{SUFFIX}", mask(&rows_a[0].1))
    );
}

fn with_runner(s: &Store) {
    s.create_identity(&iname("r1"), IdentityKind::Runner)
        .unwrap();
}

#[test]
fn identity_rule_and_token_writes_append_the_suffix() {
    pair(
        |a, s| {
            s.create_identity_as(a, &iname("r1"), IdentityKind::Runner)
                .unwrap();
        },
        |a, s| {
            s.create_identity_as(a, &iname("r1"), IdentityKind::Runner)
                .unwrap();
        },
        |_| {},
        "identity.create",
    );
    pair(
        |a, s| {
            s.add_rule_as(a, &iname("r1"), &Rule::Global).unwrap();
        },
        |a, s| {
            s.add_rule_as(a, &iname("r1"), &Rule::Global).unwrap();
        },
        with_runner,
        "rule.add",
    );
    let token = |a: Acting<'_>, s: &Store| {
        s.put_enrollment_token_as(
            a,
            &iname("r1"),
            [1; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    };
    pair(
        |a, s| token(a.into(), s),
        |a, s| token(a, s),
        with_runner,
        "token.create",
    );
}

#[test]
fn other_identity_and_protection_writes_take_a_suffix_too() {
    let store = unsealed();
    let actor = alice();
    let acting = || Acting::with_detail(&actor, detail());
    with_runner(&store);
    let (res, rows) = added(&store, || {
        store.set_environment_protected_as(acting(), &slug("web"), &env("prod"), true)
    });
    assert!(res.unwrap());
    assert!(rows[0].1.ends_with(SUFFIX));
    let (res, rows) = added(&store, || store.revoke_identity_as(acting(), &iname("r1")));
    res.unwrap();
    assert!(rows[0].1.ends_with(SUFFIX));
    let (res, rows) = added(&store, || {
        store.remove_rule_as(acting(), &iname("r1"), &Rule::Global)
    });
    assert!(!res.unwrap() && rows.is_empty());
    let (res, rows) = added(&store, || store.delete_identity_as(acting(), &iname("r1")));
    res.unwrap();
    assert!(rows[0].1.ends_with(SUFFIX));
}

#[test]
fn accept_and_reset_append_the_suffix() {
    let (_dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store
        .initialize(&common::pass(), &common::recovery(), common::params())
        .unwrap();
    with_runner(&store);
    drop(store);
    edit(&path, "UPDATE identities SET status = 3 WHERE name = 'r1'");
    let store = reopen(&path);
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!("expected a failed check");
    };
    let actor = alice();
    let (res, rows) = added(&store, || {
        store.accept_access_as(
            Acting::with_detail(&actor, detail()),
            report.generation.unwrap(),
            &report.fingerprint(),
        )
    });
    res.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "access.accept");
    assert!(rows[0].1.starts_with("accepted the data") && rows[0].1.ends_with(SUFFIX));
    let (res, rows) = added(&store, || {
        store.reset_access_as(Acting::with_detail(&actor, detail()))
    });
    res.unwrap();
    assert_eq!(rows[0].0, "access.reset");
    assert!(rows[0].1.ends_with(SUFFIX));
}

#[test]
fn variable_writes_append_the_suffix_and_plain_ones_do_not() {
    let actor = alice();
    let target = TargetName::Environment(slug("web"), env("prod"));
    let plain = unsealed();
    let ((), p) = added(&plain, || {
        plain
            .put_variable_as(
                &actor,
                &target,
                &name("K"),
                Some(&val("v")),
                SecuredChoice::Plain,
            )
            .unwrap();
    });
    let suffixed = unsealed();
    let ((), s) = added(&suffixed, || {
        suffixed
            .put_variable_as(
                Acting::with_detail(&actor, detail()),
                &target,
                &name("K"),
                Some(&val("v")),
                SecuredChoice::Plain,
            )
            .unwrap();
    });
    // repository.create, environment.create, variable.set: each carries the suffix.
    assert_eq!(p.len(), 3);
    let expected: Vec<_> = p
        .iter()
        .map(|(a, d)| (a.clone(), format!("{d}{SUFFIX}")))
        .collect();
    assert_eq!(s, expected);

    let (res, rows) = added(&suffixed, || {
        suffixed.delete_variable_as(Acting::with_detail(&actor, detail()), &target, &name("K"))
    });
    assert!(res.unwrap());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "variable.delete");
    assert!(rows[0].1.ends_with(SUFFIX));
    let (res, rows) = added(&plain, || {
        plain.delete_variable_as(&actor, &target, &name("K"))
    });
    assert!(res.unwrap());
    assert!(!rows[0].1.contains("uid="));
}

#[test]
fn the_detail_is_validated_when_built() {
    let ok = |k: &str, v: &str| AuditDetail::new([(k, v)]);
    assert!(ok("session", "a-b_c.1/~").is_ok());
    assert!(AuditDetail::new([]).is_ok());
    assert_eq!(ok("", "v"), Err(AuditDetailError::InvalidKey));
    assert_eq!(ok("Up", "v"), Err(AuditDetailError::InvalidKey));
    assert_eq!(ok("a b", "v"), Err(AuditDetailError::InvalidKey));
    assert_eq!(ok("k1", "v"), Err(AuditDetailError::InvalidKey));
    assert_eq!(ok(&"k".repeat(33), "v"), Err(AuditDetailError::InvalidKey));
    assert!(ok(&"k".repeat(32), "v").is_ok());
    assert_eq!(ok("k", ""), Err(AuditDetailError::InvalidValue));
    assert_eq!(ok("k", "a b"), Err(AuditDetailError::InvalidValue));
    assert_eq!(ok("k", "a=b"), Err(AuditDetailError::InvalidValue));
    assert_eq!(ok("k", "a\nb"), Err(AuditDetailError::InvalidValue));
    assert_eq!(ok("k", "a\u{e9}"), Err(AuditDetailError::InvalidValue));
    assert_eq!(
        ok("k", &"v".repeat(129)),
        Err(AuditDetailError::InvalidValue)
    );
    assert!(ok("k", &"v".repeat(128)).is_ok());
    assert_eq!(
        AuditDetail::new([("a", "1"), ("b", "2"), ("c", "3"), ("d", "4"), ("e", "5")]),
        Err(AuditDetailError::TooManyPairs)
    );
    assert!(AuditDetail::new([("a", "1"), ("b", "2"), ("c", "3"), ("d", "4")]).is_ok());
}
