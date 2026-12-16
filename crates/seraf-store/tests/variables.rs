//! Variable storage: scopes, versions, the secured upgrade and resolution.

#![allow(clippy::unwrap_used)]

mod common;

use common::{env, name, new_db, pass, query_i64, reopen, slug, unsealed, val};
use proptest::prelude::*;
use seraf_core::{MAX_VALUE_LEN, Scope};
use seraf_store::{Store, StoreError, Target};

fn expose(v: &seraf_store::Variable) -> &str {
    v.value.expose_secret()
}

/// Repository `web`, environment `prod`, and their targets.
fn targets(store: &Store) -> (Target, Target) {
    let repo = store.ensure_repository(&slug("web")).unwrap();
    let dep = store.ensure_environment(&repo, &env("prod")).unwrap();
    (
        Target::Repository(repo.clone()),
        Target::Deployment(dep.clone()),
    )
}

#[test]
fn roundtrip_in_all_three_scopes() {
    let store = unsealed();
    let (repo, dep) = targets(&store);
    for (target, scope, text) in [
        (Target::Workspace, Scope::Workspace, "w-value"),
        (repo, Scope::Repository, "r-value"),
        (dep, Scope::Deployment, "d-value"),
    ] {
        assert_eq!(
            store
                .set_variable(&target, &name("KEY"), &val(text), false)
                .unwrap(),
            1
        );
        let got = store
            .get_variable(&target, &name("KEY"), None)
            .unwrap()
            .unwrap();
        assert_eq!(expose(&got), text);
        assert_eq!(got.scope, scope);
        assert_eq!(got.version, 1);
        assert!(!got.secured);
        assert_eq!(got.name, name("KEY"));
    }
    // The three scopes are independent variables of the same name.
    assert_eq!(
        expose(
            &store
                .get_variable(&Target::Workspace, &name("KEY"), None)
                .unwrap()
                .unwrap()
        ),
        "w-value"
    );
}

#[test]
fn empty_unicode_and_maximum_values_roundtrip() {
    let store = unsealed();
    for (i, text) in [
        String::new(),
        "şifre-🔑".to_owned(),
        "x".repeat(MAX_VALUE_LEN),
    ]
    .iter()
    .enumerate()
    {
        let n = name(&format!("V{i}"));
        store
            .set_variable(&Target::Workspace, &n, &val(text), true)
            .unwrap();
        let got = store
            .get_variable(&Target::Workspace, &n, None)
            .unwrap()
            .unwrap();
        assert_eq!(expose(&got), text);
    }
}

#[test]
fn unknown_variables_and_versions_are_none() {
    let store = unsealed();
    assert!(
        store
            .get_variable(&Target::Workspace, &name("NOPE"), None)
            .unwrap()
            .is_none()
    );
    store
        .set_variable(&Target::Workspace, &name("A"), &val("1"), false)
        .unwrap();
    assert!(
        store
            .get_variable(&Target::Workspace, &name("A"), Some(2))
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_variable(&Target::Workspace, &name("A"), Some(0))
            .unwrap()
            .is_none()
    );
}

#[test]
fn versions_increment_and_old_versions_stay_readable() {
    let store = unsealed();
    let t = Target::Workspace;
    for (i, text) in ["one", "two", "three"].into_iter().enumerate() {
        let v = store
            .set_variable(&t, &name("A"), &val(text), false)
            .unwrap();
        assert_eq!(v, u32::try_from(i + 1).unwrap());
    }
    let current = store.get_variable(&t, &name("A"), None).unwrap().unwrap();
    assert_eq!((expose(&current), current.version), ("three", 3));
    for (v, text) in [(1, "one"), (2, "two"), (3, "three")] {
        let got = store
            .get_variable(&t, &name("A"), Some(v))
            .unwrap()
            .unwrap();
        assert_eq!((expose(&got), got.version), (text, v));
    }
}

#[test]
fn every_operation_on_a_sealed_store_fails() {
    let store = unsealed();
    let (repo, _) = targets(&store);
    let repo_id = store.find_repository(&slug("web")).unwrap().unwrap();
    store.seal();
    let sealed = |e: StoreError| matches!(e, StoreError::Sealed);
    assert!(sealed(store.ensure_repository(&slug("web")).unwrap_err()));
    assert!(sealed(store.find_repository(&slug("web")).unwrap_err()));
    assert!(sealed(
        store
            .ensure_environment(&repo_id, &env("prod"))
            .unwrap_err()
    ));
    assert!(sealed(
        store.find_environment(&repo_id, &env("prod")).unwrap_err()
    ));
    assert!(sealed(
        store
            .set_variable(&repo, &name("A"), &val("x"), false)
            .unwrap_err()
    ));
    assert!(sealed(
        store.get_variable(&repo, &name("A"), None).unwrap_err()
    ));
    assert!(sealed(
        store.delete_variable(&repo, &name("A")).unwrap_err()
    ));
    assert!(sealed(store.list_variables(&repo).unwrap_err()));
    assert!(sealed(
        store.resolve(&slug("web"), None, &name("A")).unwrap_err()
    ));
    assert!(sealed(
        store.resolve_all(&slug("web"), None, true).unwrap_err()
    ));
}

#[test]
fn an_uninitialized_store_reports_not_initialized() {
    let store = Store::open_in_memory().unwrap();
    assert!(matches!(
        store.ensure_repository(&slug("web")),
        Err(StoreError::NotInitialized)
    ));
    assert!(matches!(
        store.list_variables(&Target::Workspace),
        Err(StoreError::NotInitialized)
    ));
}

#[test]
fn securing_a_variable_reencrypts_its_whole_history() {
    let (_dir, path) = new_db();
    {
        let store = reopen_new(&path);
        let t = Target::Workspace;
        store
            .set_variable(&t, &name("A"), &val("one"), false)
            .unwrap();
        store
            .set_variable(&t, &name("A"), &val("two"), false)
            .unwrap();
        let v3 = store
            .set_variable(&t, &name("A"), &val("three"), true)
            .unwrap();
        assert_eq!(v3, 3);
        for (v, text) in [(1, "one"), (2, "two"), (3, "three")] {
            let got = store
                .get_variable(&t, &name("A"), Some(v))
                .unwrap()
                .unwrap();
            assert_eq!(expose(&got), text);
            assert!(got.secured);
        }
        let info = store.list_variables(&t).unwrap();
        assert!(info[0].secured);
        assert_eq!(info[0].current_version, 3);
    }
    // And it survives a restart.
    {
        let store = reopen(&path);
        let got = store
            .get_variable(&Target::Workspace, &name("A"), Some(1))
            .unwrap()
            .unwrap();
        assert_eq!(expose(&got), "one");
    }
    assert_eq!(
        query_i64(&path, "SELECT count(*) FROM variable_versions"),
        3
    );
}

fn reopen_new(path: &std::path::Path) -> Store {
    let store = Store::open(path).unwrap();
    store
        .initialize(&pass(), &common::recovery(), common::params())
        .unwrap();
    store
}

#[test]
fn a_secured_variable_cannot_be_unsecured() {
    let store = unsealed();
    let t = Target::Workspace;
    store
        .set_variable(&t, &name("A"), &val("one"), true)
        .unwrap();
    assert!(matches!(
        store.set_variable(&t, &name("A"), &val("two"), false),
        Err(StoreError::CannotUnsecure)
    ));
    // Nothing changed.
    let got = store.get_variable(&t, &name("A"), None).unwrap().unwrap();
    assert_eq!((expose(&got), got.version, got.secured), ("one", 1, true));
    // Writing it again as secured is fine.
    assert_eq!(
        store
            .set_variable(&t, &name("A"), &val("two"), true)
            .unwrap(),
        2
    );
}

#[test]
fn delete_removes_the_variable_and_all_its_versions() {
    let (_dir, path) = new_db();
    let store = reopen_new(&path);
    let t = Target::Workspace;
    store
        .set_variable(&t, &name("A"), &val("one"), false)
        .unwrap();
    store
        .set_variable(&t, &name("A"), &val("two"), false)
        .unwrap();
    store
        .set_variable(&t, &name("B"), &val("keep"), false)
        .unwrap();
    assert!(store.delete_variable(&t, &name("A")).unwrap());
    assert!(!store.delete_variable(&t, &name("A")).unwrap());
    assert!(store.get_variable(&t, &name("A"), None).unwrap().is_none());
    assert!(
        store
            .get_variable(&t, &name("A"), Some(1))
            .unwrap()
            .is_none()
    );
    drop(store);
    assert_eq!(
        query_i64(&path, "SELECT count(*) FROM variable_versions"),
        1
    );
    // A new variable of the same name starts over at version 1.
    let store = reopen(&path);
    assert_eq!(
        store
            .set_variable(&t, &name("A"), &val("new"), false)
            .unwrap(),
        1
    );
}

#[test]
fn list_variables_shows_metadata_for_one_target_only() {
    let store = unsealed();
    let (repo, dep) = targets(&store);
    store
        .set_variable(&Target::Workspace, &name("W"), &val("w"), false)
        .unwrap();
    store
        .set_variable(&repo, &name("B"), &val("b"), true)
        .unwrap();
    store
        .set_variable(&repo, &name("A"), &val("a"), false)
        .unwrap();
    store
        .set_variable(&repo, &name("A"), &val("a2"), false)
        .unwrap();
    store
        .set_variable(&dep, &name("D"), &val("d"), false)
        .unwrap();

    let listed = store.list_variables(&repo).unwrap();
    let summary: Vec<_> = listed
        .iter()
        .map(|i| (i.name.as_str(), i.secured, i.scope, i.current_version))
        .collect();
    assert_eq!(
        summary,
        [
            ("A", false, Scope::Repository, 2),
            ("B", true, Scope::Repository, 1)
        ]
    );
    assert!(listed.iter().all(|i| i.updated_at > 1_700_000_000));
    assert_eq!(store.list_variables(&dep).unwrap().len(), 1);
    assert_eq!(store.list_variables(&Target::Workspace).unwrap().len(), 1);
}

#[test]
fn ensure_is_idempotent_and_environments_are_per_repository() {
    let store = unsealed();
    let a = store.ensure_repository(&slug("a")).unwrap();
    let b = store.ensure_repository(&slug("b")).unwrap();
    assert_eq!(a, store.ensure_repository(&slug("a")).unwrap());
    assert_ne!(a, b);
    let ea = store.ensure_environment(&a, &env("prod")).unwrap();
    assert_eq!(ea, store.ensure_environment(&a, &env("prod")).unwrap());
    let eb = store.ensure_environment(&b, &env("prod")).unwrap();
    assert_ne!(ea, eb);
    assert_eq!(ea.repository(), &a);
    assert_eq!(
        store.find_environment(&a, &env("prod")).unwrap(),
        Some(ea.clone())
    );
    assert_eq!(store.find_environment(&a, &env("stage")).unwrap(), None);
    assert_eq!(store.find_repository(&slug("nope")).unwrap(), None);
    // The same name in two environments is two variables.
    store
        .set_variable(
            &Target::Deployment(ea.clone()),
            &name("K"),
            &val("a"),
            false,
        )
        .unwrap();
    assert!(
        store
            .get_variable(&Target::Deployment(eb.clone()), &name("K"), None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_target_of_a_missing_repository_is_a_database_error() {
    let store = unsealed();
    let other = Store::open_in_memory().unwrap();
    other
        .initialize(&pass(), &common::recovery(), common::params())
        .unwrap();
    // Ids are only meaningful in their own store; id 1 does not exist here.
    let foreign = other.ensure_repository(&slug("x")).unwrap();
    let r = store.set_variable(
        &Target::Repository(foreign.clone()),
        &name("A"),
        &val("x"),
        false,
    );
    assert!(matches!(r, Err(StoreError::Database(_))));
}

#[test]
fn precedence_is_deployment_then_repository_then_workspace() {
    let store = unsealed();
    let (repo, dep) = targets(&store);
    let (w, r, d) = (Target::Workspace, repo, dep);
    let resolve = |n: &str, e: Option<&str>| {
        let e = e.map(env);
        store
            .resolve(&slug("web"), e.as_ref(), &name(n))
            .unwrap()
            .map(|v| (expose(&v).to_owned(), v.scope))
    };

    store
        .set_variable(&w, &name("K"), &val("w"), false)
        .unwrap();
    assert_eq!(
        resolve("K", Some("prod")),
        Some(("w".into(), Scope::Workspace))
    );
    store
        .set_variable(&r, &name("K"), &val("r"), false)
        .unwrap();
    assert_eq!(
        resolve("K", Some("prod")),
        Some(("r".into(), Scope::Repository))
    );
    store
        .set_variable(&d, &name("K"), &val("d"), false)
        .unwrap();
    assert_eq!(
        resolve("K", Some("prod")),
        Some(("d".into(), Scope::Deployment))
    );

    // No environment, or another one: no deployment variables.
    assert_eq!(resolve("K", None), Some(("r".into(), Scope::Repository)));
    assert_eq!(
        resolve("K", Some("stage")),
        Some(("r".into(), Scope::Repository))
    );
    assert_eq!(resolve("MISSING", Some("prod")), None);
}

#[test]
fn an_unknown_repository_sees_only_workspace_variables() {
    let store = unsealed();
    let (repo, dep) = targets(&store);
    store
        .set_variable(&Target::Workspace, &name("W"), &val("w"), false)
        .unwrap();
    store
        .set_variable(&repo, &name("R"), &val("r"), false)
        .unwrap();
    store
        .set_variable(&dep, &name("D"), &val("d"), false)
        .unwrap();

    let ghost = slug("ghost");
    let prod = env("prod");
    assert!(
        store
            .resolve(&ghost, Some(&prod), &name("R"))
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .resolve(&ghost, Some(&prod), &name("D"))
            .unwrap()
            .is_none()
    );
    let w = store
        .resolve(&ghost, Some(&prod), &name("W"))
        .unwrap()
        .unwrap();
    assert_eq!(expose(&w), "w");
    let all = store.resolve_all(&ghost, Some(&prod), true).unwrap();
    assert_eq!(all.len(), 1);
}

#[test]
fn resolve_all_picks_the_winner_per_name_in_name_order() {
    let store = unsealed();
    let (repo, dep) = targets(&store);
    store
        .set_variable(&Target::Workspace, &name("A"), &val("a-w"), false)
        .unwrap();
    store
        .set_variable(&Target::Workspace, &name("B"), &val("b-w"), false)
        .unwrap();
    store
        .set_variable(&repo, &name("B"), &val("b-r"), false)
        .unwrap();
    store
        .set_variable(&dep, &name("B"), &val("b-d"), false)
        .unwrap();
    store
        .set_variable(&repo, &name("C"), &val("c-r"), false)
        .unwrap();

    let prod = env("prod");
    let all = store.resolve_all(&slug("web"), Some(&prod), false).unwrap();
    let got: Vec<_> = all.iter().map(|v| (v.name.as_str(), expose(v))).collect();
    assert_eq!(got, [("A", "a-w"), ("B", "b-d"), ("C", "c-r")]);

    let no_env = store.resolve_all(&slug("web"), None, false).unwrap();
    let got: Vec<_> = no_env
        .iter()
        .map(|v| (v.name.as_str(), expose(v)))
        .collect();
    assert_eq!(got, [("A", "a-w"), ("B", "b-r"), ("C", "c-r")]);
}

#[test]
fn resolve_all_never_falls_back_when_the_winner_is_secured_and_hidden() {
    let store = unsealed();
    let (repo, dep) = targets(&store);
    store
        .set_variable(&Target::Workspace, &name("K"), &val("plain-w"), false)
        .unwrap();
    store
        .set_variable(&repo, &name("K"), &val("plain-r"), false)
        .unwrap();
    store
        .set_variable(&dep, &name("K"), &val("secret-d"), true)
        .unwrap();
    store
        .set_variable(&Target::Workspace, &name("OTHER"), &val("o"), false)
        .unwrap();

    let prod = env("prod");
    let hidden = store.resolve_all(&slug("web"), Some(&prod), false).unwrap();
    let names: Vec<_> = hidden.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, ["OTHER"]);

    let shown = store.resolve_all(&slug("web"), Some(&prod), true).unwrap();
    let got: Vec<_> = shown
        .iter()
        .map(|v| (v.name.as_str(), expose(v), v.secured))
        .collect();
    assert_eq!(got, [("K", "secret-d", true), ("OTHER", "o", false)]);

    // `resolve` returns the secured winner, flagged.
    let one = store
        .resolve(&slug("web"), Some(&prod), &name("K"))
        .unwrap()
        .unwrap();
    assert!(one.secured);
}

#[test]
fn variable_debug_output_does_not_contain_the_value() {
    let store = unsealed();
    store
        .set_variable(
            &Target::Workspace,
            &name("A"),
            &val("hunter2-very-secret"),
            true,
        )
        .unwrap();
    let got = store
        .get_variable(&Target::Workspace, &name("A"), None)
        .unwrap()
        .unwrap();
    let shown = format!("{got:?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("REDACTED"));
}

#[test]
fn concurrent_writers_get_distinct_versions() {
    let store = unsealed();
    let versions: Vec<u32> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let store = &store;
                s.spawn(move || {
                    store
                        .set_variable(
                            &Target::Workspace,
                            &name("A"),
                            &val(&format!("v{i}")),
                            false,
                        )
                        .unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut sorted = versions;
    sorted.sort_unstable();
    assert_eq!(sorted, [1, 2, 3, 4]);
}

#[test]
fn proptest_values_roundtrip_through_the_store() {
    let store = unsealed();
    let (repo, dep) = targets(&store);
    let all = [Target::Workspace, repo, dep];
    // The store is shared by all cases, so each case gets its own name: a
    // generated name that repeats would otherwise hit `CannotUnsecure` when a
    // secured variable is set again as plain.
    let case = std::cell::Cell::new(0_usize);
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(64));
    runner
        .run(
            &(
                "[^\\x00]{0,2048}",
                0..3_usize,
                any::<bool>(),
                "[A-Za-z_][A-Za-z0-9_]{0,20}",
            ),
            |(text, which, secured, n)| {
                let target = &all[which];
                case.set(case.get() + 1);
                let n = name(&format!("{n}_{}", case.get()));
                let v = store
                    .set_variable(target, &n, &val(&text), secured)
                    .unwrap();
                let got = store.get_variable(target, &n, Some(v)).unwrap().unwrap();
                prop_assert_eq!(expose(&got), text.as_str());
                prop_assert_eq!(got.version, v);
                Ok(())
            },
        )
        .unwrap();
}
