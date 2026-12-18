//! What the `var` commands need from the store: the secured choice, the full
//! listing, and the audit entries written in the same transaction.

#![allow(clippy::unwrap_used)]

mod common;

use common::{edit, env, name, new_db, reopen, slug, unsealed, val};
use seraf_core::Scope;
use seraf_store::{AuditEvent, AuditOutcome, SecuredChoice, Store, StoreError, Target};

fn events(store: &Store) -> Vec<AuditEvent> {
    let mut all = store.audit_events(100).unwrap();
    all.reverse();
    all
}

fn details(store: &Store) -> Vec<(String, String)> {
    events(store)
        .into_iter()
        .map(|e| (e.action, e.detail))
        .collect()
}

#[test]
fn the_choice_decides_the_flag_for_new_plain_and_secured_variables() {
    let store = unsealed();
    let t = &Target::Global;
    let put = |n: &str, c| store.put_variable(t, &name(n), &val("v"), c).unwrap();

    // New variables: keep means secured.
    for (n, choice, secured) in [
        ("A", SecuredChoice::Keep, true),
        ("B", SecuredChoice::Secured, true),
        ("C", SecuredChoice::Plain, false),
    ] {
        let o = put(n, choice);
        assert_eq!(
            (o.version, o.secured, o.created, o.newly_secured),
            (1, secured, true, false)
        );
    }
    // Existing plain: keep stays plain, secured upgrades, plain stays plain.
    let o = put("C", SecuredChoice::Keep);
    assert_eq!(
        (o.version, o.secured, o.created, o.newly_secured),
        (2, false, false, false)
    );
    let o = put("C", SecuredChoice::Plain);
    assert_eq!((o.version, o.secured, o.newly_secured), (3, false, false));
    let o = put("C", SecuredChoice::Secured);
    assert_eq!(
        (o.version, o.secured, o.created, o.newly_secured),
        (4, true, false, true)
    );
    // Existing secured: keep and secured stay secured.
    let o = put("C", SecuredChoice::Keep);
    assert_eq!((o.version, o.secured, o.newly_secured), (5, true, false));
    let o = put("C", SecuredChoice::Secured);
    assert_eq!((o.version, o.secured, o.newly_secured), (6, true, false));
    // The upgraded variable still reads, all versions.
    for v in 1..=6 {
        assert!(
            store
                .get_variable(t, &name("C"), Some(v))
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn plain_on_a_secured_variable_changes_nothing() {
    let store = unsealed();
    let t = &Target::Global;
    store
        .put_variable(t, &name("K"), &val("one"), SecuredChoice::Keep)
        .unwrap();
    let before = events(&store).len();
    let err = store
        .put_variable(t, &name("K"), &val("two"), SecuredChoice::Plain)
        .unwrap_err();
    assert!(matches!(err, StoreError::CannotUnsecure));
    assert_eq!(events(&store).len(), before);
    let got = store.get_variable(t, &name("K"), None).unwrap().unwrap();
    assert_eq!((got.version, got.secured), (1, true));
}

#[test]
fn set_variable_is_the_boolean_form_of_put_variable() {
    let store = unsealed();
    let t = &Target::Global;
    assert_eq!(
        store.set_variable(t, &name("K"), &val("a"), false).unwrap(),
        1
    );
    assert_eq!(
        store.set_variable(t, &name("K"), &val("b"), true).unwrap(),
        2
    );
    assert!(store.set_variable(t, &name("K"), &val("c"), false).is_err());
}

#[test]
fn set_delete_and_create_are_audited_with_names_only() {
    let store = unsealed();
    let repo = store.ensure_repository(&slug("myapp")).unwrap();
    let dep = store.ensure_environment(&repo, &env("production")).unwrap();
    // Again: nothing new is created, so nothing is written.
    store.ensure_repository(&slug("myapp")).unwrap();
    store.ensure_environment(&repo, &env("production")).unwrap();
    let marker = "zq-marker-7f3a9c";
    let dep_t = Target::Environment(dep);
    store
        .put_variable(&dep_t, &name("DB"), &val(marker), SecuredChoice::Plain)
        .unwrap();
    store
        .put_variable(&dep_t, &name("DB"), &val(marker), SecuredChoice::Secured)
        .unwrap();
    store
        .put_variable(
            &Target::Global,
            &name("G"),
            &val(marker),
            SecuredChoice::Keep,
        )
        .unwrap();
    store
        .put_variable(
            &Target::Repository(repo),
            &name("R"),
            &val(marker),
            SecuredChoice::Keep,
        )
        .unwrap();
    assert!(store.delete_variable(&dep_t, &name("DB")).unwrap());
    // Deleting a missing variable writes nothing.
    assert!(!store.delete_variable(&dep_t, &name("DB")).unwrap());

    let all: Vec<(String, String)> = details(&store)
        .into_iter()
        .filter(|(a, _)| a != "keystore.init")
        .collect();
    let want = [
        ("repository.create", "repository myapp"),
        ("environment.create", "environment myapp/production"),
        (
            "variable.set",
            "environment myapp/production DB version 1 plain; created; format=text",
        ),
        (
            "variable.set",
            "environment myapp/production DB version 2 secured; now secured; format=text",
        ),
        (
            "variable.set",
            "global G version 1 secured; created; format=text",
        ),
        (
            "variable.set",
            "repository myapp R version 1 secured; created; format=text",
        ),
        ("variable.delete", "environment myapp/production DB"),
    ];
    let want: Vec<(String, String)> = want
        .iter()
        .map(|(a, d)| ((*a).into(), (*d).into()))
        .collect();
    assert_eq!(all, want);
    for e in events(&store) {
        assert_eq!(e.actor, "container");
        assert_eq!(e.outcome, AuditOutcome::Success);
        assert!(!e.detail.contains(marker));
    }
}

#[test]
fn a_failed_set_writes_no_audit_entry() {
    let store = unsealed();
    let repo = store.ensure_repository(&slug("web")).unwrap();
    let before = events(&store).len();
    // An environment of a repository the database does not know.
    let other = unsealed();
    let foreign = other.ensure_repository(&slug("other")).unwrap();
    let foreign_env = other.ensure_environment(&foreign, &env("x")).unwrap();
    let _ = repo;
    assert!(
        store
            .put_variable(
                &Target::Environment(foreign_env),
                &name("K"),
                &val("v"),
                SecuredChoice::Keep
            )
            .is_err()
    );
    assert_eq!(events(&store).len(), before);
}

#[test]
fn list_all_variables_is_ordered_and_complete() {
    let store = unsealed();
    let b = store.ensure_repository(&slug("beta")).unwrap();
    let a = store.ensure_repository(&slug("alpha")).unwrap();
    let a_prod = store.ensure_environment(&a, &env("prod")).unwrap();
    let a_dev = store.ensure_environment(&a, &env("dev")).unwrap();
    let put = |t: Target, n: &str, c| {
        store.put_variable(&t, &name(n), &val("v"), c).unwrap();
    };
    put(Target::Environment(a_prod), "Z", SecuredChoice::Keep);
    put(Target::Environment(a_dev), "B", SecuredChoice::Plain);
    put(Target::Repository(b), "X", SecuredChoice::Keep);
    put(Target::Repository(a.clone()), "M", SecuredChoice::Keep);
    put(Target::Repository(a), "A", SecuredChoice::Plain);
    put(Target::Global, "Q", SecuredChoice::Keep);
    put(Target::Global, "G", SecuredChoice::Plain);

    let rows: Vec<String> = store
        .list_all_variables()
        .unwrap()
        .iter()
        .map(|l| {
            format!(
                "{:?} {} {} {} {}",
                l.info.scope,
                l.repository.as_ref().map_or("-", |r| r.as_str()),
                l.environment.as_ref().map_or("-", |e| e.as_str()),
                l.info.name,
                if l.info.secured { "s" } else { "p" }
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            "Global - - G p",
            "Global - - Q s",
            "Repository alpha - A p",
            "Repository alpha - M s",
            "Environment alpha dev B p",
            "Environment alpha prod Z s",
            "Repository beta - X s",
        ]
    );
    let first = store.list_all_variables().unwrap();
    assert_eq!(first[0].info.scope, Scope::Global);
    assert_eq!(first[0].info.current_version, 1);
}

#[test]
fn list_all_variables_needs_an_unsealed_store() {
    let store = unsealed();
    store.seal();
    assert!(matches!(
        store.list_all_variables(),
        Err(StoreError::Sealed)
    ));
    let fresh = Store::open_in_memory().unwrap();
    assert!(matches!(
        fresh.list_all_variables(),
        Err(StoreError::NotInitialized)
    ));
    assert!(store.list_all_variables().is_err());
}

#[test]
fn list_all_variables_refuses_malformed_rows() {
    let (_dir, path) = new_db();
    {
        let store = Store::open(&path).unwrap();
        store
            .initialize(&common::pass(), &common::recovery(), common::params())
            .unwrap();
        let repo = store.ensure_repository(&slug("web")).unwrap();
        store
            .put_variable(
                &Target::Repository(repo),
                &name("K"),
                &val("v"),
                SecuredChoice::Keep,
            )
            .unwrap();
    }
    edit(&path, "UPDATE repositories SET slug = 'bad slug!'");
    let store = reopen(&path);
    assert!(matches!(
        store.list_all_variables(),
        Err(StoreError::Integrity)
    ));
}
