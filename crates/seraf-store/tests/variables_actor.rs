//! Actor-aware variable writes and the target listing, as the admin UI uses them.

#![allow(clippy::unwrap_used, clippy::assert_is_empty)]

mod common;

use common::{env, name, new_db, pass, reopen, slug, unsealed, val};
use seraf_auth::audit::Actor;
use seraf_auth::types::Username;
use seraf_core::VariableName;
use seraf_store::{AuditEvent, SecuredChoice, Store, StoreError, Target, TargetName};

fn alice() -> Actor {
    Actor::User(Username::parse("alice").unwrap())
}

fn events(store: &Store) -> Vec<AuditEvent> {
    // Oldest first.
    let mut e = store.audit_events(1000).unwrap();
    e.reverse();
    e
}

/// `(actor, action, detail)` of the entries after the first `skip`.
fn trail(store: &Store, skip: usize) -> Vec<(String, String, String)> {
    events(store)
        .into_iter()
        .skip(skip)
        .map(|e| (e.actor, e.action, e.detail))
        .collect()
}

fn read(store: &Store, t: &Target, n: &VariableName) -> (String, u32, bool) {
    let v = store.get_variable(t, n, None).unwrap().unwrap();
    (v.value.expose_secret().to_owned(), v.version, v.secured)
}

fn env_target() -> TargetName {
    TargetName::Environment(slug("web"), env("prod"))
}

#[test]
fn put_as_creates_the_environment_and_audits_everything_as_the_actor() {
    let store = unsealed();
    let before = events(&store).len();
    let out = store
        .put_variable_as(
            &alice(),
            &env_target(),
            &name("K"),
            Some(&val("v1")),
            SecuredChoice::Plain,
        )
        .unwrap();
    assert!(out.created && !out.secured && out.version == 1);

    let t = trail(&store, before);
    let actions: Vec<_> = t.iter().map(|(_, a, _)| a.as_str()).collect();
    assert_eq!(
        actions,
        ["repository.create", "environment.create", "variable.set"]
    );
    assert!(t.iter().all(|(actor, _, _)| actor == "user:alice"));
    assert!(t[2].2.contains("environment web/prod K version 1 plain"));
    // The value is in no audit entry.
    assert!(t.iter().all(|(_, _, d)| !d.contains("v1")));

    let repo = store.find_repository(&slug("web")).unwrap().unwrap();
    let dep = store
        .find_environment(&repo, &env("prod"))
        .unwrap()
        .unwrap();
    assert_eq!(
        read(&store, &Target::Environment(dep), &name("K")),
        ("v1".into(), 1, false)
    );
}

#[test]
fn put_as_in_every_scope_and_reusing_existing_targets_creates_nothing_twice() {
    let store = unsealed();
    for t in [
        TargetName::Global,
        TargetName::Repository(slug("web")),
        env_target(),
    ] {
        store
            .put_variable_as(
                &alice(),
                &t,
                &name("K"),
                Some(&val("a")),
                SecuredChoice::Secured,
            )
            .unwrap();
    }
    let before = events(&store).len();
    let out = store
        .put_variable_as(
            &alice(),
            &env_target(),
            &name("K"),
            Some(&val("b")),
            SecuredChoice::Keep,
        )
        .unwrap();
    assert!(!out.created && out.secured && out.version == 2);
    // Only the variable.set entry: the repository and environment already exist.
    let t = trail(&store, before);
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].1, "variable.set");
    assert_eq!(t[0].0, "user:alice");
    // Each scope kept its own variable.
    assert_eq!(read(&store, &Target::Global, &name("K")).1, 1);
}

#[test]
fn existing_container_writes_still_audit_as_container() {
    let store = unsealed();
    let repo = store.ensure_repository(&slug("web")).unwrap();
    let target = Target::Repository(repo);
    store
        .set_variable(&target, &name("K"), &val("x"), false)
        .unwrap();
    store.delete_variable(&target, &name("K")).unwrap();
    for e in events(&store)
        .iter()
        .filter(|e| e.action.starts_with("variable."))
    {
        assert_eq!(e.actor, "container");
    }
}

#[test]
fn put_as_with_none_keeps_the_value_and_can_secure_it() {
    let store = unsealed();
    let t = TargetName::Repository(slug("web"));
    store
        .put_variable_as(
            &alice(),
            &t,
            &name("K"),
            Some(&val("keep-me")),
            SecuredChoice::Plain,
        )
        .unwrap();
    let repo = Target::Repository(store.find_repository(&slug("web")).unwrap().unwrap());

    // Plain, None, Plain: a new version with the same value.
    let out = store
        .put_variable_as(&alice(), &t, &name("K"), None, SecuredChoice::Plain)
        .unwrap();
    assert!(!out.created && !out.secured && out.version == 2);
    assert_eq!(
        read(&store, &repo, &name("K")),
        ("keep-me".into(), 2, false)
    );

    // Plain, None, Secured: re-encrypted, value kept, flagged secured.
    let out = store
        .put_variable_as(&alice(), &t, &name("K"), None, SecuredChoice::Secured)
        .unwrap();
    assert!(out.newly_secured && out.secured && out.version == 3);
    assert_eq!(read(&store, &repo, &name("K")), ("keep-me".into(), 3, true));
    // The old versions were re-encrypted too and still read back.
    let v1 = store
        .get_variable(&repo, &name("K"), Some(1))
        .unwrap()
        .unwrap();
    assert_eq!(v1.value.expose_secret(), "keep-me");
    assert!(v1.secured);

    // Secured, None, Secured: stays.
    let out = store
        .put_variable_as(&alice(), &t, &name("K"), None, SecuredChoice::Keep)
        .unwrap();
    assert!(out.secured && !out.newly_secured && out.version == 4);
    assert_eq!(read(&store, &repo, &name("K")).0, "keep-me");
}

#[test]
fn put_as_cannot_unsecure_not_even_with_none() {
    let store = unsealed();
    let t = TargetName::Global;
    store
        .put_variable_as(
            &alice(),
            &t,
            &name("K"),
            Some(&val("s")),
            SecuredChoice::Secured,
        )
        .unwrap();
    let before = events(&store).len();
    for v in [Some(val("new")), None] {
        assert!(matches!(
            store.put_variable_as(&alice(), &t, &name("K"), v.as_ref(), SecuredChoice::Plain),
            Err(StoreError::CannotUnsecure)
        ));
    }
    assert_eq!(
        events(&store).len(),
        before,
        "a refused write leaves no audit entry"
    );
    assert_eq!(
        read(&store, &Target::Global, &name("K")),
        ("s".into(), 1, true)
    );
}

#[test]
fn put_as_with_none_needs_the_variable_and_creates_nothing() {
    let store = unsealed();
    let before = events(&store).len();
    // No repository, no environment, no variable: all the same answer, nothing created.
    for t in [
        TargetName::Global,
        TargetName::Repository(slug("web")),
        env_target(),
    ] {
        assert!(matches!(
            store.put_variable_as(&alice(), &t, &name("K"), None, SecuredChoice::Plain),
            Err(StoreError::VariableNotFound)
        ));
    }
    assert_eq!(events(&store).len(), before);
    assert!(store.find_repository(&slug("web")).unwrap().is_none());
    assert!(store.list_targets().unwrap().is_empty());
    // A repository that exists, but not the variable.
    store.ensure_repository(&slug("web")).unwrap();
    assert!(matches!(
        store.put_variable_as(
            &alice(),
            &TargetName::Repository(slug("web")),
            &name("K"),
            None,
            SecuredChoice::Plain
        ),
        Err(StoreError::VariableNotFound)
    ));
}

#[test]
fn delete_as_audits_as_the_actor_and_reports_missing_things_as_false() {
    let store = unsealed();
    store
        .put_variable_as(
            &alice(),
            &env_target(),
            &name("K"),
            Some(&val("v")),
            SecuredChoice::Plain,
        )
        .unwrap();
    let before = events(&store).len();

    assert!(
        store
            .delete_variable_as(&alice(), &env_target(), &name("K"))
            .unwrap()
    );
    let t = trail(&store, before);
    assert_eq!(t.len(), 1);
    assert_eq!(
        (t[0].0.as_str(), t[0].1.as_str()),
        ("user:alice", "variable.delete")
    );
    assert!(t[0].2.contains("environment web/prod K"));

    let after = events(&store).len();
    // Already gone, unknown name, unknown repository, unknown environment: false, no entry.
    assert!(
        !store
            .delete_variable_as(&alice(), &env_target(), &name("K"))
            .unwrap()
    );
    assert!(
        !store
            .delete_variable_as(&alice(), &env_target(), &name("OTHER"))
            .unwrap()
    );
    assert!(
        !store
            .delete_variable_as(&alice(), &TargetName::Repository(slug("nope")), &name("K"))
            .unwrap()
    );
    assert!(
        !store
            .delete_variable_as(
                &alice(),
                &TargetName::Environment(slug("web"), env("nope")),
                &name("K")
            )
            .unwrap()
    );
    assert_eq!(events(&store).len(), after);
    // Nothing was created by the lookups.
    assert!(store.find_repository(&slug("nope")).unwrap().is_none());
    let repo = store.find_repository(&slug("web")).unwrap().unwrap();
    assert!(
        store
            .find_environment(&repo, &env("nope"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn delete_as_removes_only_the_addressed_scope_and_all_versions() {
    let store = unsealed();
    for t in [TargetName::Global, TargetName::Repository(slug("web"))] {
        store
            .put_variable_as(
                &alice(),
                &t,
                &name("K"),
                Some(&val("1")),
                SecuredChoice::Plain,
            )
            .unwrap();
        store
            .put_variable_as(
                &alice(),
                &t,
                &name("K"),
                Some(&val("2")),
                SecuredChoice::Plain,
            )
            .unwrap();
    }
    assert!(
        store
            .delete_variable_as(&alice(), &TargetName::Repository(slug("web")), &name("K"))
            .unwrap()
    );
    assert!(
        store
            .get_variable(&Target::Global, &name("K"), None)
            .unwrap()
            .is_some()
    );
    let repo = Target::Repository(store.find_repository(&slug("web")).unwrap().unwrap());
    assert!(
        store
            .get_variable(&repo, &name("K"), Some(1))
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_variable(&repo, &name("K"), None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn list_targets_is_sorted_and_includes_empty_repositories() {
    let store = unsealed();
    assert!(store.list_targets().unwrap().is_empty());
    let b = store.ensure_repository(&slug("beta")).unwrap();
    store.ensure_environment(&b, &env("prod")).unwrap();
    store.ensure_environment(&b, &env("dev")).unwrap();
    store.ensure_repository(&slug("alpha")).unwrap();
    store
        .put_variable_as(
            &alice(),
            &TargetName::Environment(slug("gamma"), env("qa")),
            &name("K"),
            Some(&val("v")),
            SecuredChoice::Plain,
        )
        .unwrap();

    let got: Vec<(String, Vec<String>)> = store
        .list_targets()
        .unwrap()
        .into_iter()
        .map(|l| {
            (
                l.repository.to_string(),
                l.environments.iter().map(ToString::to_string).collect(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("alpha".to_owned(), vec![]),
            ("beta".to_owned(), vec!["dev".to_owned(), "prod".to_owned()]),
            ("gamma".to_owned(), vec!["qa".to_owned()]),
        ]
    );
}

#[test]
fn a_sealed_or_uninitialized_store_refuses_all_three() {
    let t = env_target();
    let uninit = Store::open_in_memory().unwrap();
    assert!(matches!(
        uninit.put_variable_as(
            &alice(),
            &t,
            &name("K"),
            Some(&val("v")),
            SecuredChoice::Plain
        ),
        Err(StoreError::NotInitialized)
    ));
    assert!(matches!(
        uninit.delete_variable_as(&alice(), &t, &name("K")),
        Err(StoreError::NotInitialized)
    ));
    assert!(matches!(
        uninit.list_targets(),
        Err(StoreError::NotInitialized)
    ));

    let store = unsealed();
    store.seal();
    assert!(matches!(
        store.put_variable_as(
            &alice(),
            &t,
            &name("K"),
            Some(&val("v")),
            SecuredChoice::Plain
        ),
        Err(StoreError::Sealed)
    ));
    assert!(matches!(
        store.put_variable_as(&alice(), &t, &name("K"), None, SecuredChoice::Plain),
        Err(StoreError::Sealed)
    ));
    assert!(matches!(
        store.delete_variable_as(&alice(), &t, &name("K")),
        Err(StoreError::Sealed)
    ));
    assert!(matches!(store.list_targets(), Err(StoreError::Sealed)));
    // Nothing was created while sealed.
    assert!(
        events(&store)
            .iter()
            .all(|e| e.actor == "container" && !e.action.starts_with("variable."))
    );
}

#[test]
fn tampered_stored_data_is_an_integrity_error_for_a_keep_write() {
    let (_dir, path) = new_db();
    {
        let store = Store::open(&path).unwrap();
        store
            .initialize(&pass(), &common::recovery(), common::params())
            .unwrap();
        store
            .put_variable_as(
                &alice(),
                &TargetName::Global,
                &name("K"),
                Some(&val("v")),
                SecuredChoice::Plain,
            )
            .unwrap();
        store.seal();
    }
    // Flip the stored flag behind the store's back: the context no longer matches.
    common::edit(&path, "UPDATE variables SET secured = 1");
    let store = reopen(&path);
    assert!(matches!(
        store.put_variable_as(
            &alice(),
            &TargetName::Global,
            &name("K"),
            None,
            SecuredChoice::Keep
        ),
        Err(StoreError::Integrity)
    ));
    // The failed write added no version.
    assert!(
        store
            .get_variable(&Target::Global, &name("K"), Some(2))
            .unwrap()
            .is_none()
    );
}
