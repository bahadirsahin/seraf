//! `Store::audit_events_for_subject`: an indexed history of one variable.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::{edit, env, name, new_db, reopen, slug, unsealed, val};
use rusqlite::Connection;
use seraf_core::Scope;
use seraf_store::{Target, variable_audit_subject};

fn global_subject(n: &str) -> String {
    variable_audit_subject(Scope::Global, &slug("x"), None, &name(n))
}

#[test]
fn only_the_subjects_rows_newest_first() {
    let store = unsealed();
    let t = Target::Global;
    store
        .set_variable(&t, &name("A"), &val("1"), false)
        .unwrap();
    store
        .set_variable(&t, &name("B"), &val("2"), false)
        .unwrap();
    store
        .set_variable(&t, &name("A"), &val("3"), false)
        .unwrap();
    store.delete_variable(&t, &name("A")).unwrap();

    let rows = store
        .audit_events_for_subject(&global_subject("A"), &[], 100)
        .unwrap();
    let actions: Vec<_> = rows.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["variable.delete", "variable.set", "variable.set"]);
    assert!(rows.windows(2).all(|w| w[0].id > w[1].id));
    assert!(
        rows.iter()
            .all(|e| e.subject.as_deref() == Some(&*global_subject("A")))
    );
}

#[test]
fn excluded_actions_and_limit() {
    let store = unsealed();
    let t = Target::Global;
    store
        .set_variable(&t, &name("A"), &val("1"), false)
        .unwrap();
    store
        .set_variable(&t, &name("A"), &val("2"), false)
        .unwrap();
    store.delete_variable(&t, &name("A")).unwrap();
    let s = global_subject("A");

    let rows = store
        .audit_events_for_subject(&s, &["variable.delete"], 100)
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|e| e.action == "variable.set"));

    let rows = store.audit_events_for_subject(&s, &[], 2).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].action, "variable.delete");

    // More than the cap of excluded actions is accepted; the extras are ignored.
    let many: Vec<String> = (0..40).map(|i| format!("nope.{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        store
            .audit_events_for_subject(&s, &many, 100)
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn busy_server_does_not_push_history_out() {
    let (_dir, path) = new_db();
    let store = unsealed_at(&path);
    let t = Target::Global;
    store
        .set_variable(&t, &name("MINE"), &val("1"), false)
        .unwrap();
    store.delete_variable(&t, &name("MINE")).unwrap();
    drop(store);

    // 10,000 newer rows about other variables (reads, as on a busy server).
    edit(
        &path,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000) \
         INSERT INTO audit_log (created_at, actor, action, outcome, detail, subject) \
         SELECT 1800000000 + i, 'container', 'variable.read', 'success', 'read', \
                'variable:global:::OTHER_' || (i % 50) FROM n",
    );

    let store = reopen(&path);
    // The old window would see none of it.
    let window = store.audit_events(5000).unwrap();
    assert!(!window.iter().any(|e| e.action == "variable.set"));

    let rows = store
        .audit_events_for_subject(&global_subject("MINE"), &["variable.read"], 100)
        .unwrap();
    let actions: Vec<_> = rows.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["variable.delete", "variable.set"]);
}

#[test]
fn similar_names_match_only_themselves() {
    let store = unsealed();
    let t = Target::Global;
    for n in ["KEY", "KEY_2", "K_Y", "KEYS"] {
        store.set_variable(&t, &name(n), &val("v"), false).unwrap();
    }
    for n in ["KEY", "KEY_2", "K_Y", "KEYS"] {
        let rows = store
            .audit_events_for_subject(&global_subject(n), &[], 100)
            .unwrap();
        assert_eq!(rows.len(), 1, "{n}");
    }
    // LIKE wildcards are not interpreted.
    let wild = store
        .audit_events_for_subject("variable:global:::%", &[], 100)
        .unwrap();
    assert_eq!(wild.len(), 0);
}

#[test]
fn scoped_subjects_match_what_the_store_writes() {
    let store = unsealed();
    let repo = store.ensure_repository(&slug("web")).unwrap();
    let e = store.ensure_environment(&repo, &env("prod")).unwrap();
    store
        .set_variable(&Target::Environment(e), &name("A"), &val("1"), false)
        .unwrap();
    store
        .set_variable(&Target::Repository(repo), &name("A"), &val("1"), false)
        .unwrap();
    let s = variable_audit_subject(
        Scope::Environment,
        &slug("web"),
        Some(&env("prod")),
        &name("A"),
    );
    assert_eq!(
        store.audit_events_for_subject(&s, &[], 10).unwrap().len(),
        1
    );
    let s = variable_audit_subject(Scope::Repository, &slug("web"), None, &name("A"));
    assert_eq!(
        store.audit_events_for_subject(&s, &[], 10).unwrap().len(),
        1
    );
}

#[test]
fn works_while_sealed() {
    let store = unsealed();
    store
        .set_variable(&Target::Global, &name("A"), &val("1"), false)
        .unwrap();
    store.seal();
    assert_eq!(
        store
            .audit_events_for_subject(&global_subject("A"), &[], 10)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn query_uses_the_subject_index() {
    let (_dir, path) = new_db();
    drop(unsealed_at(&path));
    let conn = Connection::open(&path).unwrap();
    let plan: Vec<String> = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT id FROM audit_log \
             WHERE subject = ? AND action NOT IN (?,?) ORDER BY id DESC LIMIT ?",
        )
        .unwrap()
        .query_map(rusqlite::params!["s", "a", "b", 5], |r| {
            r.get::<_, String>(3)
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        plan.iter().any(|p| p.contains("audit_log_subject")),
        "{plan:?}"
    );
}

fn unsealed_at(path: &std::path::Path) -> seraf_store::Store {
    let store = seraf_store::Store::open(path).unwrap();
    store
        .initialize(&common::pass(), &common::recovery(), common::params())
        .unwrap();
    store
}
