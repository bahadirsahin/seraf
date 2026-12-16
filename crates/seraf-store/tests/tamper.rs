//! Offline tampering with variable rows: every change must be refused.
//!
//! Each test builds a database, closes it, edits the file with a separate
//! connection (a realistic offline attacker), reopens, unseals and reads.

#![allow(clippy::unwrap_used)]

mod common;

use std::path::Path;

use common::{edit, env, name, new_db, pass, query_i64, reopen, slug, val};
use rusqlite::Connection;
use seraf_store::{Store, StoreError, Target};

/// Workspace `A`/`B` (plain), repository `web` with `R` and `S` (plain), and a
/// secured deployment variable `D` (two versions). Returns the db path.
fn populated() -> (tempfile::TempDir, std::path::PathBuf) {
    let (dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store
        .initialize(&pass(), &common::recovery(), common::params())
        .unwrap();
    store
        .set_variable(&Target::Workspace, &name("A"), &val("value-a"), false)
        .unwrap();
    store
        .set_variable(&Target::Workspace, &name("B"), &val("value-b"), false)
        .unwrap();
    let web = store.ensure_repository(&slug("web")).unwrap();
    store.ensure_repository(&slug("other")).unwrap();
    store
        .set_variable(
            &Target::Repository(web.clone()),
            &name("R"),
            &val("value-r"),
            false,
        )
        .unwrap();
    store
        .set_variable(
            &Target::Repository(web.clone()),
            &name("S"),
            &val("value-s"),
            false,
        )
        .unwrap();
    let prod = store.ensure_environment(&web, &env("prod")).unwrap();
    let dep = Target::Deployment(prod.clone());
    store
        .set_variable(&dep, &name("D"), &val("old-secret"), true)
        .unwrap();
    store
        .set_variable(&dep, &name("D"), &val("new-secret"), true)
        .unwrap();
    (dir, path)
}

fn variable_id(path: &Path, var: &str) -> i64 {
    query_i64(
        path,
        &format!("SELECT id FROM variables WHERE name = '{var}'"),
    )
}

fn blob(path: &Path, id: i64, version: i64) -> Vec<u8> {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT value_blob FROM variable_versions WHERE variable_id = ?1 AND version = ?2",
            [id, version],
            |r| r.get(0),
        )
        .unwrap()
}

fn set_blob(path: &Path, id: i64, version: i64, value: &[u8]) {
    Connection::open(path)
        .unwrap()
        .execute(
            "UPDATE variable_versions SET value_blob = ?3 WHERE variable_id = ?1 AND version = ?2",
            rusqlite::params![id, version, value],
        )
        .unwrap();
}

#[allow(clippy::needless_pass_by_value, reason = "call sites pass temporaries")]
fn is_integrity<T>(r: Result<T, StoreError>) -> bool {
    matches!(r, Err(StoreError::Integrity))
}

fn web_targets(store: &Store) -> (Target, Target) {
    let web = store.find_repository(&slug("web")).unwrap().unwrap();
    let prod = store.find_environment(&web, &env("prod")).unwrap().unwrap();
    (
        Target::Repository(web.clone()),
        Target::Deployment(prod.clone()),
    )
}

#[test]
fn untouched_database_reads_back() {
    let (_dir, path) = populated();
    let store = reopen(&path);
    let (repo, dep) = web_targets(&store);
    assert_eq!(
        store
            .get_variable(&repo, &name("R"), None)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "value-r"
    );
    assert_eq!(
        store
            .get_variable(&dep, &name("D"), Some(1))
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "old-secret"
    );
}

#[test]
fn swapping_blobs_between_two_variables_is_detected() {
    let (_dir, path) = populated();
    let (a, b) = (variable_id(&path, "A"), variable_id(&path, "B"));
    let (blob_a, blob_b) = (blob(&path, a, 1), blob(&path, b, 1));
    set_blob(&path, a, 1, &blob_b);
    set_blob(&path, b, 1, &blob_a);
    let store = reopen(&path);
    assert!(is_integrity(store.get_variable(
        &Target::Workspace,
        &name("A"),
        None
    )));
    assert!(is_integrity(store.get_variable(
        &Target::Workspace,
        &name("B"),
        None
    )));
    // Resolution authenticates too.
    assert!(is_integrity(store.resolve(&slug("web"), None, &name("A"))));
    assert!(is_integrity(store.resolve_all(&slug("web"), None, false)));
}

#[test]
fn swapping_two_versions_of_one_variable_is_detected() {
    let (_dir, path) = populated();
    let d = variable_id(&path, "D");
    let (v1, v2) = (blob(&path, d, 1), blob(&path, d, 2));
    set_blob(&path, d, 1, &v2);
    set_blob(&path, d, 2, &v1);
    let store = reopen(&path);
    let (_, dep) = web_targets(&store);
    assert!(is_integrity(store.get_variable(&dep, &name("D"), Some(1))));
    assert!(is_integrity(store.get_variable(&dep, &name("D"), None)));
}

#[test]
fn moving_a_row_to_another_repository_is_detected() {
    let (_dir, path) = populated();
    let other = query_i64(&path, "SELECT id FROM repositories WHERE slug = 'other'");
    edit(
        &path,
        &format!("UPDATE variables SET repository_id = {other} WHERE name = 'R'"),
    );
    let store = reopen(&path);
    let other_id = store.find_repository(&slug("other")).unwrap().unwrap();
    assert!(is_integrity(store.get_variable(
        &Target::Repository(other_id.clone()),
        &name("R"),
        None
    )));
    assert!(is_integrity(store.resolve(
        &slug("other"),
        None,
        &name("R")
    )));
    // The untouched sibling still works.
    let (repo, _) = web_targets(&store);
    assert!(
        store
            .get_variable(&repo, &name("S"), None)
            .unwrap()
            .is_some()
    );
}

#[test]
fn moving_a_row_to_another_scope_is_detected() {
    let (_dir, path) = populated();
    // Repository variable becomes a workspace variable.
    edit(
        &path,
        "UPDATE variables SET scope = 1, repository_id = NULL WHERE name = 'R'",
    );
    let store = reopen(&path);
    assert!(is_integrity(store.get_variable(
        &Target::Workspace,
        &name("R"),
        None
    )));
}

#[test]
fn clearing_the_secured_flag_makes_the_value_unreadable_not_visible() {
    let (_dir, path) = populated();
    edit(&path, "UPDATE variables SET secured = 0 WHERE name = 'D'");
    let store = reopen(&path);
    let (_, dep) = web_targets(&store);
    assert!(is_integrity(store.get_variable(&dep, &name("D"), None)));
    // A listing that would now show it as plain fails instead of leaking.
    let prod = env("prod");
    assert!(is_integrity(store.resolve_all(
        &slug("web"),
        Some(&prod),
        false
    )));
    assert!(is_integrity(store.resolve(
        &slug("web"),
        Some(&prod),
        &name("D")
    )));
}

#[test]
fn setting_the_secured_flag_is_detected_too() {
    let (_dir, path) = populated();
    edit(&path, "UPDATE variables SET secured = 1 WHERE name = 'A'");
    let store = reopen(&path);
    assert!(is_integrity(store.get_variable(
        &Target::Workspace,
        &name("A"),
        None
    )));
}

#[test]
fn renaming_a_variable_is_detected() {
    let (_dir, path) = populated();
    edit(
        &path,
        "UPDATE variables SET name = 'RENAMED' WHERE name = 'A'",
    );
    let store = reopen(&path);
    assert!(is_integrity(store.get_variable(
        &Target::Workspace,
        &name("RENAMED"),
        None
    )));
}

#[test]
fn an_invalid_name_in_the_database_is_an_integrity_error() {
    let (_dir, path) = populated();
    edit(
        &path,
        "UPDATE variables SET name = 'not-a-name' WHERE name = 'A'",
    );
    let store = reopen(&path);
    assert!(is_integrity(store.list_variables(&Target::Workspace)));
    assert!(is_integrity(store.resolve_all(&slug("web"), None, true)));
}

#[test]
fn a_truncated_or_garbage_blob_is_an_integrity_error() {
    let (_dir, path) = populated();
    let a = variable_id(&path, "A");
    let b = variable_id(&path, "B");
    let good = blob(&path, a, 1);
    set_blob(&path, a, 1, &good[..good.len() - 1]);
    set_blob(&path, b, 1, b"short");
    let store = reopen(&path);
    assert!(is_integrity(store.get_variable(
        &Target::Workspace,
        &name("A"),
        None
    )));
    assert!(is_integrity(store.get_variable(
        &Target::Workspace,
        &name("B"),
        None
    )));
}

#[test]
fn flipping_any_byte_of_a_stored_blob_is_detected() {
    let (_dir, path) = populated();
    let a = variable_id(&path, "A");
    let good = blob(&path, a, 1);
    for i in (0..good.len()).step_by(7) {
        let mut bad = good.clone();
        bad[i] ^= 0x01;
        set_blob(&path, a, 1, &bad);
        let store = reopen(&path);
        let r = store.get_variable(&Target::Workspace, &name("A"), None);
        assert!(
            matches!(
                r,
                Err(StoreError::Integrity
                    | StoreError::UnsupportedFormat(_)
                    | StoreError::UnknownMasterKey(_))
            ),
            "byte {i}: {r:?}"
        );
        drop(store);
    }
}

/// Documents a limit of the design (ADR 0015): rolling a row back to older
/// authentic data is not detected, because older versions stay valid.
#[test]
fn rolling_current_version_back_returns_the_old_value() {
    let (_dir, path) = populated();
    edit(
        &path,
        "UPDATE variables SET current_version = 1 WHERE name = 'D'",
    );
    let store = reopen(&path);
    let (_, dep) = web_targets(&store);
    let got = store.get_variable(&dep, &name("D"), None).unwrap().unwrap();
    assert_eq!(got.value.expose_secret(), "old-secret");
    assert_eq!(got.version, 1);
}

#[test]
fn deleting_rows_is_not_detected_either() {
    let (_dir, path) = populated();
    edit(&path, "DELETE FROM variables WHERE name = 'B'");
    let store = reopen(&path);
    assert!(
        store
            .get_variable(&Target::Workspace, &name("B"), None)
            .unwrap()
            .is_none()
    );
}

// ---- names bound into the context, missing version rows, schema rewrites ----

/// Repositories `web` and `other` (plain `R` in each), environments `prod` and
/// `staging` of `web` (plain `E` and secured `D` in each, distinct values).
fn two_of_each() -> (tempfile::TempDir, std::path::PathBuf) {
    let (dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store
        .initialize(&pass(), &common::recovery(), common::params())
        .unwrap();
    let web = store.ensure_repository(&slug("web")).unwrap();
    let other = store.ensure_repository(&slug("other")).unwrap();
    for (repo, value) in [(&web, "r-web"), (&other, "r-other")] {
        store
            .set_variable(
                &Target::Repository(repo.clone()),
                &name("R"),
                &val(value),
                false,
            )
            .unwrap();
    }
    for env_name in ["prod", "staging"] {
        let e = store.ensure_environment(&web, &env(env_name)).unwrap();
        let dep = Target::Deployment(e);
        store
            .set_variable(&dep, &name("E"), &val(&format!("e-{env_name}")), false)
            .unwrap();
        store
            .set_variable(&dep, &name("D"), &val(&format!("d-{env_name}")), true)
            .unwrap();
    }
    (dir, path)
}

/// Swaps the values of `column` in `table` between two rows, using a temporary
/// value so UNIQUE constraints hold at every step.
fn swap_column(path: &Path, table: &str, column: &str, a: &str, b: &str) {
    edit(
        path,
        &format!(
            "UPDATE {table} SET {column} = '__tmp' WHERE {column} = '{a}'; \
             UPDATE {table} SET {column} = '{a}' WHERE {column} = '{b}'; \
             UPDATE {table} SET {column} = '{b}' WHERE {column} = '__tmp';"
        ),
    );
}

#[test]
fn swapping_two_environment_names_is_detected() {
    let (_dir, path) = two_of_each();
    swap_column(&path, "environments", "name", "prod", "staging");
    let store = reopen(&path);
    let (web, prod) = (slug("web"), env("prod"));
    assert!(is_integrity(store.resolve(&web, Some(&prod), &name("D"))));
    assert!(is_integrity(store.resolve(&web, Some(&prod), &name("E"))));
    assert!(is_integrity(store.resolve_all(&web, Some(&prod), true)));
    assert!(is_integrity(store.resolve_all(&web, Some(&prod), false)));
    // A target obtained by name after the swap points at the other row.
    let repo = store.find_repository(&web).unwrap().unwrap();
    let target = Target::Deployment(store.find_environment(&repo, &prod).unwrap().unwrap());
    assert!(is_integrity(store.get_variable(&target, &name("D"), None)));
    assert!(is_integrity(store.get_variable(&target, &name("E"), None)));
}

#[test]
fn swapping_two_repository_slugs_is_detected() {
    let (_dir, path) = two_of_each();
    swap_column(&path, "repositories", "slug", "web", "other");
    let store = reopen(&path);
    let web = slug("web");
    assert!(is_integrity(store.resolve(&web, None, &name("R"))));
    assert!(is_integrity(store.resolve_all(&web, None, true)));
    assert!(is_integrity(store.resolve_all(&web, None, false)));
    let repo = store.find_repository(&web).unwrap().unwrap();
    let target = Target::Repository(repo);
    assert!(is_integrity(store.get_variable(&target, &name("R"), None)));
}

#[test]
fn a_missing_current_version_of_a_secured_winner_fails_closed() {
    let (_dir, path) = new_db();
    {
        let store = Store::open(&path).unwrap();
        store
            .initialize(&pass(), &common::recovery(), common::params())
            .unwrap();
        let web = store.ensure_repository(&slug("web")).unwrap();
        let prod = store.ensure_environment(&web, &env("prod")).unwrap();
        store
            .set_variable(
                &Target::Repository(web),
                &name("D"),
                &val("plain-value"),
                false,
            )
            .unwrap();
        store
            .set_variable(&Target::Deployment(prod), &name("D"), &val("secret"), true)
            .unwrap();
    }
    let deployment_d = query_i64(
        &path,
        "SELECT id FROM variables WHERE name = 'D' AND scope = 3",
    );
    edit(
        &path,
        &format!("DELETE FROM variable_versions WHERE variable_id = {deployment_d}"),
    );
    let store = reopen(&path);
    let (web, prod, d) = (slug("web"), env("prod"), name("D"));
    assert!(is_integrity(store.resolve(&web, Some(&prod), &d)));
    assert!(is_integrity(store.resolve_all(&web, Some(&prod), true)));
    // The hidden winner is omitted; the plain repository value must not show up.
    let visible = store.resolve_all(&web, Some(&prod), false).unwrap();
    assert!(
        visible.iter().all(|v| v.name != d),
        "fell back to the plain value"
    );
}

fn assert_schema_mismatch(path: &Path) {
    match Store::open(path) {
        Err(StoreError::SchemaMismatch) => {}
        Err(other) => panic!("expected SchemaMismatch, got {other:?}"),
        Ok(_) => panic!("expected SchemaMismatch, but the database opened"),
    }
}

#[test]
fn a_rewritten_schema_with_duplicate_environments_is_refused_at_open() {
    let (_dir, path) = two_of_each();
    let web = query_i64(&path, "SELECT id FROM repositories WHERE slug = 'web'");
    // Rebuild `environments` without PRIMARY KEY or UNIQUE, with duplicate
    // (repository, name) rows: one id for production, one for staging, both
    // reachable by a name the attacker can change at will.
    edit(
        &path,
        &format!(
            "PRAGMA foreign_keys = OFF; \
             CREATE TABLE environments_new (id INTEGER, repository_id INTEGER NOT NULL, \
                 name TEXT NOT NULL, created_at INTEGER NOT NULL); \
             INSERT INTO environments_new SELECT id, repository_id, name, created_at \
                 FROM environments; \
             INSERT INTO environments_new VALUES (99, {web}, 'staging', 0); \
             DROP TABLE environments; \
             ALTER TABLE environments_new RENAME TO environments;"
        ),
    );
    assert_schema_mismatch(&path);
}

#[test]
fn a_dropped_index_is_refused_at_open() {
    let (_dir, path) = two_of_each();
    edit(&path, "DROP INDEX variables_identity;");
    assert_schema_mismatch(&path);
}

#[test]
fn a_planted_sqlite_prefixed_trigger_is_refused_at_open() {
    let (_dir, path) = two_of_each();
    edit(
        &path,
        "PRAGMA writable_schema = ON; \
         INSERT INTO sqlite_schema (type, name, tbl_name, rootpage, sql) VALUES \
         ('trigger', 'sqlite_x', 'variables', 0, \
          'CREATE TRIGGER sqlite_x AFTER UPDATE OF current_version ON variables \
           BEGIN UPDATE variables SET current_version = 1 WHERE id = NEW.id; END'); \
         PRAGMA writable_schema = OFF;",
    );
    assert_schema_mismatch(&path);
}

#[test]
fn a_changed_check_constraint_is_refused_at_open() {
    let (_dir, path) = two_of_each();
    edit(
        &path,
        "PRAGMA writable_schema = ON; \
         UPDATE sqlite_schema SET sql = replace(sql, 'secured IN (0, 1)', 'secured IN (0, 1, 2)') \
         WHERE name = 'variables';",
    );
    assert_schema_mismatch(&path);
}

#[test]
fn targets_whose_names_disagree_with_the_database_are_integrity_errors() {
    let (_dir, path) = two_of_each();
    // Targets obtained before the offline edit, as a long-lived caller would hold.
    let (repo_target, dep_target) = {
        let store = reopen(&path);
        let web = store.find_repository(&slug("web")).unwrap().unwrap();
        let prod = store.find_environment(&web, &env("prod")).unwrap().unwrap();
        (Target::Repository(web), Target::Deployment(prod))
    };
    // Schema intact: only the names change.
    edit(
        &path,
        "UPDATE environments SET name = 'renamed' WHERE name = 'prod'",
    );
    let store = reopen(&path);
    assert!(is_integrity(store.get_variable(
        &dep_target,
        &name("D"),
        None
    )));
    assert!(is_integrity(store.set_variable(
        &dep_target,
        &name("D"),
        &val("planted"),
        true
    )));
    // The repository target is still consistent.
    assert!(
        store
            .get_variable(&repo_target, &name("R"), None)
            .unwrap()
            .is_some()
    );
    drop(store);
    edit(
        &path,
        "UPDATE repositories SET slug = 'renamed' WHERE slug = 'web'",
    );
    let store = reopen(&path);
    assert!(is_integrity(store.get_variable(
        &repo_target,
        &name("R"),
        None
    )));
    assert!(is_integrity(store.set_variable(
        &repo_target,
        &name("R"),
        &val("planted"),
        false
    )));
}
