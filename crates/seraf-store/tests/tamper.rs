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
    store.initialize(&pass(), common::params()).unwrap();
    store
        .set_variable(Target::Workspace, &name("A"), &val("value-a"), false)
        .unwrap();
    store
        .set_variable(Target::Workspace, &name("B"), &val("value-b"), false)
        .unwrap();
    let web = store.ensure_repository(&slug("web")).unwrap();
    store.ensure_repository(&slug("other")).unwrap();
    store
        .set_variable(Target::Repository(web), &name("R"), &val("value-r"), false)
        .unwrap();
    store
        .set_variable(Target::Repository(web), &name("S"), &val("value-s"), false)
        .unwrap();
    let prod = store.ensure_environment(web, &env("prod")).unwrap();
    let dep = Target::Deployment(prod);
    store
        .set_variable(dep, &name("D"), &val("old-secret"), true)
        .unwrap();
    store
        .set_variable(dep, &name("D"), &val("new-secret"), true)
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
    let prod = store.find_environment(web, &env("prod")).unwrap().unwrap();
    (Target::Repository(web), Target::Deployment(prod))
}

#[test]
fn untouched_database_reads_back() {
    let (_dir, path) = populated();
    let store = reopen(&path);
    let (repo, dep) = web_targets(&store);
    assert_eq!(
        store
            .get_variable(repo, &name("R"), None)
            .unwrap()
            .unwrap()
            .value
            .expose_secret(),
        "value-r"
    );
    assert_eq!(
        store
            .get_variable(dep, &name("D"), Some(1))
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
        Target::Workspace,
        &name("A"),
        None
    )));
    assert!(is_integrity(store.get_variable(
        Target::Workspace,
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
    assert!(is_integrity(store.get_variable(dep, &name("D"), Some(1))));
    assert!(is_integrity(store.get_variable(dep, &name("D"), None)));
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
        Target::Repository(other_id),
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
            .get_variable(repo, &name("S"), None)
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
        Target::Workspace,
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
    assert!(is_integrity(store.get_variable(dep, &name("D"), None)));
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
        Target::Workspace,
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
        Target::Workspace,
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
    assert!(is_integrity(store.list_variables(Target::Workspace)));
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
        Target::Workspace,
        &name("A"),
        None
    )));
    assert!(is_integrity(store.get_variable(
        Target::Workspace,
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
        let r = store.get_variable(Target::Workspace, &name("A"), None);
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
    let got = store.get_variable(dep, &name("D"), None).unwrap().unwrap();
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
            .get_variable(Target::Workspace, &name("B"), None)
            .unwrap()
            .is_none()
    );
}
