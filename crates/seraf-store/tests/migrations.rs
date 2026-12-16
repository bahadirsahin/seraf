//! Opening, migrating and locking the database file.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use seraf_store::{SealState, Store, StoreError};
use tempfile::TempDir;

fn db_path(dir: &TempDir) -> PathBuf {
    dir.path().join("seraf.db")
}

fn pragma(path: &Path, name: &str) -> i64 {
    let conn = Connection::open(path).unwrap();
    conn.pragma_query_value(None, name, |r| r.get(0)).unwrap()
}

#[test]
fn fresh_database_has_the_expected_pragmas() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.state(), SealState::Uninitialized);
    drop(store);
    assert_eq!(pragma(&path, "application_id"), 0x5345_5241);
    assert_eq!(pragma(&path, "user_version"), 2);
    let conn = Connection::open(&path).unwrap();
    let mode: String = conn
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

#[test]
fn reopening_is_a_no_op() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    drop(Store::open(&path).unwrap());
    drop(Store::open(&path).unwrap());
    assert_eq!(pragma(&path, "user_version"), 2);
}

#[test]
fn a_newer_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    drop(Store::open(&path).unwrap());
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 99)
        .unwrap();
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::SchemaTooNew {
            found: 99,
            supported: 2
        })
    ));
}

#[test]
fn foreign_databases_are_refused() {
    let dir = tempfile::tempdir().unwrap();

    let other_app = dir.path().join("other-app.db");
    let conn = Connection::open(&other_app).unwrap();
    conn.pragma_update(None, "application_id", 1234).unwrap();
    drop(conn);
    assert!(matches!(
        Store::open(&other_app),
        Err(StoreError::NotASerafDatabase)
    ));

    let no_app_id = dir.path().join("tables-only.db");
    let conn = Connection::open(&no_app_id).unwrap();
    conn.execute_batch("CREATE TABLE t (x INTEGER);").unwrap();
    drop(conn);
    assert!(matches!(
        Store::open(&no_app_id),
        Err(StoreError::NotASerafDatabase)
    ));
}

#[test]
fn a_garbage_file_is_an_error_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    std::fs::write(&path, vec![0xa5_u8; 8192]).unwrap();
    assert!(Store::open(&path).is_err());
    std::fs::write(&path, b"not a database").unwrap();
    assert!(Store::open(&path).is_err());
}

#[test]
fn a_second_open_reports_the_database_locked() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let first = Store::open(&path).unwrap();
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::DatabaseLocked)
    ));
    drop(first);
    assert!(Store::open(&path).is_ok());
}

#[cfg(unix)]
#[test]
fn database_and_wal_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = Store::open(&path).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    let wal = dir.path().join("seraf.db-wal");
    assert!(wal.exists());
    assert_eq!(mode(&wal), 0o600);
    // EXCLUSIVE locking keeps the shared-memory file away.
    assert!(!dir.path().join("seraf.db-shm").exists());
    drop(store);
}

#[cfg(unix)]
#[test]
fn reopening_a_world_readable_database_keeps_database_and_wal_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    drop(Store::open(&path).unwrap());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let store = Store::open(&path).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    let wal = dir.path().join("seraf.db-wal");
    assert!(wal.exists());
    assert_eq!(mode(&wal), 0o600);
    drop(store);
}

#[test]
fn schema_enforces_scope_shape_and_foreign_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    drop(Store::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "foreign_keys", "ON").unwrap();
    // Workspace variable with a repository is invalid.
    conn.execute(
        "INSERT INTO repositories (id, slug, created_at) VALUES (1, 'r', 0)",
        [],
    )
    .unwrap();
    let bad = conn.execute(
        "INSERT INTO variables (scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) \
         VALUES (1, 1, NULL, 'A', 0, 1, 0, 0)",
        [],
    );
    assert!(bad.is_err());
    // Duplicate identity is refused even with NULL ids.
    let ins = "INSERT INTO variables (scope, repository_id, environment_id, name, secured, current_version, created_at, updated_at) \
               VALUES (1, NULL, NULL, 'A', 0, 1, 0, 0)";
    conn.execute(ins, []).unwrap();
    assert!(conn.execute(ins, []).is_err());
}
