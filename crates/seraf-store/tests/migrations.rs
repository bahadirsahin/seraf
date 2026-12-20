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
    assert_eq!(pragma(&path, "user_version"), 8);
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
    assert_eq!(pragma(&path, "user_version"), 8);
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
            supported: 8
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
    // Global variable with a repository is invalid.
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

const V4_MIGRATIONS: [&str; 4] = [
    include_str!("../migrations/0001_initial.sql"),
    include_str!("../migrations/0002_recovery_key_and_audit_log.sql"),
    include_str!("../migrations/0003_identities_and_access.sql"),
    include_str!("../migrations/0004_operator_accounts.sql"),
];

type Row = (
    i64,
    &'static str,
    &'static str,
    &'static str,
    i64,
    i64,
    Option<i64>,
    Option<i64>,
    bool,
    Option<i64>,
);

/// Writes a version-4 database with operators in every state, recovery codes, and the top
/// id removed again (so the AUTOINCREMENT high-water mark is above the highest row).
fn write_v4_database(path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.pragma_update(None, "application_id", 0x5345_5241_i64)
        .unwrap();
    for sql in V4_MIGRATIONS {
        conn.execute_batch(sql).unwrap();
    }
    conn.pragma_update(None, "user_version", 4).unwrap();
    conn.pragma_update(None, "foreign_keys", "ON").unwrap();
    // id, name, role, state, disabled, epoch, temp_expires_at, temp_used_at, totp, last_step
    let rows: [Row; 5] = [
        (1, "ann", "admin", "active", 0, 3, None, None, true, Some(7)),
        (
            2,
            "bob",
            "editor",
            "pending_setup",
            0,
            0,
            Some(900),
            Some(5),
            false,
            None,
        ),
        (
            3,
            "cy",
            "viewer",
            "recovery_codes_pending",
            0,
            1,
            None,
            None,
            true,
            None,
        ),
        (
            4,
            "di",
            "editor",
            "active",
            1,
            4_294_967_294,
            None,
            None,
            true,
            Some(99),
        ),
        (5, "ed", "viewer", "active", 0, 0, None, None, true, None),
    ];
    for (id, name, role, state, disabled, epoch, temp_exp, temp_used, totp, step) in rows {
        conn.execute(
            "INSERT INTO operator_users (id, username, role, state, disabled, auth_epoch, \
             temp_expires_at, temp_used_at, created_at, last_login_at, password_blob, totp_blob, \
             totp_last_step) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 100, 200, ?9, ?10, ?11)",
            rusqlite::params![
                id,
                name,
                role,
                state,
                disabled,
                epoch,
                temp_exp,
                temp_used,
                format!("pw-{name}").into_bytes(),
                totp.then(|| format!("totp-{name}").into_bytes()),
                step
            ],
        )
        .unwrap();
    }
    for (user, byte) in [(1_i64, 1_u8), (1, 2), (2, 3), (3, 4), (3, 5), (5, 6)] {
        conn.execute(
            "INSERT INTO operator_recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
            rusqlite::params![user, vec![byte; 32]],
        )
        .unwrap();
    }
    // The top id goes away: 5 stays the high-water mark.
    conn.execute("DELETE FROM operator_users WHERE id = 5", [])
        .unwrap();
    let seq: i64 = conn
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'operator_users'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(seq, 5);
}

type UserRow = (
    i64,
    String,
    String,
    String,
    i64,
    i64,
    Vec<u8>,
    Option<Vec<u8>>,
);

fn user_rows(conn: &Connection) -> Vec<UserRow> {
    let mut stmt = conn
        .prepare(
            "SELECT id, username, role, state, disabled, auth_epoch, password_blob, totp_blob \
             FROM operator_users ORDER BY id",
        )
        .unwrap();
    stmt.query_map([], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get(7)?,
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

#[test]
fn migration_0005_merges_the_roles_and_keeps_everything_else() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    write_v4_database(&path);
    let before = user_rows(&Connection::open(&path).unwrap());

    // Opening runs migration 0005 and the exact-schema check.
    drop(Store::open(&path).unwrap());
    assert_eq!(pragma(&path, "user_version"), 8);
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "foreign_keys", "ON").unwrap();

    let after = user_rows(&conn);
    assert_eq!(after.len(), 4);
    for (old, new) in before.iter().zip(&after) {
        let expected_role = if old.2 == "admin" { "admin" } else { "user" };
        assert_eq!(new.2, expected_role, "{}", old.1);
        // Every other column is kept byte for byte.
        assert_eq!(
            (&old.0, &old.1, &old.3, &old.4, &old.5),
            (&new.0, &new.1, &new.3, &new.4, &new.5)
        );
        assert_eq!(old.6, new.6);
        assert_eq!(old.7, new.7);
    }
    let extra: (Option<i64>, Option<i64>, i64, Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT temp_expires_at, temp_used_at, created_at, last_login_at, totp_last_step \
             FROM operator_users WHERE id = 2",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(extra, (Some(900), Some(5), 100, Some(200), None));
    let step: Option<i64> = conn
        .query_row(
            "SELECT totp_last_step FROM operator_users WHERE id = 4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(step, Some(99));

    // The marker holds exactly the former editors and viewers.
    let markers: Vec<(i64, String)> = conn
        .prepare("SELECT user_id, old_role FROM operator_role_merge ORDER BY user_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        markers,
        vec![
            (2, "editor".to_owned()),
            (3, "viewer".to_owned()),
            (4, "editor".to_owned())
        ]
    );

    // Recovery codes survive the rebuild (the old DROP must not cascade), also user 5's.
    let codes: i64 = conn
        .query_row("SELECT count(*) FROM operator_recovery_codes", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(codes, 5);
    let orphans: i64 = conn
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .unwrap();
    // User 5 was removed from the table but its codes were already gone with the cascade.
    assert_eq!(orphans, 0);

    // The AUTOINCREMENT high-water mark is kept: one entry, and the next id is 6.
    let entries: Vec<(String, i64)> = conn
        .prepare("SELECT name, seq FROM sqlite_sequence WHERE name LIKE 'operator_users%'")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(entries, vec![("operator_users".to_owned(), 5)]);
    conn.execute(
        "INSERT INTO operator_users (username, role, state, disabled, auth_epoch, created_at, \
         password_blob, totp_blob) VALUES ('fay', 'user', 'active', 0, 0, 1, x'00', x'00')",
        [],
    )
    .unwrap();
    assert_eq!(conn.last_insert_rowid(), 6);

    // The old role names are no longer allowed.
    for role in ["viewer", "editor"] {
        let refused = conn.execute(
            "INSERT INTO operator_users (username, role, state, disabled, auth_epoch, \
             created_at, password_blob, totp_blob) VALUES ('gus', ?1, 'active', 0, 0, 1, x'00', x'00')",
            [role],
        );
        assert!(refused.is_err(), "{role}");
    }
}

#[test]
fn migration_0005_works_on_an_empty_account_table() {
    // No sqlite_sequence entry exists for operator_users yet: no mark above zero is invented.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "application_id", 0x5345_5241_i64)
        .unwrap();
    for sql in V4_MIGRATIONS {
        conn.execute_batch(sql).unwrap();
    }
    conn.pragma_update(None, "user_version", 4).unwrap();
    drop(conn);
    drop(Store::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    let entries: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_sequence WHERE name LIKE 'operator_users%' AND seq > 0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(entries, 0);
    let markers: i64 = conn
        .query_row("SELECT count(*) FROM operator_role_merge", [], |r| r.get(0))
        .unwrap();
    assert_eq!(markers, 0);
}

#[test]
fn migration_0005_keeps_a_high_water_mark_above_every_row() {
    // The removed ids were above the highest row, and the mark was 9 while the rows end at 2.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "application_id", 0x5345_5241_i64)
        .unwrap();
    for sql in V4_MIGRATIONS {
        conn.execute_batch(sql).unwrap();
    }
    conn.pragma_update(None, "user_version", 4).unwrap();
    for id in [1_i64, 2, 9] {
        conn.execute(
            "INSERT INTO operator_users (id, username, role, state, disabled, auth_epoch, \
             created_at, password_blob, totp_blob) \
             VALUES (?1, ?2, 'viewer', 'active', 0, 0, 1, x'00', x'00')",
            rusqlite::params![id, format!("u{id}")],
        )
        .unwrap();
    }
    conn.execute("DELETE FROM operator_users WHERE id = 9", [])
        .unwrap();
    drop(conn);
    drop(Store::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    let seq: i64 = conn
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'operator_users'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(seq, 9);
}
