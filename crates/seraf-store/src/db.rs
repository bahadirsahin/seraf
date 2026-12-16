//! Opening the SQLite database: connection settings and forward-only migrations.

use std::path::Path;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use crate::error::StoreError;

/// `application_id` of a Seraf database: "SERA".
pub(crate) const APPLICATION_ID: i64 = 0x5345_5241;

/// All migrations in order. The database's `user_version` counts how many are applied.
pub(crate) const MIGRATIONS: &[&str] = &[include_str!("../migrations/0001_initial.sql")];

/// Opens (creating if needed) the database file and migrates it.
pub(crate) fn open(path: &Path) -> Result<Connection, StoreError> {
    create_private_file(path)?;
    // Before SQLite creates the WAL, which copies the main file's mode.
    set_private_mode(path)?;
    harden_siblings(path)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let conn = configure(conn, true)?;
    set_private_mode(path)?;
    Ok(conn)
}

/// Opens a fresh in-memory database, migrated.
#[cfg(any(test, feature = "test-util"))]
pub(crate) fn open_in_memory() -> Result<Connection, StoreError> {
    configure(Connection::open_in_memory()?, false)
}

fn configure(mut conn: Connection, is_file: bool) -> Result<Connection, StoreError> {
    // Fail at once if another process holds the database.
    conn.busy_timeout(Duration::ZERO)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
    let mode: String =
        conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    if is_file && !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Database(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
            Some("write-ahead logging is not available".to_owned()),
        )));
    }
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    migrate(&mut conn)?;
    Ok(conn)
}

/// Applies all pending migrations in one transaction.
pub(crate) fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    migrate_with(conn, MIGRATIONS)
}

/// Applies `migrations` to `conn` atomically; see [`migrate`].
pub(crate) fn migrate_with(conn: &mut Connection, migrations: &[&str]) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let app_id: i64 = tx.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let has_tables: i64 = tx.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;

    if app_id == 0 && version == 0 && has_tables == 0 {
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    } else if app_id != APPLICATION_ID {
        return Err(StoreError::NotASerafDatabase);
    }
    let applied = usize::try_from(version).map_err(|_| StoreError::NotASerafDatabase)?;
    if applied > migrations.len() {
        return Err(StoreError::SchemaTooNew {
            found: version,
            supported: migrations.len(),
        });
    }
    for (index, sql) in migrations.iter().enumerate().skip(applied) {
        tx.execute_batch(sql)?;
        let new_version = i64::try_from(index + 1).map_err(|_| StoreError::NotASerafDatabase)?;
        tx.pragma_update(None, "user_version", new_version)?;
    }
    tx.commit()?;
    Ok(())
}

/// Creates the file with mode 0600 before SQLite does, so the WAL file inherits it.
#[cfg(unix)]
fn create_private_file(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_private_file(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(unix)]
fn set_private_mode(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_mode(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

/// Tightens any existing `-wal`, `-journal` and `-shm` sibling of the database to 0600.
#[cfg(unix)]
fn harden_siblings(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["-wal", "-journal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        match std::fs::set_permissions(Path::new(&name), std::fs::Permissions::from_mode(0o600)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn harden_siblings(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn user_version(conn: &Connection) -> i64 {
        conn.pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap()
    }

    fn table_count(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn failing_migration_rolls_back_everything() {
        let mut conn = Connection::open_in_memory().unwrap();
        let err = migrate_with(
            &mut conn,
            &[
                "CREATE TABLE a (x INTEGER);",
                "CREATE TABLE b (x INTEGER); THIS IS NOT SQL;",
            ],
        )
        .unwrap_err();
        assert!(matches!(err, StoreError::Database(_)));
        assert_eq!(user_version(&conn), 0);
        assert_eq!(table_count(&conn), 0);
        let app_id: i64 = conn
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .unwrap();
        assert_eq!(app_id, 0);
    }

    #[test]
    fn pending_migrations_apply_one_by_one() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate_with(&mut conn, &["CREATE TABLE a (x INTEGER);"]).unwrap();
        assert_eq!(user_version(&conn), 1);
        migrate_with(
            &mut conn,
            &["CREATE TABLE a (x INTEGER);", "CREATE TABLE b (x INTEGER);"],
        )
        .unwrap();
        assert_eq!(user_version(&conn), 2);
        assert_eq!(table_count(&conn), 2);
    }

    #[test]
    fn real_migrations_create_the_schema() {
        let conn = open_in_memory().unwrap();
        assert_eq!(user_version(&conn), 1);
        for table in [
            "keystore",
            "repositories",
            "environments",
            "variables",
            "variable_versions",
        ] {
            let n: i64 = conn
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name = ?1",
                    [table],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "{table}");
        }
    }
}
