//! Opening the SQLite database: connection settings and forward-only migrations.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use crate::error::StoreError;

/// `application_id` of a Seraf database: "SERA".
pub(crate) const APPLICATION_ID: i64 = 0x5345_5241;

/// All migrations in order. The database's `user_version` counts how many are applied.
pub(crate) const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_initial.sql"),
    include_str!("../migrations/0002_recovery_key_and_audit_log.sql"),
    include_str!("../migrations/0003_identities_and_access.sql"),
    include_str!("../migrations/0004_operator_accounts.sql"),
    include_str!("../migrations/0005_user_role.sql"),
    include_str!("../migrations/0006_variable_lifecycle_and_webhook.sql"),
    include_str!("../migrations/0007_value_formats.sql"),
    include_str!("../migrations/0008_variable_notes.sql"),
    include_str!("../migrations/0009_oidc.sql"),
];

/// Opens (creating if needed) the database file and migrates it.
pub(crate) fn open(path: &Path) -> Result<Connection, StoreError> {
    crate::file_check::refuse_link(path)?;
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
    verify_schema(&conn, MIGRATIONS)?;
    if is_file {
        // A crashed rekey can leave spilled pages in the log.
        crate::store::checkpoint(&conn);
    }
    Ok(conn)
}

type SchemaEntry = (String, String, String, Option<String>);

/// Every schema object, in a fixed order. Only SQLite's statistics and
/// sequence tables are skipped, by exact name: a prefix filter such as
/// `sqlite_%` would let a planted `sqlite_x` trigger or view through.
fn schema_of(conn: &Connection) -> Result<Vec<SchemaEntry>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema \
         WHERE NOT (type = 'table' AND name IN \
             ('sqlite_stat1', 'sqlite_stat2', 'sqlite_stat3', 'sqlite_stat4', 'sqlite_sequence')) \
         ORDER BY type, name",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// Checks that the schema is exactly what `migrations` create.
///
/// An offline attacker who rewrites the schema (dropping a UNIQUE constraint,
/// say) could make name lookups ambiguous; the value contexts bind names, but
/// this refuses such a database outright. The comparison is exact, with no
/// normalisation, against a fresh in-memory database.
pub(crate) fn verify_schema(conn: &Connection, migrations: &[&str]) -> Result<(), StoreError> {
    let mut reference = Connection::open_in_memory()?;
    migrate_with(&mut reference, migrations)?;
    if schema_of(conn)? == schema_of(&reference)? {
        Ok(())
    } else {
        Err(StoreError::SchemaMismatch)
    }
}

/// Opens an existing file read-only and immutable, with the same defensive
/// settings as the live connection, for inspecting a file that is not trusted yet.
pub(crate) fn open_readonly_immutable(path: &Path) -> Result<Connection, StoreError> {
    let absolute = std::path::absolute(path)?;
    let text = absolute
        .to_str()
        .ok_or(StoreError::BackupInvalid("its path is not valid UTF-8"))?;
    let mut uri = String::from("file:");
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~') {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri.push_str("?immutable=1");
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.pragma_update(None, "cell_size_check", "ON")?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    Ok(conn)
}

/// Runs `PRAGMA foreign_key_check` and returns the number of violations.
pub(crate) fn validate_foreign(conn: &Connection) -> Result<usize, StoreError> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
    let mut rows = stmt.query([])?;
    let mut n = 0_usize;
    while rows.next()?.is_some() {
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// One row of `PRAGMA foreign_key_check`: table, rowid (none for `WITHOUT ROWID`), parent, fkid.
type Violation = (String, Option<i64>, String, i64);

/// The set of rows that currently break a foreign key.
fn violations(conn: &Connection) -> Result<std::collections::BTreeSet<Violation>, StoreError> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Applies all pending migrations in one transaction.
pub(crate) fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    migrate_with(conn, MIGRATIONS)
}

/// Applies `migrations` to `conn` atomically; see [`migrate`].
///
/// Foreign-key enforcement is switched off for the duration, as SQLite's
/// guide to schema changes requires: with it on, `DROP TABLE` of a rebuilt
/// parent table runs an implicit `DELETE` that cascades to its children.
/// The pragma cannot change inside a transaction, so it is set around it
/// and restored afterwards, on every path. Because enforcement is off, the
/// migrations are checked instead: if they add rows that break a foreign key,
/// they are rolled back. The violations are compared as sets: one that was there
/// before does not block, but any that was not there before does, even if the migration also
/// fixed another.
pub(crate) fn migrate_with(conn: &mut Connection, migrations: &[&str]) -> Result<(), StoreError> {
    let foreign_keys: bool = conn.pragma_query_value(None, "foreign_keys", |r| r.get(0))?;
    conn.pragma_update(None, "foreign_keys", "OFF")?;
    let result = migrate_unchecked(conn, migrations);
    // Restore even when the migration failed; a failure here must not hide it.
    let restored = conn.pragma_update(None, "foreign_keys", foreign_keys);
    result?;
    Ok(restored?)
}

/// The transactional part of [`migrate_with`]; foreign keys must already be off.
fn migrate_unchecked(conn: &mut Connection, migrations: &[&str]) -> Result<(), StoreError> {
    // Modern ALTER TABLE semantics. A rebuild must create the new table, drop the old one and
    // then rename the new one: no other table refers to the new name, so nothing is rewritten.
    conn.pragma_update(None, "legacy_alter_table", "OFF")?;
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
    let violations_before = if applied < migrations.len() {
        Some(violations(&tx)?)
    } else {
        None
    };
    for (index, sql) in migrations.iter().enumerate().skip(applied) {
        tx.execute_batch(sql)?;
        let new_version = i64::try_from(index + 1).map_err(|_| StoreError::NotASerafDatabase)?;
        tx.pragma_update(None, "user_version", new_version)?;
    }
    if let Some(before) = violations_before
        && !violations(&tx)?.is_subset(&before)
    {
        // Dropping `tx` rolls everything back.
        let to = i64::try_from(migrations.len()).map_err(|_| StoreError::NotASerafDatabase)?;
        return Err(StoreError::MigrationBrokeForeignKeys { from: version, to });
    }
    tx.commit()?;
    // An existing database was upgraded (a new one starts at version 0, a current one has
    // nothing to apply): an older build cannot open it now.
    if version > 0 && applied < migrations.len() {
        tracing::info!(
            "database upgraded from schema version {version} to {}: an older serafd cannot open it any more, so keep the backup from before the upgrade until you are sure you will not go back",
            migrations.len()
        );
    }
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
    fn a_fresh_database_matches_its_own_schema() {
        let conn = open_in_memory().unwrap();
        verify_schema(&conn, MIGRATIONS).unwrap();
    }

    #[test]
    fn a_dropped_index_is_a_schema_mismatch() {
        let conn = open_in_memory().unwrap();
        conn.execute_batch("DROP INDEX variables_identity;")
            .unwrap();
        assert!(matches!(
            verify_schema(&conn, MIGRATIONS),
            Err(StoreError::SchemaMismatch)
        ));
    }

    #[test]
    fn a_table_rebuilt_without_unique_is_a_schema_mismatch() {
        let conn = open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        conn.execute_batch(
            "DROP TABLE variable_versions; DROP TABLE variables; DROP TABLE environments;
             CREATE TABLE environments (id INTEGER PRIMARY KEY, repository_id INTEGER NOT NULL,
                 name TEXT NOT NULL, created_at INTEGER NOT NULL) STRICT;",
        )
        .unwrap();
        assert!(matches!(
            verify_schema(&conn, MIGRATIONS),
            Err(StoreError::SchemaMismatch)
        ));
    }

    #[test]
    fn real_migrations_create_the_schema() {
        let conn = open_in_memory().unwrap();
        assert_eq!(user_version(&conn), 9);
        for table in [
            "keystore",
            "recovery_key",
            "audit_log",
            "repositories",
            "environments",
            "variables",
            "variable_versions",
            "certificate_authorities",
            "identities",
            "access_rules",
            "protected_environments",
            "certificates",
            "enrollment_tokens",
            "access_integrity",
            "operator_users",
            "operator_recovery_codes",
            "operator_role_merge",
            "variable_lifecycle",
            "variable_notices",
            "oidc_issuers",
            "oidc_repositories",
            "oidc_trust",
            "webhook",
            "webhook_deliveries",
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

    fn foreign_keys_on(conn: &Connection) -> bool {
        conn.pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap()
    }

    const PARENT_AND_CHILD: &str =
        "CREATE TABLE parent (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
         CREATE TABLE child (id INTEGER PRIMARY KEY,
             parent_id INTEGER NOT NULL REFERENCES parent (id) ON DELETE CASCADE);
         INSERT INTO parent (id, label) VALUES (1, 'a'), (2, 'b');
         INSERT INTO child (id, parent_id) VALUES (10, 1), (11, 1), (12, 2);";

    #[test]
    fn rebuilding_a_parent_table_keeps_its_children() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();
        migrate_with(&mut conn, &[PARENT_AND_CHILD]).unwrap();
        migrate_with(
            &mut conn,
            &[
                PARENT_AND_CHILD,
                "CREATE TABLE parent_new (id INTEGER PRIMARY KEY, label TEXT NOT NULL,
                     extra INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO parent_new (id, label) SELECT id, label FROM parent;
                 DROP TABLE parent;
                 ALTER TABLE parent_new RENAME TO parent;",
            ],
        )
        .unwrap();
        assert_eq!(user_version(&conn), 2);
        let children: i64 = conn
            .query_row("SELECT count(*) FROM child", [], |r| r.get(0))
            .unwrap();
        assert_eq!(children, 3);
        // The child still points at `parent`, not at the dropped table's new name.
        let sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name = 'child'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sql.contains("REFERENCES parent (id)"), "{sql}");
        assert_eq!(validate_foreign(&conn).unwrap(), 0);
        assert!(foreign_keys_on(&conn));
    }

    #[test]
    fn a_migration_that_dangles_a_reference_is_refused_and_rolled_back() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();
        migrate_with(&mut conn, &[PARENT_AND_CHILD]).unwrap();
        let err = migrate_with(
            &mut conn,
            &[
                PARENT_AND_CHILD,
                "INSERT INTO child (id, parent_id) VALUES (13, 99);",
            ],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            StoreError::MigrationBrokeForeignKeys { from: 1, to: 2 }
        ));
        assert_eq!(user_version(&conn), 1);
        let children: i64 = conn
            .query_row("SELECT count(*) FROM child", [], |r| r.get(0))
            .unwrap();
        assert_eq!(children, 3);
        assert!(foreign_keys_on(&conn));
    }

    #[test]
    fn existing_violations_do_not_block_a_migration() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate_with(&mut conn, &[PARENT_AND_CHILD]).unwrap();
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        conn.execute_batch("INSERT INTO child (id, parent_id) VALUES (13, 99);")
            .unwrap();
        migrate_with(
            &mut conn,
            &[PARENT_AND_CHILD, "CREATE TABLE other (x INTEGER);"],
        )
        .unwrap();
        assert_eq!(user_version(&conn), 2);
        // The original setting (off) is restored too.
        assert!(!foreign_keys_on(&conn));
    }

    #[test]
    fn a_migration_that_swaps_one_violation_for_another_is_refused() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate_with(&mut conn, &[PARENT_AND_CHILD]).unwrap();
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        conn.execute_batch("INSERT INTO child (id, parent_id) VALUES (13, 99);")
            .unwrap();
        let err = migrate_with(
            &mut conn,
            &[
                PARENT_AND_CHILD,
                "DELETE FROM child WHERE id = 13;
                 INSERT INTO child (id, parent_id) VALUES (14, 98);",
            ],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            StoreError::MigrationBrokeForeignKeys { from: 1, to: 2 }
        ));
        assert_eq!(user_version(&conn), 1);
        assert_eq!(
            violations(&conn).unwrap().len(),
            1,
            "the original violation is back"
        );
        let old: i64 = conn
            .query_row("SELECT count(*) FROM child WHERE id = 13", [], |r| r.get(0))
            .unwrap();
        assert_eq!(old, 1);
    }

    #[test]
    fn a_failing_migration_restores_foreign_keys() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();
        migrate_with(&mut conn, &["THIS IS NOT SQL;"]).unwrap_err();
        assert!(foreign_keys_on(&conn));
    }

    #[test]
    fn foreign_keys_are_on_after_a_normal_open() {
        let conn = open_in_memory().unwrap();
        assert!(foreign_keys_on(&conn));
    }

    /// A writer that keeps what the log lines say.
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Self;
        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }

    /// Runs `f` and returns the log text it wrote.
    fn logged(f: impl FnOnce()) -> String {
        let out = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(out.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = out.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn an_upgrade_of_an_existing_database_is_logged_once_with_both_versions() {
        let mut conn = Connection::open_in_memory().unwrap();
        let two = ["CREATE TABLE a (x INTEGER);", "CREATE TABLE b (x INTEGER);"];
        // A new database: nothing is said.
        assert_eq!(logged(|| migrate_with(&mut conn, &two[..1]).unwrap()), "");
        // An existing one that gets a migration: said once, with both versions.
        let text = logged(|| migrate_with(&mut conn, &two).unwrap());
        assert_eq!(text.matches("database upgraded").count(), 1, "{text}");
        assert!(
            text.contains(
                "database upgraded from schema version 1 to 2: an older serafd cannot open it any more, so keep the backup from before the upgrade until you are sure you will not go back"
            ),
            "{text}"
        );
        assert!(text.contains("INFO"), "{text}");
        // One that is current: nothing.
        assert_eq!(logged(|| migrate_with(&mut conn, &two).unwrap()), "");
    }

    #[test]
    fn a_failed_upgrade_logs_nothing() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate_with(&mut conn, &["CREATE TABLE a (x INTEGER);"]).unwrap();
        let text = logged(|| {
            assert!(migrate_with(&mut conn, &["CREATE TABLE a (x INTEGER);", "NOT SQL;"]).is_err());
        });
        assert_eq!(text, "");
    }

    #[test]
    fn opening_a_new_or_current_database_file_says_nothing_about_an_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        assert_eq!(logged(|| drop(open(&path).unwrap())), "");
        assert_eq!(logged(|| drop(open(&path).unwrap())), "");
    }
}
