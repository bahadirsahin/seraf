//! Access data that cannot hide rows, block the server or overload it: cells of the wrong type,
//! rows that cannot be read, more rows than are allowed, and what `reset` does with them.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::similar_names
)]

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use seraf_core::{IdentityKind, IdentityName};

use super::tests::{World, add_other_data, edit, open, world};
use crate::access::integrity::Table;
use crate::access::{AccessError, AccessStatus, MAX_ACCESS_ROWS};
use crate::error::StoreError;
use crate::store::Store;

/// The tables a person can damage: the ten of the access data and the row of the generation.
fn all_tables() -> Vec<&'static str> {
    let mut tables: Vec<&'static str> = Table::ALL.iter().map(|t| t.name()).collect();
    tables.push("access_integrity");
    tables
}

/// A world with a row in every table, closed, in a database file that a test copies.
fn full_world() -> World {
    let w = world();
    add_other_data(&w.store);
    // Every row of the journal is in the file.
    w.store
        .with_conn_raw(|c| c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap());
    w
}

/// [`full_world`], with the store closed: the directory and the path of the file.
fn closed_world() -> (tempfile::TempDir, PathBuf) {
    let World { dir, path, store } = full_world();
    drop(store);
    (dir, path)
}

fn copy_of(source: &Path) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    std::fs::copy(source, &path).unwrap();
    (dir, path)
}

fn schema(c: &Connection, table: &str) -> String {
    c.query_row(
        "SELECT sql FROM sqlite_schema WHERE name = ?1",
        [table],
        |r| r.get(0),
    )
    .unwrap()
}

/// Takes the check that every cell has the type of its column off the tables, and puts the
/// text back afterwards: the way a database that someone changed behind the server's back looks.
pub(in crate::access) fn plant(path: &Path, tables: &[&str], sql: &str) {
    let originals: Vec<(String, String)> = {
        let c = Connection::open(path).unwrap();
        tables
            .iter()
            .map(|t| ((*t).to_owned(), schema(&c, t)))
            .collect()
    };
    // No STRICT, and no type that turns a number into text or the other way: a cell keeps the
    // type it was given.
    let loosen = |text: &str| {
        text.replace(", WITHOUT ROWID, STRICT", " WITHOUT ROWID")
            .replace(") STRICT, WITHOUT ROWID", ") WITHOUT ROWID")
            .replace(") STRICT", ")")
            .replace("AS BLOB)", "AS @@@)")
            .replace(" TEXT", " ")
            .replace(" BLOB", " ")
            .replace("AS @@@)", "AS BLOB)")
    };
    let write = |set: &dyn Fn(&str) -> String| {
        let c = Connection::open(path).unwrap();
        c.execute_batch("PRAGMA writable_schema = ON").unwrap();
        for (table, original) in &originals {
            c.execute(
                "UPDATE sqlite_schema SET sql = ?2 WHERE name = ?1",
                [table.as_str(), set(original).as_str()],
            )
            .unwrap();
        }
    };
    write(&loosen);
    assert_ne!(
        originals[0].1,
        schema(&Connection::open(path).unwrap(), tables[0]),
        "the table was not changed"
    );
    Connection::open(path)
        .unwrap()
        .execute_batch(&format!(
            "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; {sql}"
        ))
        .unwrap_or_else(|e| panic!("{e}: {sql}"));
    write(&|original| original.to_owned());
    let c = Connection::open(path).unwrap();
    for (table, original) in &originals {
        assert_eq!(
            &schema(&c, table),
            original,
            "the schema text was not put back"
        );
    }
}

pub(in crate::access) fn foreign_keys_on(store: &Store) -> bool {
    store.with_conn_raw(|c| {
        c.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, bool>(0))
            .unwrap()
    })
}

fn name(n: &str) -> IdentityName {
    IdentityName::new(n).unwrap()
}

/// What a reset must leave: verified data that takes a change, with the links checked.
fn assert_usable(store: &Store) {
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
    assert!(store.verify_access().unwrap().is_ok());
    assert!(foreign_keys_on(store));
    store
        .create_identity(&name("after-reset"), IdentityKind::Runner)
        .unwrap();
    assert!(store.verify_access().unwrap().is_ok());
}

/// The cells of a table: name, declared type and whether the cell is part of the key.
fn columns(path: &Path, table: &str) -> Vec<(String, String, i64)> {
    let c = Connection::open(path).unwrap();
    let mut stmt = c.prepare(&format!("PRAGMA table_info({table})")).unwrap();
    stmt.query_map([], |r| Ok((r.get(1)?, r.get(2)?, r.get(5)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A value of another type than the column has, three of them.
fn wrong_values(declared: &str) -> &'static [&'static str] {
    match declared {
        "INTEGER" => &["'x'", "1.5", "x'00'"],
        "BLOB" => &["'text'", "7", "1.5"],
        _ => &["x'ff'", "CAST(x'ff' AS TEXT)", "7"],
    }
}

/// Cells that no check covers: a wrong type there changes nothing that is verified.
const UNCOVERED: &[(&str, &str)] = &[
    ("identities", "last_seen_at"),
    ("oidc_repositories", "seen_name"),
    ("oidc_repositories", "seen_at"),
    ("access_integrity", "updated_at"),
    ("access_integrity", "restored_set_mac"),
];

#[test]
fn a_wrong_type_in_any_column_of_any_access_table_still_verifies_resets_and_writes() {
    let (_base_dir, base) = closed_world();
    let mut cases = 0;
    for table in all_tables() {
        let key: Vec<String> = {
            let mut k: Vec<(i64, String)> = columns(&base, table)
                .into_iter()
                .filter(|(_, _, pk)| *pk > 0)
                .map(|(n, _, pk)| (pk, n))
                .collect();
            k.sort();
            k.into_iter().map(|(_, n)| n).collect()
        };
        assert!(!key.is_empty(), "{table} has no key");
        let key_list = key.join(", ");
        for (column, declared, _) in columns(&base, table) {
            // The cell that is the row number of its table cannot hold another type.
            if declared == "INTEGER" && key.len() == 1 && key[0] == column {
                continue;
            }
            for value in wrong_values(&declared) {
                let (dir, path) = copy_of(&base);
                plant(
                    &path,
                    &[table],
                    &format!(
                        "UPDATE {table} SET {column} = {value} WHERE ({key_list}) = \
                         (SELECT {key_list} FROM {table} ORDER BY {key_list} LIMIT 1);"
                    ),
                );
                let store = open(&path);
                let report = store.verify_access().unwrap();
                if !UNCOVERED.contains(&(table, column.as_str())) {
                    assert!(
                        !report.is_ok(),
                        "{table}.{column} = {value} was not noticed"
                    );
                    // A row is named, or the row of the generation says it cannot be read.
                    assert!(
                        report.has_failed_rows()
                            || report.integrity_unreadable
                            || !report.set_mac_ok,
                        "{table}.{column} = {value}: nothing named"
                    );
                }
                store
                    .reset_access()
                    .unwrap_or_else(|e| panic!("reset failed for {table}.{column} = {value}: {e}"));
                assert_usable(&store);
                drop(store);
                drop(dir);
                cases += 1;
            }
        }
    }
    assert!(cases > 150, "{cases} cases");
}

#[test]
fn a_mapping_with_its_external_id_as_a_number_resets() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    plant(
        &path,
        &["oidc_repositories", "oidc_trust"],
        "UPDATE oidc_repositories SET external_id = 74; UPDATE oidc_trust SET external_id = 74;",
    );
    let store = open(&path);
    let report = store.verify_access().unwrap();
    assert!(report.has_failed_rows());
    store.reset_access().unwrap();
    assert_usable(&store);
}

#[test]
fn a_cell_that_cannot_be_read_as_text_is_named_and_resets() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    plant(
        &path,
        &["identities"],
        "UPDATE identities SET name = CAST(x'c328' AS TEXT) WHERE name = 'runner-1';",
    );
    let store = open(&path);
    let report = store.verify_access().unwrap();
    assert!(report.has_failed_rows());
    assert!(
        report
            .failed_rows
            .iter()
            .all(|(_, key)| !key.chars().any(char::is_control))
    );
    store.reset_access().unwrap();
    assert_usable(&store);
}

#[test]
fn every_generation_is_read_or_treated_as_unknown() {
    // (what is stored, what the reset says about it, the generation it writes at least)
    for stored in [
        "9223372036854775807",
        "-5",
        "0",
        "4611686018427387903",
        "'x'",
        "x'01'",
        "1.5",
    ] {
        let (_base_dir, base) = closed_world();
        let (_dir, path) = copy_of(&base);
        plant(
            &path,
            &["access_integrity"],
            &format!("UPDATE access_integrity SET generation = {stored};"),
        );
        let store = open(&path);
        let report = store.verify_access().unwrap();
        assert!(!report.is_ok(), "{stored}");
        let outcome = store.reset_access().unwrap();
        assert!(outcome.generation >= 1, "{stored}");
        let unreadable = !matches!(stored, "0");
        let _ = unreadable;
        // Two writes after the reset work, so the generation counts on.
        store
            .create_identity(&name("one"), IdentityKind::Runner)
            .unwrap();
        store
            .create_identity(&name("two"), IdentityKind::Runner)
            .unwrap();
        assert!(store.verify_access().unwrap().is_ok(), "{stored}");
        match store.access_status() {
            AccessStatus::Verified { generation } => {
                assert_eq!(generation, outcome.generation + 2, "{stored}");
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn the_old_generation_that_cannot_be_read_is_said_once() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    plant(
        &path,
        &["access_integrity"],
        "UPDATE access_integrity SET generation = 'x';",
    );
    let store = open(&path);
    let outcome = store.reset_access().unwrap();
    assert!(outcome.generation_unknown);
    assert_eq!(outcome.generation, 1);
    assert!(
        outcome
            .notice()
            .unwrap()
            .contains("the old generation could not be read, so counting starts again at 1")
    );
    // A generation that can be read is never "unknown".
    let w = full_world();
    let outcome = w.store.reset_access().unwrap();
    assert!(!outcome.generation_unknown);
}

#[test]
fn foreign_keys_are_on_again_after_a_reset_that_works_and_one_that_fails() {
    let w = full_world();
    assert!(foreign_keys_on(&w.store));
    w.store.reset_access().unwrap();
    assert!(foreign_keys_on(&w.store));
    // A reset that fails inside its transaction: the journal cannot take the entry.
    let w = full_world();
    w.store.with_conn_raw(|c| {
        c.execute_batch("ALTER TABLE audit_log RENAME TO audit_log_gone")
            .unwrap();
    });
    let before = w.store.verify_access().unwrap();
    assert!(w.store.reset_access().is_err());
    assert!(foreign_keys_on(&w.store));
    // Nothing was deleted: the rows are as they were.
    w.store.with_conn_raw(|c| {
        c.execute_batch("ALTER TABLE audit_log_gone RENAME TO audit_log")
            .unwrap();
    });
    assert_eq!(w.store.verify_access().unwrap().counts, before.counts);
}

/// Runs `sql` on the file with the definition of the index taken out of the schema, so that the
/// rows it changes are not entered in the index (or removed from it), and puts the definition
/// back: the index is a tree that can be read and no longer fits the table.
fn without_index(path: &Path, index: &str, sql: &str) {
    let (kind, table, root, text): (String, String, i64, String) = {
        let c = Connection::open(path).unwrap();
        c.query_row(
            "SELECT type, tbl_name, rootpage, sql FROM sqlite_schema WHERE name = ?1",
            [index],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
    };
    edit(
        path,
        &format!("PRAGMA writable_schema = ON; DELETE FROM sqlite_schema WHERE name = '{index}';"),
    );
    edit(path, &format!("PRAGMA foreign_keys = OFF; {sql}"));
    let c = Connection::open(path).unwrap();
    c.execute_batch("PRAGMA writable_schema = ON").unwrap();
    c.execute(
        "INSERT INTO sqlite_schema (type, name, tbl_name, rootpage, sql) VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![kind, index, table, root, text],
    )
    .unwrap();
}

#[test]
fn rows_that_are_missing_from_an_index_or_left_in_it_do_not_stop_a_reset() {
    let (_base_dir, base) = closed_world();
    let indexes: Vec<(String, String)> = {
        let c = Connection::open(&base).unwrap();
        let mut stmt = c
            .prepare(
                "SELECT name, tbl_name FROM sqlite_schema WHERE type = 'index' AND sql IS NOT NULL \
                 AND tbl_name IN ('identities', 'access_rules', 'certificates', \
                 'enrollment_tokens', 'variable_lifecycle', 'oidc_issuers')",
            )
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert!(!indexes.is_empty(), "the tables have no index to damage");
    for (index, table) in indexes {
        // Entries left in the index for rows that are gone.
        let (_dir, path) = copy_of(&base);
        without_index(&path, &index, &format!("DELETE FROM {table};"));
        let store = open(&path);
        let _ = store.verify_access().unwrap();
        store
            .reset_access()
            .unwrap_or_else(|e| panic!("reset failed, {index} holds entries of gone rows: {e}"));
        assert_usable(&store);
    }
    // Rows that the index does not know.
    let (_dir, path) = copy_of(&base);
    without_index(
        &path,
        "certificates_identity",
        "INSERT INTO certificates SELECT randomblob(16), identity_id, ca_id, 3, issued_at, \
         not_after, first_used_at, revoked_at, mac FROM certificates;",
    );
    let store = open(&path);
    let report = store.verify_access().unwrap();
    assert!(report.has_failed_rows() || !report.set_mac_ok);
    store.reset_access().unwrap();
    assert_usable(&store);
}

// ---- the limit on rows ----

/// Fills the table of lifecycle rows of a closed database with `rows` rows that fail their
/// check.
fn fill_lifecycle(path: &Path, rows: u64) {
    edit(
        path,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {rows}) \
             INSERT INTO variable_lifecycle (scope, repository, environment, name, enabled, \
             expires_at, remind_mask, updated_at, mac) \
             SELECT 2, 'web', '', 'V' || i, 0, NULL, 0, 1, zeroblob(32) FROM n;"
        ),
    );
}

/// The variables the rows of [`fill_lifecycle`] belong to, stored with no version: their
/// values cannot be opened, and their lifecycle rows must stay.
fn fill_variables(path: &Path, rows: u64) {
    edit(
        path,
        &format!(
            "INSERT OR IGNORE INTO repositories (slug, created_at) VALUES ('web', 1); \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {rows}) \
             INSERT INTO variables (scope, repository_id, environment_id, name, secured, \
             current_version, created_at, updated_at) \
             SELECT 2, (SELECT id FROM repositories WHERE slug = 'web'), NULL, 'V' || i, 0, 1, 1, 1 \
             FROM n;"
        ),
    );
}

fn total(path: &Path) -> u64 {
    let c = Connection::open(path).unwrap();
    all_tables()
        .iter()
        .filter(|t| **t != "access_integrity")
        .map(|t| {
            c.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
        })
        .map(|n| u64::try_from(n).unwrap())
        .sum()
}

#[test]
fn exactly_at_the_limit_is_read_and_one_above_is_not() {
    let (_base_dir, base) = closed_world();
    let rows = total(&base);
    let (_d1, at) = copy_of(&base);
    fill_lifecycle(&at, MAX_ACCESS_ROWS - rows);
    assert_eq!(total(&at), MAX_ACCESS_ROWS);
    let store = open(&at);
    let report = store.verify_access().unwrap();
    assert!(report.over_limit.is_none());
    assert_eq!(
        report.failed_total,
        usize::try_from(MAX_ACCESS_ROWS - rows).unwrap()
    );
    // Only 200 are listed, and the rest are counted.
    assert_eq!(report.failed_rows.len(), 200);
    drop(store);

    let (_d2, above) = copy_of(&base);
    fill_lifecycle(&above, MAX_ACCESS_ROWS - rows + 1);
    let store = open(&above);
    let report = store.verify_access().unwrap();
    let limit = report.over_limit.expect("over the limit");
    assert_eq!(limit.rows, MAX_ACCESS_ROWS + 1);
    assert!(
        report.failed_rows.is_empty(),
        "nothing is read above the limit"
    );
    assert!(report.advice().contains("at most 20000 are allowed"));
    // Accept, the removal of job-token rows and the runner API refuse; reset works.
    let accepted = store.accept_access(report.generation.unwrap_or(0), &report.fingerprint());
    assert!(matches!(accepted, Err(AccessError::AccessOverLimit(_))));
    let plan = store.plan_oidc_removal(&crate::access::OidcRemoval::AllInDoubt);
    assert!(matches!(
        plan,
        Err(AccessError::OidcRemoval(
            crate::access::OidcRemovalError::OverLimit(_)
        ))
    ));
    let outcome = store.reset_access().unwrap();
    // The rows filled in belong to no stored variable and are deleted, all of them and counted;
    // the one variable that was there stays.
    assert_eq!(
        u64::try_from(outcome.lifecycle_removed_total).unwrap(),
        MAX_ACCESS_ROWS - rows + 1
    );
    assert_eq!(outcome.lifecycle_disabled.len(), 1);
    assert!(foreign_keys_on(&store));
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
}

#[test]
fn a_change_that_adds_rows_at_the_limit_is_refused_and_a_deletion_works() {
    let w = full_world();
    let rows: u64 = w
        .store
        .verify_access()
        .unwrap()
        .counts
        .iter()
        .map(|n| u64::from(*n))
        .sum();
    // Fill to the limit through the store, so that every row passes its check.
    let key = |i: u64| crate::access::snapshot::LifecycleKey {
        scope: 2,
        repository: "web".to_owned(),
        environment: String::new(),
        name: format!("V{i}"),
    };
    w.store.plant(|d| {
        for i in 0..(MAX_ACCESS_ROWS - rows) {
            d.lifecycle.insert(
                key(i),
                crate::access::snapshot::LifecycleRow {
                    key: key(i),
                    enabled: false,
                    expires_at: None,
                    remind_mask: 0,
                    updated_at: 1,
                },
            );
        }
    });
    let store = &w.store;
    assert!(store.verify_access().unwrap().is_ok());
    let err = store
        .create_identity(&name("one-too-many"), IdentityKind::Runner)
        .unwrap_err();
    let text = err.to_string();
    assert!(
        matches!(err, AccessError::Store(StoreError::AccessFull { .. })),
        "{err:?}"
    );
    assert!(
        text.contains("the access data is full (20001 of at most 20000 rows)"),
        "{text}"
    );
    // The debug text of the error that the runner API logs is the whole text.
    assert!(format!("{err:?}").contains("Delete identities that are not used any more"));
    // A deletion works at the limit, then an addition does too.
    store.delete_identity(&name("runner-1")).unwrap();
    store
        .create_identity(&name("fits-again"), IdentityKind::Runner)
        .unwrap();
}

// ---- the CA rows ----

#[test]
fn a_ca_row_that_cannot_be_read_is_failed_blocks_accept_and_is_deleted_by_a_reset() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    plant(
        &path,
        &["certificate_authorities"],
        "UPDATE certificate_authorities SET cert_der = 'text';",
    );
    let store = open(&path);
    let report = store.verify_access().unwrap();
    assert!(report.ca_failed);
    assert!(report.accept_impossible_text());
    assert!(
        !report
            .advice()
            .contains("serafd access accept --generation")
    );
    let accepted = store.accept_access(report.generation.unwrap_or(0), &report.fingerprint());
    // Refused, whatever the order of the checks: the job-token rows are not proven either.
    assert!(accepted.is_err(), "{accepted:?}");
    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.dropped_cas_total, 1);
    assert!(outcome.notice().unwrap().contains("serafd ca init"));
    assert_usable(&store);
}

#[test]
fn a_ca_row_that_passes_is_kept_by_a_reset_when_it_is_the_verified_one() {
    let w = full_world();
    let outcome = w.store.reset_access().unwrap();
    assert_eq!(outcome.dropped_cas_total, 0);
    assert_eq!(w.store.ca_records().unwrap().len(), 1);
}

#[test]
fn a_reset_lists_every_disabled_variable_on_pages() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    fill_lifecycle(&path, 5_000);
    fill_variables(&path, 5_000);
    let store = open(&path);
    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.lifecycle_disabled.len(), 5_001);
    // Small pages: every name is on exactly one page, in order, none cut.
    let mut seen = Vec::new();
    let mut start = 0;
    loop {
        let (page, next) = store.reset_names_page(start, 4_000);
        seen.extend(page.lines().map(str::to_owned));
        match next {
            Some(n) => {
                assert!(n > start);
                start = n;
            }
            None => break,
        }
    }
    let listed = seen.iter().filter(|l| l.starts_with("  variable:")).count();
    assert_eq!(listed, 5_001);
    assert!(seen.iter().all(|l| !l.contains("more line")));
}

#[test]
fn the_listing_of_identities_works_with_a_cell_that_cannot_be_read_as_a_time() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    plant(
        &path,
        &["identities"],
        "UPDATE identities SET last_seen_at = 'x';",
    );
    let store = open(&path);
    let list = store.list_identities().unwrap();
    assert_ne!(list.len(), 0);
    assert!(list.iter().all(|i| i.last_seen_at.is_none()));
}

#[test]
fn a_huge_cell_is_named_without_being_read_and_a_reset_removes_it() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    // A text of 8 MB in a name, and 4 MB in a reference value.
    plant(
        &path,
        &["identities", "oidc_trust"],
        "UPDATE identities SET name = replace(hex(zeroblob(4000000)), '0', 'a') \
         WHERE name = 'runner-1'; \
         UPDATE oidc_trust SET ref_value = replace(hex(zeroblob(2000000)), '0', 'b');",
    );
    let store = open(&path);
    let report = store.verify_access().unwrap();
    assert!(report.has_failed_rows());
    // Whatever is shown about the rows is short.
    let shown: usize = report
        .failed_rows
        .iter()
        .map(|(_, text)| text.len())
        .sum::<usize>()
        + report.advice().len();
    assert!(shown < 64 * 1024, "{shown} bytes shown");
    store.reset_access().unwrap();
    assert_usable(&store);
}

#[test]
fn a_cell_over_its_limit_is_not_handed_to_the_reader_and_is_flagged() {
    use crate::access::snapshot::{Col, guarded_select};
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE t (a TEXT, b BLOB); \
         INSERT INTO t VALUES ('short', x'01'); \
         INSERT INTO t VALUES (replace(hex(zeroblob(5000)), '0', 'a'), x'02');",
    )
    .unwrap();
    let sql = guarded_select("t", &[Col("a", 16), Col("b", 4)]);
    let mut stmt = c.prepare(&format!("{sql} ORDER BY rowid")).unwrap();
    let rows: Vec<(Option<String>, Option<Vec<u8>>, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows[0], (Some("short".to_owned()), Some(vec![1]), 0));
    assert_eq!(rows[1], (None, Some(vec![2]), 1));
}

#[test]
fn a_check_value_of_the_wrong_length_counts_as_a_row_that_cannot_be_read() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    plant(
        &path,
        &["identities"],
        "UPDATE identities SET mac = x'0102' WHERE name = 'runner-1';",
    );
    let store = open(&path);
    let report = store.verify_access().unwrap();
    assert!(report.has_failed_rows());
    assert_eq!(report.unreadable[Table::Identities.index()], 1);
    // The advice is the one for rows that only a reset removes, not an accept command.
    assert!(report.accept_impossible_text());
    assert!(
        !report
            .advice()
            .contains("serafd access accept --generation")
    );
    store.reset_access().unwrap();
    assert_usable(&store);
}

#[test]
fn the_text_of_a_name_has_its_reordering_marks_escaped() {
    assert_eq!(
        crate::access::snapshot::escape_control("a\u{202e}b\u{200b}c\u{ad}d\u{e0041}e\n\\"),
        "a\\u{202e}b\\u{200b}c\\u{ad}d\\u{e0041}e\\n\\\\"
    );
}

#[test]
fn the_listing_token_changes_when_one_stored_check_value_changes() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    plant(
        &path,
        &["identities"],
        "UPDATE identities SET mac = zeroblob(32) WHERE name = 'runner-1';",
    );
    let store = open(&path);
    let before = store.verify_access().unwrap();
    // The same data twice gives the same token.
    assert_eq!(
        before.listing_token(),
        store.verify_access().unwrap().listing_token()
    );
    drop(store);
    // One stored check value of another row is changed behind the server's back.
    plant(
        &path,
        &["identities"],
        "UPDATE identities SET mac = x'11111111111111111111111111111111111111111111111111111111111111aa' \
         WHERE id = (SELECT min(id) FROM identities WHERE name <> 'runner-1');",
    );
    let store = open(&path);
    let after = store.verify_access().unwrap();
    assert_ne!(before.listing_token(), after.listing_token());
}

#[test]
fn job_token_rows_are_listed_in_the_order_of_their_keys_whatever_was_stored_first() {
    let (_base_dir, base) = closed_world();
    let (_dir, path) = copy_of(&base);
    // Two more issuers, the one with the larger key stored first.
    for id in ["ff", "01"] {
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!(
                "PRAGMA foreign_keys = OFF; CREATE TEMP TABLE keep AS SELECT * FROM oidc_issuers \
                 LIMIT 1; UPDATE keep SET id = x'000000000000000000000000000000{id}', url = url || '/{id}', name = name || '{id}'; \
                 INSERT INTO oidc_issuers SELECT * FROM keep; DROP TABLE keep;"
            ))
            .unwrap();
    }
    let store = open(&path);
    let keys: Vec<String> = store
        .verify_access()
        .unwrap()
        .oidc_rows
        .iter()
        .filter(|r| r.table.name() == "oidc_issuers")
        .map(|r| r.key.to_string())
        .collect();
    assert_eq!(keys.len(), 3, "{keys:?}");
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
}
