//! What a reset does with a lifecycle row it cannot trust: a variable that is stored keeps a
//! disabled row, a variable that is not stored loses the row, and when there are more rows to
//! keep than the limit allows the reset is refused and changes nothing.

use super::*;
use seraf_auth::audit::Actor;

use crate::access::ops::MAX_RESET_UNREADABLE;
use crate::lifecycle::LifecycleChange;
use crate::variables::TargetName;

fn t_web() -> TargetName {
    TargetName::Repository(repo("web"))
}

/// A file store with the variable `real` in the repository `web`, switched off, closed.
fn file_with_switched_off(real: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    store
        .put_variable_as(
            &Actor::Container,
            &t_web(),
            &var(real),
            Some(&val("v")),
            crate::SecuredChoice::Plain,
        )
        .unwrap();
    store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &t_web(),
            &var(real),
            &LifecycleChange {
                enabled: Some(false),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    (dir, path)
}

fn sql(path: &Path, text: &str) {
    Connection::open(path)
        .unwrap()
        .execute_batch(&format!("PRAGMA foreign_keys = OFF; {text}"))
        .unwrap();
}

/// `count` lifecycle rows of variables named `P00001` and on, that fail their check.
pub(super) fn damaged_rows_sql(count: u32) -> String {
    format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count}) \
         INSERT INTO variable_lifecycle (scope, repository, environment, name, enabled, \
         expires_at, remind_mask, updated_at, mac) \
         SELECT 2, 'web', '', 'P' || printf('%05d', i), 0, NULL, 0, 1, zeroblob(32) FROM n;"
    )
}

fn damaged_rows(path: &Path, count: u32) {
    sql(path, &damaged_rows_sql(count));
}

/// The same names stored as variables (with no version: the value cannot be opened).
pub(super) fn stored_variables_sql(count: u32) -> String {
    format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {count}) \
         INSERT INTO variables (scope, repository_id, environment_id, name, secured, \
         current_version, created_at, updated_at) \
         SELECT 2, (SELECT id FROM repositories WHERE slug = 'web'), NULL, \
         'P' || printf('%05d', i), 0, 1, 1, 1 FROM n;"
    )
}

fn stored_variables(path: &Path, count: u32) {
    sql(path, &stored_variables_sql(count));
}

fn damage(path: &Path, real: &str) {
    sql(
        path,
        &format!("UPDATE variable_lifecycle SET mac = zeroblob(32) WHERE name = '{real}';"),
    );
}

fn counts(store: &Store) -> (i64, i64, i64) {
    store.with_conn_raw(|c| {
        let n = |t: &str| {
            c.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))
                .unwrap()
        };
        (n("variable_lifecycle"), n("variables"), n("audit_log"))
    })
}

fn off(store: &Store, real: &str) -> bool {
    !store
        .variable_lifecycle(&t_web(), &var(real))
        .unwrap()
        .enabled
}

#[test]
fn rows_of_variables_that_are_not_stored_are_deleted_and_the_real_one_stays_off() {
    // The real variable's damaged row first in the table, and last.
    for real in ["AAA_REAL", "ZZZ_REAL"] {
        let (_dir, path) = file_with_switched_off(real);
        damage(&path, real);
        damaged_rows(&path, 20_000);
        let store = reopen(&path);
        let report = store.verify_access().unwrap();
        assert!(report.over_limit.is_some(), "{real}");
        let outcome = store.reset_access().unwrap();
        assert_eq!(outcome.lifecycle_removed_total, 20_000, "{real}");
        assert_eq!(
            outcome.lifecycle_disabled,
            [format!("variable:repository:web::{real}")]
        );
        assert!(off(&store, real), "{real}");
        drop(store);
        // After a reopen the data is not over the limit and verifies.
        let store = reopen(&path);
        let report = store.verify_access().unwrap();
        assert!(report.over_limit.is_none() && report.is_ok(), "{real}");
        assert!(off(&store, real), "{real}");
    }
}

#[test]
fn a_damaged_value_with_a_damaged_row_stays_disabled() {
    let (_dir, path) = file_with_switched_off("REAL");
    damage(&path, "REAL");
    sql(&path, "UPDATE variable_versions SET value_blob = x'00';");
    let store = reopen(&path);
    store.reset_access().unwrap();
    assert!(off(&store, "REAL"));
    assert!(store.verify_access().unwrap().is_ok());
}

/// Every cell of the lifecycle, CA and integrity tables, as text, in a fixed order.
fn contents(store: &Store) -> Vec<String> {
    store.with_conn_raw(|c| {
        let mut out = Vec::new();
        for table in [
            "variable_lifecycle",
            "certificate_authorities",
            "access_integrity",
        ] {
            let mut stmt = c.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let cols = stmt.column_count();
            let mut rows = stmt.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                let cells: Vec<String> = (0..cols)
                    .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                    .collect();
                out.push(format!("{table}: {}", cells.join(" | ")));
            }
        }
        out.sort();
        out
    })
}

fn foreign_keys(store: &Store) -> bool {
    crate::access::oidc::bounded_rows_tests::foreign_keys_on(store)
}

/// A reset that is refused with `ResetWouldDropSettings` and changes nothing: not a cell of the
/// tables it writes, not a count, not the saved refusal, the names of an earlier reset, the
/// generation or the copy held in memory.
fn assert_refused_unchanged(
    store: &Store,
    real: &str,
    path: &Path,
    expect: fn(&AccessError) -> bool,
) {
    let before = (counts(store), contents(store));
    let refusal_file = crate::access::refusal::path_for(path);
    let saved = std::fs::read(&refusal_file).ok();
    let names = store.reset_names_page(0, 1 << 20);
    let generation = store.memory_generation();
    let had_copy = store.last_verified().is_some() || store.ready().is_ok();
    let err = store.reset_access().unwrap_err();
    assert!(expect(&err), "{err:?}");
    assert_eq!((counts(store), contents(store)), before);
    assert_eq!(std::fs::read(&refusal_file).ok(), saved);
    assert_eq!(store.reset_names_page(0, 1 << 20), names);
    assert_eq!(store.memory_generation(), generation);
    assert_eq!(
        store.last_verified().is_some() || store.ready().is_ok(),
        had_copy
    );
    assert!(foreign_keys(store));
    assert!(!store.verify_access().unwrap().is_ok(), "{real}");
}

fn too_many(e: &AccessError) -> bool {
    matches!(e, AccessError::ResetWouldDropSettings)
}

fn refused_and_unchanged(path: &Path, real: &str) {
    let store = reopen(path);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    assert_refused_unchanged(&store, real, path, too_many);
    assert_eq!(store.reset_names_page(0, 1 << 20).0, "");
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    let err = store.reset_access().unwrap_err();
    assert_eq!(
        err.to_string(),
        "access reset changed nothing: there are more disabled or unreadable variable settings to keep than the limit allows, and leaving some out could switch a disabled variable on again: restore a backup into a new volume"
    );
}

#[test]
fn too_many_settings_to_keep_refuses_and_changes_nothing() {
    let (_dir, path) = file_with_switched_off("ZZZ_REAL");
    damage(&path, "ZZZ_REAL");
    // 10,000 stored variables with a damaged row, and the real one after them: 10,001.
    stored_variables(&path, 10_000);
    damaged_rows(&path, 10_000);
    refused_and_unchanged(&path, "ZZZ_REAL");
}

#[test]
fn exactly_the_limit_is_kept_and_one_more_is_refused() {
    let (_dir, path) = file_with_switched_off("ZZZ_REAL");
    // The real one's row is whole: only 10,000 damaged rows of stored variables.
    stored_variables(&path, u32::try_from(MAX_RESET_UNREADABLE).unwrap());
    damaged_rows(&path, u32::try_from(MAX_RESET_UNREADABLE).unwrap());
    let store = reopen(&path);
    let outcome = store.reset_access().unwrap();
    assert_eq!(
        u64::try_from(outcome.lifecycle_disabled.len()).unwrap(),
        MAX_RESET_UNREADABLE + 1
    );
    assert_eq!(outcome.lifecycle_removed_total, 0);
    drop(store);

    let (_dir, path) = file_with_switched_off("ZZZ_REAL");
    stored_variables(&path, u32::try_from(MAX_RESET_UNREADABLE).unwrap() + 1);
    damaged_rows(&path, u32::try_from(MAX_RESET_UNREADABLE).unwrap() + 1);
    refused_and_unchanged(&path, "ZZZ_REAL");
}

#[test]
fn more_rows_to_write_back_than_the_access_data_may_hold_refuses() {
    let (_dir, path) = file_with_switched_off("REAL");
    let store = reopen(&path);
    let rows = store
        .verify_access()
        .unwrap()
        .counts
        .iter()
        .map(|n| u64::from(*n))
        .sum::<u64>();
    // The verified copy holds the limit exactly (the CA, the real row and the rest).
    let fill = MAX_ACCESS_ROWS - rows;
    store.plant(|d| {
        for i in 0..fill {
            let key = crate::access::snapshot::LifecycleKey {
                scope: 2,
                repository: "web".to_owned(),
                environment: String::new(),
                name: format!("F{i}"),
            };
            d.lifecycle.insert(
                key.clone(),
                crate::access::snapshot::LifecycleRow {
                    key,
                    enabled: false,
                    expires_at: None,
                    remind_mask: 0,
                    updated_at: 1,
                },
            );
        }
    });
    drop(store);
    // One more variable with a damaged row, written behind the server's back.
    stored_variables(&path, 1);
    damaged_rows(&path, 1);
    let store = reopen(&path);
    // Reopened, there is no verified copy: the rows that pass are disabled and written back
    // with the damaged one, one more than the data may hold.
    let before = counts(&store);
    let err = store.reset_access().unwrap_err();
    assert!(
        matches!(err, AccessError::ResetWouldDropSettings),
        "{err:?}"
    );
    assert_eq!(counts(&store), before);
}

// ---- a cell next to the key that is over its size limit ----

#[test]
fn an_oversized_cell_next_to_the_key_still_leaves_a_stored_variable_off() {
    use crate::access::oidc::bounded_rows_tests::plant;
    let long = "x".repeat(33);
    for set in [
        "mac = zeroblob(65)".to_owned(),
        format!("enabled = '{long}'"),
        format!("updated_at = '{long}'"),
        format!("expires_at = '{long}'"),
        format!("remind_mask = '{long}'"),
    ] {
        let (_dir, path) = file_with_switched_off("REAL");
        plant(
            &path,
            &["variable_lifecycle"],
            &format!("UPDATE variable_lifecycle SET {set} WHERE name = 'REAL';"),
        );
        let store = reopen(&path);
        let outcome = store.reset_access().unwrap();
        assert_eq!(outcome.lifecycle_removed_total, 0, "{set}");
        assert_eq!(
            outcome.lifecycle_disabled,
            ["variable:repository:web::REAL"],
            "{set}"
        );
        assert!(off(&store, "REAL"), "{set}");
    }
}

#[test]
fn an_oversized_key_cell_gives_no_key_and_the_row_is_removed() {
    use crate::access::oidc::bounded_rows_tests::plant;
    let (_dir, path) = file_with_switched_off("REAL");
    plant(
        &path,
        &["variable_lifecycle"],
        "UPDATE variable_lifecycle SET name = replace(hex(zeroblob(2000)), '0', 'a');",
    );
    let store = reopen(&path);
    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.lifecycle_removed_total, 1);
    assert!(outcome.lifecycle_disabled.is_empty());
}

// ---- a lookup that a damaged table or index could get wrong ----

fn damaged_file(e: &AccessError) -> bool {
    matches!(e, AccessError::Store(error) if error.is_damaged_file())
        && e.to_string().contains("its tables or indexes do not agree")
}

/// A variable that is stored but has no entry in its index: the index lookup does not find it,
/// a read by the repository does.
fn hide_from_the_index(path: &Path, name: &str) {
    let saved: (i64, String) = {
        let c = Connection::open(path).unwrap();
        c.query_row(
            "SELECT rootpage, sql FROM sqlite_schema WHERE name = 'variables_identity'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    let schema_edit = |text: &str| {
        let c = Connection::open(path).unwrap();
        c.execute_batch(&format!("PRAGMA writable_schema = ON; {text}"))
            .unwrap();
    };
    schema_edit("DELETE FROM sqlite_schema WHERE name = 'variables_identity';");
    sql(
        path,
        &format!(
            "INSERT INTO variables (scope, repository_id, environment_id, name, secured, \
             current_version, created_at, updated_at) \
             SELECT 2, (SELECT id FROM repositories WHERE slug = 'web'), NULL, '{name}', 0, 1, 1, 1;"
        ),
    );
    schema_edit(&format!(
        "INSERT INTO sqlite_schema (type, name, tbl_name, rootpage, sql) \
         VALUES ('index', 'variables_identity', 'variables', {}, '{}');",
        saved.0,
        saved.1.replace('\'', "''")
    ));
}

#[test]
fn an_index_that_hides_a_variable_refuses_the_reset_and_changes_nothing() {
    let (_dir, path) = file_with_switched_off("REAL");
    damage(&path, "REAL");
    damaged_rows(&path, 1);
    hide_from_the_index(&path, "P00001");
    let store = reopen(&path);
    // The lookup does say that there is no such variable ...
    assert!(!store.with_conn_raw(|c| {
        crate::variables::named_variable_exists(c, &t_web(), &var("P00001")).unwrap()
    }));
    assert_refused_unchanged(&store, "REAL", &path, damaged_file);
}

#[test]
fn a_variable_row_that_breaks_its_constraint_refuses_the_reset_and_changes_nothing() {
    use crate::access::oidc::bounded_rows_tests::plant;
    let (_dir, path) = file_with_switched_off("REAL");
    damage(&path, "REAL");
    damaged_rows(&path, 1);
    // Scope 2 with an environment.
    plant(
        &path,
        &["variables"],
        "INSERT INTO variables (scope, repository_id, environment_id, name, secured, \
         current_version, created_at, updated_at) \
         SELECT 2, (SELECT id FROM repositories WHERE slug = 'web'), 7, 'BROKEN', 0, 1, 1, 1;",
    );
    let store = reopen(&path);
    assert_refused_unchanged(&store, "REAL", &path, damaged_file);
}

#[test]
fn a_clean_database_passes_the_check_and_the_reset_goes_on() {
    let (_dir, path) = file_with_switched_off("REAL");
    damage(&path, "REAL");
    damaged_rows(&path, 1);
    let store = reopen(&path);
    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.lifecycle_removed_total, 1);
    assert!(off(&store, "REAL"));
}

// ---- a withheld name stays withheld at every scope that would serve it in its place ----

struct Masked {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

/// `API_KEY` stored globally, and at `scope` (2: `web`, 3: `web/prod`) switched off. Closed.
fn masked(scope: u8) -> Masked {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    add_ca(&store, 1, CaState::Active);
    let target = if scope == 3 {
        TargetName::Environment(repo("web"), envn("prod"))
    } else {
        t_web()
    };
    for (t, value) in [
        (TargetName::Global, "global-value"),
        (target.clone(), "narrow-value"),
    ] {
        store
            .put_variable_as(
                &Actor::Container,
                &t,
                &var("API_KEY"),
                Some(&val(value)),
                crate::SecuredChoice::Plain,
            )
            .unwrap();
    }
    store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &target,
            &var("API_KEY"),
            &LifecycleChange {
                enabled: Some(false),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    drop(store);
    Masked { _dir: dir, path }
}

/// What a runner of `web` (and `env`) is served for `API_KEY`. A reset deletes every identity,
/// so the runner is enrolled again first.
fn served(store: &Store, env: Option<&str>) -> Option<String> {
    served_as(store, env, 2)
}

/// As `served`, enrolling the runner with a certificate of this serial.
fn served_as(store: &Store, env: Option<&str>, serial: u8) -> Option<String> {
    if store.ca_records().unwrap().is_empty() {
        add_ca(store, 1, CaState::Active);
    }
    let cert = enroll(store, "reader", IdentityKind::Runner, serial, T0);
    for rule in [
        Rule::Global,
        repo_rule("web"),
        env_rule(Some("web"), Some("prod"), false),
    ] {
        store.add_rule(&n("reader"), &rule).unwrap();
    }
    let principal = store.authenticate(&cert, T0 + 1, peer()).unwrap();
    store
        .read_variable(&principal, &ctx("web", env), &var("API_KEY"), None, peer())
        .unwrap()
        .map(|v| v.value.expose_secret().to_owned())
}

#[test]
fn a_name_withheld_at_a_narrow_scope_stays_withheld_when_only_a_broader_one_is_stored() {
    // (scope of the row, what is removed behind the server's back, subject of the row)
    for (scope, remove, subject, env) in [
        (
            3,
            "DELETE FROM variables WHERE scope = 3;",
            "variable:environment:web:prod:API_KEY",
            Some("prod"),
        ),
        // The environment itself is gone too.
        (
            3,
            "DELETE FROM variables WHERE scope = 3; DELETE FROM environments;",
            "variable:environment:web:prod:API_KEY",
            Some("prod"),
        ),
        (
            2,
            "DELETE FROM variables WHERE scope = 2;",
            "variable:repository:web::API_KEY",
            None,
        ),
        // The repository itself is gone too.
        (
            2,
            "DELETE FROM variables WHERE scope = 2; DELETE FROM environments; \
             DELETE FROM repositories;",
            "variable:repository:web::API_KEY",
            None,
        ),
    ] {
        let m = masked(scope);
        sql(&m.path, remove);
        sql(
            &m.path,
            "UPDATE variable_lifecycle SET mac = zeroblob(32) WHERE name = 'API_KEY';",
        );
        let store = reopen(&m.path);
        let outcome = store.reset_access().unwrap();
        assert_eq!(outcome.lifecycle_removed_total, 0, "{remove}");
        assert_eq!(outcome.lifecycle_disabled, [subject], "{remove}");
        // The global value is not served in its place.
        assert_eq!(served(&store, env), None, "{remove}");
    }
}

#[test]
fn a_row_with_no_variable_at_any_scope_that_would_serve_the_name_is_removed() {
    let m = masked(3);
    sql(
        &m.path,
        "DELETE FROM variables WHERE name = 'API_KEY'; \
         UPDATE variable_lifecycle SET mac = zeroblob(32);",
    );
    let store = reopen(&m.path);
    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.lifecycle_removed_total, 1);
    assert!(outcome.lifecycle_disabled.is_empty());
}

#[test]
fn a_setting_kept_for_a_broader_variable_is_named_and_the_note_s_advice_removes_it() {
    use crate::ValueChange;
    use seraf_core::ValueFormat;
    let subject = "variable:environment:web:prod:API_KEY";
    let m = masked(3);
    // Only the global variable is stored; the row of the one at web/prod is damaged.
    sql(
        &m.path,
        "DELETE FROM variable_versions WHERE variable_id IN \
         (SELECT id FROM variables WHERE scope = 3); \
         DELETE FROM variables WHERE scope = 3; \
         UPDATE variable_lifecycle SET mac = zeroblob(32) WHERE name = 'API_KEY';",
    );
    let store = reopen(&m.path);
    let outcome = store.reset_access().unwrap();
    // Kept disabled, counted as disabled, and named under its own heading, once.
    assert_eq!(outcome.lifecycle_disabled, [subject]);
    assert_eq!(outcome.lifecycle_unstored, [subject]);
    assert_eq!(outcome.lifecycle_removed_total, 0);
    let note = "1 of them have no variable stored at that place and only keep a broader variable with the same name from being served there: to remove such a setting, create the variable there and delete it again";
    assert!(
        outcome.parts().iter().any(|p| p == note),
        "{:?}",
        outcome.parts()
    );
    let lines = outcome.name_lines();
    assert_eq!(
        lines,
        [
            "disabled settings without a variable of their own:\n".to_owned(),
            format!("  {subject}\n")
        ]
    );
    // A runner of web/prod gets nothing, and not the global value.
    assert_eq!(served(&store, Some("prod")), None);
    // The advice: create the variable there, then delete it again.
    let target = TargetName::Environment(repo("web"), envn("prod"));
    store
        .put_variable_change_as(
            &Actor::Container,
            &target,
            &var("API_KEY"),
            ValueChange::New {
                value: &val("new-value"),
                format: ValueFormat::Text,
                file_name: None,
            },
            crate::SecuredChoice::Plain,
            None,
        )
        .unwrap();
    assert!(
        store
            .delete_variable_as(&Actor::Container, &target, &var("API_KEY"))
            .unwrap()
    );
    // The row is gone, and the runner gets the global value.
    assert_eq!(
        store.with_conn_raw(|c| c
            .query_row(
                "SELECT count(*) FROM variable_lifecycle WHERE name = 'API_KEY'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap()),
        0
    );
    assert_eq!(
        served_as(&store, Some("prod"), 3).as_deref(),
        Some("global-value")
    );
}

// ---- a refusal after an earlier reset, and with a copy held in memory ----

#[test]
fn a_refused_reset_keeps_the_names_of_the_one_before_and_the_copy_in_memory() {
    let (_dir, path) = file_with_switched_off("REAL");
    damage(&path, "REAL");
    let store = reopen(&path);
    store.reset_access().unwrap();
    let names = store.reset_names_page(0, 1 << 20).0;
    assert!(names.contains("REAL"), "{names}");
    // Too many settings to keep, planted through the connection the server holds.
    let count = u32::try_from(MAX_RESET_UNREADABLE).unwrap() + 1;
    store.with_conn_raw(|c| {
        c.execute_batch(&stored_variables_sql(count)).unwrap();
        c.execute_batch(&damaged_rows_sql(count)).unwrap();
    });
    assert!(store.last_verified().is_some() || store.ready().is_ok());
    let before = (counts(&store), contents(&store));
    let generation = store.memory_generation();
    let err = store.reset_access().unwrap_err();
    assert!(too_many(&err), "{err:?}");
    assert_eq!((counts(&store), contents(&store)), before);
    assert_eq!(store.memory_generation(), generation);
    assert!(store.last_verified().is_some() || store.ready().is_ok());
    assert!(foreign_keys(&store));
    assert_eq!(store.reset_names_page(0, 1 << 20).0, names);
}
