//! Restoring a backup with job-token rows: what the evidence (`restored_set_mac`) proves, and
//! that rows put in from somewhere else after the restore are never accepted.

#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use tempfile::TempDir;

use super::proof::{OidcProof, OidcRowState};
use super::testing::{self as t, id};
use crate::access::integrity::Table;
use crate::access::ops::OidcRemoval;
use crate::access::{AccessError, AccessStatus, IntegrityReport};
use crate::db::{MIGRATIONS, migrate_with};
use crate::kdf::KdfParams;
use crate::passphrase::Passphrase;
use crate::recovery::RecoveryKey;
use crate::store::Store;

const PASS: &str = "correct horse battery staple";
const ISSUER: u8 = 0x21;
const JOB: u8 = 0x31;
const KEPT: u8 = 0x41;
const REMOVED: u8 = 0x42;

fn open(path: &Path, passphrase: &str) -> Store {
    let store = Store::open(path).unwrap();
    store
        .unseal(&Passphrase::from_bytes(passphrase.as_bytes()).unwrap())
        .unwrap();
    store
}

fn initialize(store: &Store) {
    store
        .initialize(
            &Passphrase::from_bytes(PASS.as_bytes()).unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
}

/// A connection in the mode every database of serafd is in: the store notes the write-ahead log
/// of the file it was given (ADR 0029).
fn wal_connection(path: &Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    let _: String = conn
        .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
        .unwrap();
    conn
}

fn private_dir() -> TempDir {
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let dir = tempfile::tempdir_in(base).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn restore(backup: &Path, db: &Path) {
    crate::restore::restore(&mut std::fs::File::open(backup).unwrap(), db).unwrap();
}

/// Two backups of one server: `old` has the policies for `main` and for `dev`; the policy for
/// `dev` was removed before `new` was made.
struct Backups {
    dir: TempDir,
    old: PathBuf,
    new: PathBuf,
}

fn backups() -> Backups {
    let dir = private_dir();
    let store = Store::open(&dir.path().join("live.db")).unwrap();
    initialize(&store);
    store.plant(|d| {
        d.identities.insert(id(JOB), t::job_row(JOB, "ci-job"));
        d.issuers.insert(id(ISSUER), t::issuer(ISSUER));
        d.repositories
            .insert((id(ISSUER), "74".to_owned()), t::mapping(id(ISSUER), "74"));
        for (policy, git_ref) in [(KEPT, "refs/heads/main"), (REMOVED, "refs/heads/dev")] {
            let row = t::policy(policy, id(ISSUER), "74", id(JOB), git_ref);
            d.trust.insert(id(policy), row);
        }
    });
    let take = |to: &str| {
        let out = dir.path().join(to);
        std::fs::create_dir(&out).unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
        store.backup_into(&out, false).unwrap().0
    };
    // Another table differs between the two backups: an identity with no token and no
    // certificate, revoked since. Only its own row changes.
    let idle = seraf_core::IdentityName::new("idle").unwrap();
    store
        .create_identity(&idle, seraf_core::IdentityKind::Runner)
        .unwrap();
    let old = take("old");
    store.revoke_identity(&idle).unwrap();
    store.plant(|d| {
        d.trust.remove(&id(REMOVED));
    });
    let new = take("new");
    drop(store);
    Backups { dir, old, new }
}

fn count(report: &IntegrityReport, table: Table) -> usize {
    report.oidc_rows.iter().filter(|r| r.table == table).count()
}

fn accept(store: &Store, report: &IntegrityReport) -> Result<u64, AccessError> {
    store.accept_access(report.generation.unwrap(), &report.fingerprint())
}

/// Nothing proves the rows: `accept` refuses them, removing all of them is possible, and then
/// the rest can be accepted.
fn assert_never_accepted(db: &Path) {
    let store = open(db, PASS);
    let report = store.verify_access().unwrap();
    assert!(report.restored && !report.is_ok());
    assert_eq!(report.oidc_proof, OidcProof::Unproven);
    assert!(
        report
            .oidc_rows
            .iter()
            .all(|r| r.state != OidcRowState::Current)
    );
    let refused = accept(&store, &report);
    assert!(
        matches!(refused, Err(AccessError::OidcRowsChanged)),
        "{refused:?}"
    );

    let what = OidcRemoval::AllInDoubt;
    let plan = store.plan_oidc_removal(&what).unwrap();
    store.remove_oidc_rows(&what, &plan).unwrap();
    let report = store.verify_access().unwrap();
    assert_eq!(report.oidc_rows.len(), 0);
    assert!(!report.is_ok(), "the restored data still needs its review");
    accept(&store, &report).unwrap();
    let after = store.verify_access().unwrap();
    assert!(after.is_ok() && !after.restored);
    assert!(
        store
            .list_identities()
            .unwrap()
            .iter()
            .any(|i| i.name.as_str() == "ci-job")
    );
}

#[test]
fn an_older_backup_brings_removed_policies_back_and_the_report_lists_them() {
    let b = backups();
    let db = b.dir.path().join("restored.db");
    restore(&b.old, &db);
    let store = open(&db, PASS);
    let report = store.verify_access().unwrap();
    // The check doesn't pass by itself, and the report names every policy of the backup.
    assert!(report.restored && !report.is_ok());
    assert_eq!(report.oidc_proof, OidcProof::Restored);
    assert!(report.oidc_proof.text().contains("rules removed since"));
    assert_eq!(count(&report, Table::OidcTrust), 2);
    let dev = report
        .oidc_rows
        .iter()
        .find(|r| r.detail.contains("refs/heads/dev"))
        .unwrap();

    // The policy that was removed since can be removed again before the rest is accepted.
    let what = OidcRemoval::Rows(vec![dev.safe_id.parse().unwrap()]);
    let plan = store.plan_oidc_removal(&what).unwrap();
    store.remove_oidc_rows(&what, &plan).unwrap();
    let report = store.verify_access().unwrap();
    assert!(
        report.restored && !report.is_ok(),
        "a removal is not the review of the restored data"
    );
    assert_eq!(count(&report, Table::OidcTrust), 1);
    accept(&store, &report).unwrap();
    drop(store);
    let after = open(&db, PASS).verify_access().unwrap();
    assert!(after.is_ok() && !after.restored);
    assert_eq!(count(&after, Table::OidcTrust), 1);
}

#[test]
fn a_single_old_row_put_back_after_a_restore_is_never_accepted() {
    let b = backups();
    let db = b.dir.path().join("restored.db");
    restore(&b.new, &db);
    edit_with_old(
        &b,
        &db,
        "INSERT INTO oidc_trust SELECT * FROM old.oidc_trust WHERE ref_value = 'refs/heads/dev'",
    );
    assert_never_accepted(&db);
}

#[test]
fn only_the_oidc_tables_swapped_for_older_ones_are_never_accepted() {
    let b = backups();
    let db = b.dir.path().join("restored.db");
    restore(&b.new, &db);
    edit_with_old(
        &b,
        &db,
        "DELETE FROM oidc_trust; DELETE FROM oidc_repositories; DELETE FROM oidc_issuers; \
         INSERT INTO oidc_issuers SELECT * FROM old.oidc_issuers; \
         INSERT INTO oidc_repositories SELECT * FROM old.oidc_repositories; \
         INSERT INTO oidc_trust SELECT * FROM old.oidc_trust",
    );
    assert_never_accepted(&db);
}

/// The evidence of the older backup, copied along with its tables, must not help either: it
/// covers the generation and every other row too.
#[test]
fn the_evidence_of_an_older_backup_does_not_prove_its_tables() {
    let b = backups();
    let db = b.dir.path().join("restored.db");
    restore(&b.new, &db);
    edit_with_old(
        &b,
        &db,
        "DELETE FROM oidc_trust; INSERT INTO oidc_trust SELECT * FROM old.oidc_trust; \
         UPDATE access_integrity SET restored_set_mac = \
         (SELECT set_mac FROM old.access_integrity)",
    );
    assert_never_accepted(&db);
}

/// The old OIDC tables with everything that goes with them: the old generation, the old
/// evidence and the old MAC columns of tables 1 to 7, while the content of another table (the
/// identity that was revoked since) is current. Without the rule that the stored set and the
/// evidence hold only if tables 1 to 7 pass their own MAC, the old rows would be taken as current.
#[test]
fn the_old_mac_columns_of_the_other_tables_with_the_old_evidence_prove_nothing() {
    let b = backups();
    let db = b.dir.path().join("restored.db");
    restore(&b.new, &db);
    edit_with_old(
        &b,
        &db,
        "DELETE FROM oidc_trust; DELETE FROM oidc_repositories; DELETE FROM oidc_issuers; \
         INSERT INTO oidc_issuers SELECT * FROM old.oidc_issuers; \
         INSERT INTO oidc_repositories SELECT * FROM old.oidc_repositories; \
         INSERT INTO oidc_trust SELECT * FROM old.oidc_trust; \
         UPDATE access_integrity SET generation = (SELECT generation FROM old.access_integrity), \
         restored_set_mac = (SELECT set_mac FROM old.access_integrity); \
         UPDATE identities SET mac = (SELECT o.mac FROM old.identities o WHERE o.id = identities.id) \
         WHERE id IN (SELECT id FROM old.identities)",
    );
    assert_never_accepted(&db);
}

fn edit_with_old(b: &Backups, db: &Path, sql: &str) {
    let conn = Connection::open(db).unwrap();
    conn.execute("ATTACH ?1 AS old", [b.old.to_str().unwrap()])
        .unwrap();
    conn.execute_batch(sql).unwrap();
}

/// Access data in a store on an older schema: the current write path needs the columns and
/// tables of the current schema, so the rows are written with valid MACs by hand: an identity,
/// a rule and a protected environment, and the integrity row for generation 1.
fn seed_access_data(store: &Store) {
    use crate::access::integrity::{AccessKey, set_mac};
    use crate::access::snapshot::{AccessData, IdentityRow, ProtectedRow, RuleRow, write_diff};
    use crate::access::{IdentityStatus, Pattern, Rule};
    store
        .with_unsealed(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            let machine = id(0x51);
            let mut data = AccessData::default();
            data.identities.insert(
                machine,
                IdentityRow {
                    id: machine,
                    kind: seraf_core::IdentityKind::Runner,
                    name: seraf_core::IdentityName::new("old-runner").unwrap(),
                    status: IdentityStatus::Pending,
                    expires_at: None,
                    created_at: 1_700_000_000,
                    enrolled_at: None,
                },
            );
            let rule = Rule::Repository(Pattern::Exact(
                seraf_core::RepositorySlug::new("web").unwrap(),
            ));
            data.rules.insert(
                crate::access::snapshot::rule_key(machine, &rule),
                RuleRow {
                    identity_id: machine,
                    rule,
                    created_at: 1_700_000_001,
                },
            );
            data.protected.insert(
                ("web".to_owned(), "prod".to_owned()),
                ProtectedRow {
                    repository: "web".to_owned(),
                    environment: "prod".to_owned(),
                    created_at: 1_700_000_002,
                },
            );
            let tx = conn.transaction()?;
            write_diff(&tx, &AccessData::default(), &data, &key)?;
            let set = set_mac(&key, 1, &data.macs(&key)?)?;
            tx.execute(
                "INSERT INTO access_integrity (id, generation, set_mac, updated_at) \
                 VALUES (1, 1, ?1, 1700000003)",
                [set.as_slice()],
            )?;
            tx.commit()?;
            Ok(())
        })
        .unwrap();
}

/// Every schema a release has written (0.1.0 to 0.4.0 wrote 4 to 7), and 3 and 8: none has the
/// evidence column. Each has access data (schemas 3, 4 and 7 from the fixtures; 5, 6 and 8
/// written with valid MACs by `seed_access_data`). The restore works, says that a review is
/// needed, and after `accept` the check passes and the data is still there.
#[test]
fn a_restore_from_every_schema_without_the_evidence_column_works() {
    let fixtures = [
        (3, include_str!("../../../tests/fixtures/v3.sql")),
        (4, include_str!("../../../tests/fixtures/v4.sql")),
        (5, ""),
        (6, ""),
        (7, include_str!("../../../tests/fixtures/v7.sql")),
        (8, ""),
    ];
    for (version, sql) in fixtures {
        let dir = private_dir();
        let source = dir.path().join("source.db");
        let passphrase = if sql.is_empty() {
            let mut conn = wal_connection(&source);
            migrate_with(&mut conn, &MIGRATIONS[..version]).unwrap();
            let store = Store::from_connection(conn).unwrap();
            initialize(&store);
            seed_access_data(&store);
            PASS.to_owned()
        } else {
            let conn = Connection::open(&source).unwrap();
            conn.execute_batch(sql).unwrap();
            if version == 4 {
                "correct horse battery staple".to_owned() // gitleaks:allow
            } else {
                format!("seraf fixture passphrase v{version}")
            }
        };
        // A fixture without access data gets some, on its own schema.
        let without: bool = Connection::open(&source)
            .unwrap()
            .query_row(
                "SELECT NOT EXISTS (SELECT 1 FROM access_integrity)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        if without {
            let store = Store::from_connection(wal_connection(&source)).unwrap();
            store
                .unseal(&Passphrase::from_bytes(passphrase.as_bytes()).unwrap())
                .unwrap();
            seed_access_data(&store);
        }
        let has_mac: bool = Connection::open(&source)
            .unwrap()
            .query_row("SELECT EXISTS (SELECT 1 FROM access_integrity)", [], |r| {
                r.get(0)
            })
            .unwrap();

        let db = dir.path().join("restored.db");
        restore(&source, &db);
        let store = open(&db, &passphrase);
        let report = store.verify_access().unwrap();
        assert_eq!(report.oidc_proof, OidcProof::NoRows, "v{version}");
        assert!(has_mac, "v{version} has access data");
        assert_eq!(report.restored, has_mac, "v{version}");
        if has_mac {
            assert!(
                matches!(store.access_status(), AccessStatus::Failed(_)),
                "v{version}"
            );
            accept(&store, &report).unwrap();
        }
        assert!(store.verify_access().unwrap().is_ok(), "v{version}");
        if sql.is_empty() || without {
            let names: Vec<String> = store
                .list_identities()
                .unwrap()
                .iter()
                .map(|i| i.name.as_str().to_owned())
                .collect();
            assert!(names.contains(&"old-runner".to_owned()), "v{version}");
            assert_eq!(store.list_rules(None).unwrap().len(), 1, "v{version}");
            assert_eq!(
                store.list_protected_environments().unwrap().len(),
                1,
                "v{version}"
            );
        }
    }
}
