//! A crash at each step of the saved refusal (ADR 0029): the process aborts at the step, and
//! the next start must refuse the access data unless nothing had been written yet. Test
//! builds only: the faults come from `Store::set_refusal_fault`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::fmt::Write as _;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};

use common::{edit, new_db, params, pass, recovery, reopen};
use seraf_core::{IdentityKind, IdentityName};
use seraf_store::{
    AccessStatus, CaKey, CaRecord, CaState, IntegrityReport, NewCertificate, OidcProof,
    OidcRowState, RefusalFault, RefusalKind, Store,
};

const T0: i64 = 1_800_000_000;

fn iname(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

fn refusal_file(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push("-access-refused");
    PathBuf::from(name)
}

fn file_in(db: &Path) -> bool {
    std::fs::symlink_metadata(refusal_file(db)).is_ok()
}

/// A database at an older generation (a CA and `r1`), and the same database with `r1`
/// revoked, which is the current data. Returns the path of the database, of its older copy,
/// the older generation and the current one.
/// [`two_generations`], with job-token rows in both copies if `rows` is set.
fn two_generations_with(rows: bool) -> (tempfile::TempDir, PathBuf, PathBuf, u64, u64) {
    let (dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store.initialize(&pass(), &recovery(), params()).unwrap();
    store
        .put_ca(
            &CaRecord {
                ca_id: 1,
                state: CaState::Active,
                cert_der: vec![0x30, 0x03, 1],
                created_at: T0,
            },
            &CaKey::new(vec![0xa1; 64]),
        )
        .unwrap();
    store
        .create_identity(&iname("r1"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &iname("r1"),
            [1; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
        .complete_enrollment(
            [1; 10],
            &NewCertificate {
                serial: [1; 16],
                ca_id: 1,
                issued_at: T0,
                not_after: T0 + 86_400,
            },
            T0,
            "127.0.0.1:4000".parse().unwrap(),
        )
        .unwrap();
    if rows {
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
    }
    let AccessStatus::Verified { generation: old } = store.access_status() else {
        panic!("not verified");
    };
    drop(store);
    // Move the write-ahead log into the file, then keep a copy of it.
    edit(&path, "PRAGMA wal_checkpoint(TRUNCATE)");
    let older = dir.path().join("older.db");
    std::fs::copy(&path, &older).unwrap();
    let store = reopen(&path);
    store.revoke_identity(&iname("r1")).unwrap();
    let AccessStatus::Verified { generation } = store.access_status() else {
        panic!("not verified");
    };
    drop(store);
    (dir, path, older, old, generation)
}

/// The SQL that puts the access tables of the older copy back, through another connection,
/// as someone with write access to the volume could.
fn swap_sql(older: &Path) -> String {
    let mut sql = format!(
        "PRAGMA foreign_keys = OFF; ATTACH '{}' AS older; ",
        older.display()
    );
    for table in [
        "enrollment_tokens",
        "certificates",
        "access_rules",
        "protected_environments",
        "identities",
        "variable_lifecycle",
        "certificate_authorities",
        "access_integrity",
    ] {
        let _ = write!(
            sql,
            "DELETE FROM main.{table}; INSERT INTO main.{table} SELECT * FROM older.{table}; "
        );
    }
    sql.push_str("PRAGMA foreign_keys = ON; DETACH older;");
    sql
}

/// The child: opens the database, swaps the older copy in, and aborts at `step`.
#[test]
#[ignore = "started by the crash tests below"]
fn refusal_abort_child() {
    let Some(path) = std::env::var_os("SERAF_REFUSAL_CHILD_DB") else {
        return;
    };
    let path = PathBuf::from(path);
    let older = PathBuf::from(std::env::var_os("SERAF_REFUSAL_CHILD_OLDER").unwrap());
    let step = std::env::var("SERAF_REFUSAL_CHILD_STEP").unwrap();
    let store = reopen(&path);
    store.execute_batch_for_tests(&swap_sql(&older)).unwrap();
    let save_fault = match step.as_str() {
        "before-create" => Some(RefusalFault::BeforeCreate),
        "after-create" => Some(RefusalFault::AfterCreate),
        "after-write" => Some(RefusalFault::AfterWrite),
        _ => None,
    };
    if let Some(fault) = save_fault {
        store.set_refusal_fault(Some(fault), true);
        // The next change notices, and the save aborts.
        let _ = store.create_identity(&iname("late"), IdentityKind::Runner);
        unreachable!("the fault aborts the process");
    }
    // The server notices, saves the finding, and then accept or reset aborts after its commit.
    let report = store.verify_access().unwrap();
    assert!(!report.is_ok());
    match step.as_str() {
        "accept-entry" => {
            // With job-token rows: the file names the data about to be accepted, and the
            // process dies before the commit.
            store.set_refusal_fault(Some(RefusalFault::BeforeAcceptCommit), true);
            let _ = store.accept_access(report.generation.unwrap(), &report.fingerprint());
        }
        "after-accept" => {
            store.set_refusal_fault(Some(RefusalFault::AfterAcceptCommit), true);
            let _ = store.accept_access(report.generation.unwrap(), &report.fingerprint());
        }
        "after-reset" => {
            store.set_refusal_fault(Some(RefusalFault::AfterResetCommit), true);
            let _ = store.reset_access();
        }
        other => panic!("unknown step {other}"),
    }
    unreachable!("the fault aborts the process");
}

fn crash_at(step: &str) -> (tempfile::TempDir, PathBuf, u64, u64) {
    crash_at_with(step, false)
}

fn crash_at_with(step: &str, rows: bool) -> (tempfile::TempDir, PathBuf, u64, u64) {
    let (dir, path, older, old, verified) = two_generations_with(rows);
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "refusal_abort_child", "--nocapture"])
        .env("SERAF_REFUSAL_CHILD_DB", &path)
        .env("SERAF_REFUSAL_CHILD_OLDER", &older)
        .env("SERAF_REFUSAL_CHILD_STEP", step)
        .status()
        .unwrap();
    assert_eq!(
        status.signal(),
        Some(6),
        "the child must have aborted at {step}: {status:?}"
    );
    (dir, path, old, verified)
}

fn refused(store: &Store) -> IntegrityReport {
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!(
            "the access data must be refused: {:?}",
            store.access_status()
        );
    };
    report
}

#[test]
fn a_crash_before_the_file_is_created_loses_the_finding() {
    let (_dir, path, old, _) = crash_at("before-create");
    assert!(!file_in(&path));
    // The documented limit: milliseconds of window. The older copy verifies on its own.
    let store = reopen(&path);
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified { generation: old }
    );
}

#[test]
fn a_crash_after_the_file_is_created_leaves_an_empty_file_that_refuses() {
    let (_dir, path, old, _) = crash_at("after-create");
    assert_eq!(std::fs::metadata(refusal_file(&path)).unwrap().len(), 0);
    let store = reopen(&path);
    let report = refused(&store);
    assert_eq!(report.generation, Some(old));
    assert!(matches!(
        report.refusal.unwrap().kind,
        RefusalKind::Unusable { .. }
    ));
    // The operator can still go on: the data is the older copy, and accept takes it.
    let verify = store.verify_access().unwrap();
    assert!(
        verify
            .advice()
            .contains("there is nothing to compare the data with")
    );
}

#[test]
fn a_crash_after_the_file_is_written_refuses_with_the_facts() {
    let (_dir, path, old, verified) = crash_at("after-write");
    let store = reopen(&path);
    let report = refused(&store);
    assert_eq!(report.generation, Some(old));
    let RefusalKind::Finding {
        verified_generation,
        ..
    } = report.refusal.unwrap().kind
    else {
        panic!("expected a finding");
    };
    assert_eq!(verified_generation, verified);
}

#[test]
fn a_crash_after_accepts_commit_refuses_once_more_and_accept_works_again() {
    let (_dir, path, _old, verified) = crash_at("after-accept");
    assert!(file_in(&path), "the delete had not happened");
    let store = reopen(&path);
    let report = store.verify_access().unwrap();
    assert!(report.refused && !report.is_ok());
    // The accepted data is above the generation verified last.
    assert!(report.generation.unwrap() > verified);
    assert!(
        report.advice().starts_with(
            "the data has a higher generation than the data this server verified last"
        ),
        "{}",
        report.advice()
    );
    let generation = store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    assert!(generation > report.generation.unwrap());
    assert!(!file_in(&path));
    assert_eq!(store.access_status(), AccessStatus::Verified { generation });
}

#[test]
fn a_crash_after_resets_commit_refuses_once_more_and_either_command_works_again() {
    let (_dir, path, _old, verified) = crash_at("after-reset");
    assert!(file_in(&path));
    let store = reopen(&path);
    let report = store.verify_access().unwrap();
    assert!(report.refused && !report.is_ok());
    assert!(report.generation.unwrap() > verified);
    // A second reset ends it.
    let outcome = store.reset_access().unwrap();
    assert!(outcome.generation > report.generation.unwrap());
    assert!(!file_in(&path));
    assert!(matches!(
        store.access_status(),
        AccessStatus::Verified { .. }
    ));
    // And the runner API opens again.
    assert!(
        store
            .create_identity(&iname("after"), IdentityKind::Runner)
            .is_ok()
    );
}

#[test]
fn a_kill_before_accepts_commit_keeps_the_job_token_rows_for_a_second_accept() {
    let (_dir, path, old, _) = crash_at_with("accept-entry", true);
    // The file names the data that was about to be accepted, besides the finding.
    let text = std::fs::read_to_string(refusal_file(&path)).unwrap();
    assert!(text.starts_with("seraf-access-refused 2\n"), "{text}");
    let store = reopen(&path);
    let report = store.verify_access().unwrap();
    assert!(report.refused && !report.is_ok());
    assert_eq!(report.generation, Some(old));
    // The stored data is the older copy, which the file names: its rows are proven.
    assert_eq!(report.oidc_proof, OidcProof::StoredSet);
    assert_eq!(report.oidc_rows.len(), 3);
    assert!(
        report
            .oidc_rows
            .iter()
            .all(|r| r.state == OidcRowState::Current)
    );
    let generation = store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    assert!(!file_in(&path));
    assert_eq!(store.access_status(), AccessStatus::Verified { generation });
    assert_eq!(store.verify_access().unwrap().oidc_rows.len(), 3);
}
