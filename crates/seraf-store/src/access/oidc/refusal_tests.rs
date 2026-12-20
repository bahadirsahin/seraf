//! Job-token rows and the saved refusal (ADR 0029, ADR 0027): with a refusal present, the stored
//! set proves rows only if it is exactly the data the refusal records, restore evidence never
//! counts, and a removal keeps the refusal and writes nothing into a replaced file.

#![allow(clippy::unwrap_used, clippy::too_many_lines, clippy::assert_is_empty)]

use seraf_core::{IdentityKind, IdentityName};

use super::proof::{OidcProof, OidcRowState};
use super::removal_tests::state_sql;
use super::testing::{self as t, id};
use super::tests::{
    ISSUER, JOB, World, add_other_data, integrity_row, is_failed, live, open, plan, report, world,
};
use crate::access::integrity::Table;
use crate::access::ops::OidcRemoval;
use crate::access::refusal::{self, NoteKind};
use crate::access::{AccessError, AccessStatus, IntegrityReport};
use crate::error::StoreError;
use crate::store::Store;

/// A policy that exists in the older copy only.
pub(super) const GONE: u8 = 0x78;

/// A running server that has noticed a complete older copy: the older copy had one policy more.
pub(super) struct Noticed {
    pub(super) w: World,
    /// The data the server verified last, as SQL.
    pub(super) newer: String,
}

pub(super) fn noticed() -> Noticed {
    let w = world();
    add_other_data(&w.store);
    w.store.plant(|d| {
        let p = t::policy(GONE, id(ISSUER), "74", id(JOB), "refs/heads/gone");
        d.trust.insert(id(GONE), p);
    });
    let older = state_sql(&w.store);
    w.store.plant(|d| {
        d.trust.remove(&id(GONE));
    });
    let newer = state_sql(&w.store);
    // The older copy is written back behind the server's back, and the next change notices.
    live(&w, &older);
    let probe = IdentityName::new("probe").unwrap();
    assert!(matches!(
        w.store.create_identity(&probe, IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(refusal::path_for(&w.path).exists());
    Noticed { w, newer }
}

/// Stops the server and starts it again on the same files.
pub(super) fn restart(w: World) -> World {
    drop(w.store);
    let store = open(&w.path);
    World { store, ..w }
}

pub(super) fn proof_of(report: &IntegrityReport) -> (OidcProof, Vec<OidcRowState>) {
    (
        report.oidc_proof,
        report.oidc_rows.iter().map(|r| r.state).collect(),
    )
}

pub(super) fn accept(store: &Store) -> Result<u64, AccessError> {
    let r = report(store);
    store.accept_access(r.generation.unwrap(), &r.fingerprint())
}

fn status_proof(store: &Store) -> OidcProof {
    match store.access_status() {
        AccessStatus::Failed(r) => r.oidc_proof,
        other => panic!("expected a failed check: {other:?}"),
    }
}

pub(super) fn id_of_gone(store: &Store) -> super::proof::OidcRowId {
    report(store)
        .oidc_rows
        .iter()
        .find(|r| r.table == Table::OidcTrust && *r.key == id(GONE).to_string())
        .unwrap()
        .safe_id
        .parse()
        .unwrap()
}

#[test]
fn the_rows_of_an_older_copy_are_unproven_after_a_restart_although_its_set_verifies() {
    let n = noticed();
    let w = restart(n.w);
    assert!(is_failed(&w.store));
    let r = report(&w.store);
    // The older copy verifies on its own ...
    assert!(r.set_mac_ok && r.failed_rows.is_empty());
    // ... but it is not the data the refusal records, so it proves nothing.
    assert_eq!(r.oidc_proof, OidcProof::Unproven);
    assert!(r.oidc_rows.iter().all(|x| x.state == OidcRowState::InDoubt));
    assert_eq!(r.oidc_rows.len(), 4);
    assert_eq!(status_proof(&w.store), OidcProof::Unproven);
    assert!(matches!(
        accept(&w.store),
        Err(AccessError::OidcRowsChanged)
    ));
    assert!(is_failed(&w.store));
}

#[test]
fn the_rows_of_the_data_the_refusal_records_are_proven() {
    let n = noticed();
    // The right data is back.
    live(&n.w, &n.newer);
    let w = restart(n.w);
    let r = report(&w.store);
    assert!(r.set_mac_ok && r.failed_rows.is_empty());
    assert_eq!(
        proof_of(&r),
        (OidcProof::StoredSet, vec![OidcRowState::Current; 3])
    );
    assert_eq!(status_proof(&w.store), OidcProof::StoredSet);
    // Still refused: one accept ends it, and keeps the rows.
    assert!(is_failed(&w.store));
    assert!(refusal::path_for(&w.path).exists());
    assert!(accept(&w.store).is_ok());
    assert!(!is_failed(&w.store));
    assert!(!refusal::path_for(&w.path).exists());
    assert_eq!(report(&w.store).oidc_rows.len(), 3);
}

#[test]
fn an_unusable_file_proves_nothing_even_for_the_data_it_would_have_recorded() {
    let n = noticed();
    live(&n.w, &n.newer);
    std::fs::write(refusal::path_for(&n.w.path), b"damaged").unwrap();
    let w = restart(n.w);
    let r = report(&w.store);
    assert!(r.set_mac_ok && r.failed_rows.is_empty());
    assert_eq!(
        proof_of(&r),
        (OidcProof::Unproven, vec![OidcRowState::InDoubt; 3])
    );
    assert_eq!(status_proof(&w.store), OidcProof::Unproven);
    assert!(matches!(
        accept(&w.store),
        Err(AccessError::OidcRowsChanged)
    ));
}

#[test]
fn restore_evidence_does_not_count_while_a_refusal_is_present() {
    let n = noticed();
    // A backup taken while sealed, as stored, restored into a new place, with the refusal file
    // of the server that noticed (the same master key) beside it.
    n.w.store.seal();
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let out = tempfile::tempdir_in(base).unwrap();
    std::fs::set_permissions(
        out.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    // The restore turns the stored set into evidence that the data is one whole state.
    let (file, _) = n.w.store.backup_into(out.path(), false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("restored.db");
    crate::restore::restore(&mut std::fs::File::open(file).unwrap(), &path).unwrap();
    let without_file = open(&path);
    let r = report(&without_file);
    // Without a refusal the evidence proves the rows, as before.
    assert!(r.restored);
    assert_eq!(r.oidc_proof, OidcProof::Restored);
    drop(without_file);
    std::fs::copy(refusal::path_for(&n.w.path), refusal::path_for(&path)).unwrap();
    let store = open(&path);
    let r = report(&store);
    assert!(r.restored && is_failed(&store));
    assert_eq!(
        proof_of(&r),
        (OidcProof::Unproven, vec![OidcRowState::InDoubt; 4])
    );
    assert_eq!(status_proof(&store), OidcProof::Unproven);
    assert!(matches!(accept(&store), Err(AccessError::OidcRowsChanged)));
}

#[test]
fn a_removal_keeps_the_saved_refusal_and_signs_nothing() {
    let n = noticed();
    let w = n.w;
    let file = refusal::path_for(&w.path);
    let bytes = std::fs::read(&file).unwrap();
    let before = w.store.failed_note().unwrap();
    let integrity = integrity_row(&w.store);
    let audit_before = w.store.audit_events(1000).unwrap().len();
    // The row that only the older copy has is the one to remove.
    let what = OidcRemoval::Rows(vec![id_of_gone(&w.store)]);
    let p = plan(&w.store, &what);
    w.store.remove_oidc_rows(&what, &p).unwrap();
    assert!(is_failed(&w.store));
    // The same note, the same file, the same set MAC and generation.
    let after = w.store.failed_note().unwrap();
    assert!(matches!(after.kind, NoteKind::Saved { .. }));
    assert_eq!(after.path, before.path);
    assert_eq!(
        after.finding().map(|f| (f.generation, f.set_mac)),
        before.finding().map(|f| (f.generation, f.set_mac))
    );
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    let (g0, s0, _) = integrity;
    let (g1, s1, _) = integrity_row(&w.store);
    assert_eq!((g0, s0), (g1, s1));
    // Only the removal's own audit entry is new.
    let events = w.store.audit_events(1000).unwrap();
    assert_eq!(events.len(), audit_before + 1);
    assert!(
        events
            .iter()
            .filter(|e| e.action == "access.refused")
            .count()
            <= 1
    );
    // And a restart still refuses.
    let w = restart(w);
    assert!(is_failed(&w.store));
    assert!(w.store.failed_note().unwrap().finding().is_some());
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}

#[test]
fn a_removal_into_a_replaced_database_file_is_refused_without_a_write() {
    let n = noticed();
    let w = n.w;
    let what = OidcRemoval::Rows(vec![id_of_gone(&w.store)]);
    let p = plan(&w.store, &what);
    let state_before = state_sql(&w.store);
    let audit_before = w.store.audit_events(1000).unwrap().len();
    let file = refusal::path_for(&w.path);
    let bytes = std::fs::read(&file).unwrap();
    // The file at the path is another file now: what the server writes would not reach it.
    let copy = w.dir.path().join("copy.db");
    std::fs::copy(&w.path, &copy).unwrap();
    std::fs::rename(&copy, &w.path).unwrap();
    let result = w.store.remove_oidc_rows(&what, &p);
    assert!(
        matches!(result, Err(AccessError::Store(StoreError::File(_)))),
        "{result:?}"
    );
    // Nothing was written into the file the server has open, and the note and file are as they were.
    assert_eq!(state_sql(&w.store), state_before);
    assert_eq!(w.store.audit_events(1000).unwrap().len(), audit_before);
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert!(w.store.failed_note().unwrap().finding().is_some());
    assert!(is_failed(&w.store));
}

#[test]
fn accept_and_reset_with_job_token_rows_after_a_restart_with_the_file() {
    // The older copy: accept refuses its rows, reset removes them. The CAs are in the file, so
    // they stay.
    let n = noticed();
    let w = restart(n.w);
    assert!(matches!(
        accept(&w.store),
        Err(AccessError::OidcRowsChanged)
    ));
    assert!(refusal::path_for(&w.path).exists());
    let out = w.store.reset_access().unwrap();
    assert!(out.dropped_cas.is_empty());
    assert!(!is_failed(&w.store));
    assert!(!refusal::path_for(&w.path).exists());
    assert!(report(&w.store).oidc_rows.is_empty());
    assert!(w.store.verify_access().unwrap().is_ok());

    // An unusable file: nothing can tell an old CA from a current one, so every CA goes with
    // the rows.
    let n = noticed();
    std::fs::write(refusal::path_for(&n.w.path), b"damaged").unwrap();
    let w = restart(n.w);
    let out = w.store.reset_access().unwrap();
    assert_eq!(out.dropped_cas, vec![1]);
    assert!(report(&w.store).oidc_rows.is_empty());
    assert!(!refusal::path_for(&w.path).exists());
    assert!(!is_failed(&w.store));
}
