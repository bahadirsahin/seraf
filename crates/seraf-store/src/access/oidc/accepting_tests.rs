//! `access accept` with job-token rows and a saved refusal (ADR 0029, amendment): the file names
//! the data about to be accepted before the commit, so that after a crash at any step a second
//! `accept` works and keeps the rows. Also the advice for the combinations of a refusal and
//! job-token rows, and the rows of data that failed at unseal.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::assert_is_empty,
    clippy::similar_names
)]

use super::proof::{OidcProof, OidcRowState};
use super::refusal_tests::{GONE, accept, id_of_gone, noticed, proof_of, restart};
use super::removal_tests::state_sql;
use super::tests::{
    World, add_other_data, edit, integrity_row, is_failed, live, plan, report, row_sql, world,
};
use crate::access::ops::OidcRemoval;
use crate::access::refusal::{self, NoteKind};
use crate::access::{AccessError, RefusalFault};
use crate::error::StoreError;
use crate::store::Store;

const STEPS: [RefusalFault; 7] = [
    RefusalFault::BeforeCreate,
    RefusalFault::AfterCreate,
    RefusalFault::AfterHalfWrite,
    RefusalFault::AfterWrite,
    RefusalFault::AfterRename,
    RefusalFault::BeforeAcceptCommit,
    RefusalFault::AfterAcceptCommit,
];

const T1: &str = "nothing proves that every job-token row is current, so `serafd access accept` refuses the data. Remove the job-token rows above that are not marked as current with `serafd access remove-rows ID...`, then run `serafd access verify` again and follow what it says then: an `accept` command shown below no longer fits after the removal. About the refusal itself: ";

/// The text for a set that does not match, which comes first when the refusal file cannot be used.
const T3: &str = "every row verifies but the set does not match: rows may have been deleted or rolled back, which accepting would make permanent; prefer `serafd access reset`, and use `serafd access accept` only if you know why the data changed. In addition, ";

fn file_bytes(w: &World) -> Vec<u8> {
    std::fs::read(refusal::path_for(&w.path)).unwrap()
}

fn file_text(w: &World) -> String {
    String::from_utf8(file_bytes(w)).unwrap()
}

/// The server has noticed an older copy, the right data is back, and the server was restarted:
/// refused, with the rows proven by the finding.
fn right_data_back() -> World {
    let n = noticed();
    live(&n.w, &n.newer);
    let w = restart(n.w);
    assert!(is_failed(&w.store));
    assert_eq!(
        proof_of(&report(&w.store)),
        (OidcProof::StoredSet, vec![OidcRowState::Current; 3])
    );
    w
}

/// An `accept` that fails (or aborts) at `fault`, then a restart.
fn crash_at(w: World, fault: RefusalFault) -> World {
    w.store.set_refusal_fault(Some(fault), false);
    let result = accept(&w.store);
    assert!(
        matches!(result, Err(AccessError::Store(StoreError::Io(_)))),
        "{fault:?}: {result:?}"
    );
    restart(w)
}

#[test]
fn a_second_accept_works_after_a_crash_at_every_step_of_the_first() {
    for first in STEPS {
        let w = crash_at(right_data_back(), first);
        // Whatever the step, the stored data is named by the file, so the rows are proven.
        let r = report(&w.store);
        assert!(is_failed(&w.store), "{first:?}");
        assert_eq!(
            proof_of(&r),
            (OidcProof::StoredSet, vec![OidcRowState::Current; 3]),
            "{first:?}"
        );
        assert!(accept(&w.store).is_ok(), "{first:?}");
        assert!(!is_failed(&w.store));
        assert!(!refusal::path_for(&w.path).exists());
        assert_eq!(report(&w.store).oidc_rows.len(), 3, "{first:?}");
    }
}

#[test]
fn a_third_accept_works_after_a_crash_at_every_step_of_the_first_two() {
    for first in STEPS {
        for second in STEPS {
            let w = crash_at(right_data_back(), first);
            let w = crash_at(w, second);
            let r = report(&w.store);
            assert!(is_failed(&w.store), "{first:?} {second:?}");
            assert_eq!(
                proof_of(&r),
                (OidcProof::StoredSet, vec![OidcRowState::Current; 3]),
                "{first:?} {second:?}"
            );
            assert!(accept(&w.store).is_ok(), "{first:?} {second:?}");
            assert!(!is_failed(&w.store));
            assert!(!refusal::path_for(&w.path).exists());
            assert_eq!(report(&w.store).oidc_rows.len(), 3);
        }
    }
}

#[test]
fn the_file_names_the_data_about_to_be_accepted_before_the_commit() {
    let w = right_data_back();
    let plain = file_text(&w);
    assert!(plain.starts_with("seraf-access-refused 1\n"));
    let (generation, set) = {
        let (g, s, _) = integrity_row(&w.store);
        (g, s)
    };
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeAcceptCommit), false);
    assert!(accept(&w.store).is_err());
    let text = file_text(&w);
    assert!(text.starts_with("seraf-access-refused 2\n"), "{text}");
    // The finding is as it was, and one entry follows: the generation after the stored one.
    assert!(
        text.contains(&format!("accepting-generation {}\n", generation + 1)),
        "{text}"
    );
    assert_eq!(text.matches("accepting-generation").count(), 1);
    // The data is not accepted: the database is as it was.
    assert_eq!(integrity_row(&w.store).0, generation);
    assert_eq!(integrity_row(&w.store).1, set);
    // The note holds the new bytes, so that a write-back at verify does not lose the entry.
    let note = w.store.failed_note().unwrap();
    assert!(matches!(&note.kind, NoteKind::Saved { bytes, .. } if *bytes == file_bytes(&w)));
    w.store.set_refusal_fault(None, false);
    let before = file_bytes(&w);
    let _ = report(&w.store);
    assert_eq!(file_bytes(&w), before);
    w.store.seal();
    assert_eq!(file_bytes(&w), before);
}

#[test]
fn the_entries_of_a_later_accept_are_the_stored_data_and_the_new_data() {
    // The first accept stopped after its commit: stored is its entry. The second one keeps that
    // entry as "stored now" and adds its own; the older entry is gone.
    let w = crash_at(right_data_back(), RefusalFault::AfterAcceptCommit);
    let first = file_text(&w);
    assert_eq!(first.matches("accepting-generation").count(), 1);
    let stored = integrity_row(&w.store).0;
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeAcceptCommit), false);
    assert!(accept(&w.store).is_err());
    let second = file_text(&w);
    assert_eq!(
        second.matches("accepting-generation").count(),
        2,
        "{second}"
    );
    assert!(second.contains(&format!("accepting-generation {stored}\n")));
    assert!(second.contains(&format!("accepting-generation {}\n", stored + 1)));
    // A third attempt that also stops before its commit still names the stored data.
    let w = restart(w);
    let third_start = file_text(&w);
    assert_eq!(third_start, second);
    assert!(accept(&w.store).is_ok());
}

#[test]
fn an_old_file_without_the_entry_put_back_leaves_the_rows_in_doubt() {
    let w = right_data_back();
    let old = file_bytes(&w);
    // The accept commits and stops before the delete: the stored data is the entry.
    let w = crash_at(w, RefusalFault::AfterAcceptCommit);
    assert_eq!(
        proof_of(&report(&w.store)).0,
        OidcProof::StoredSet,
        "the entry proves the stored data"
    );
    drop(w.store);
    std::fs::write(refusal::path_for(&w.path), &old).unwrap();
    let w = World {
        store: super::tests::open(&w.path),
        ..w
    };
    let r = report(&w.store);
    assert!(r.set_mac_ok && r.failed_rows.is_empty());
    assert_eq!(
        proof_of(&r),
        (OidcProof::Unproven, vec![OidcRowState::InDoubt; 3])
    );
    assert!(matches!(
        accept(&w.store),
        Err(AccessError::OidcRowsChanged)
    ));
}

#[test]
fn an_entry_file_with_an_older_genuine_database_leaves_the_rows_in_doubt() {
    let n = noticed();
    let older = state_sql(&n.w.store);
    live(&n.w, &n.newer);
    let w = restart(n.w);
    let w = crash_at(w, RefusalFault::BeforeAcceptCommit);
    assert!(file_text(&w).starts_with("seraf-access-refused 2"));
    // The older complete state is written back while the server is stopped.
    drop(w.store);
    super::tests::edit(&w.path, &older);
    let w = World {
        store: super::tests::open(&w.path),
        ..w
    };
    let r = report(&w.store);
    assert!(r.set_mac_ok && r.failed_rows.is_empty());
    assert_eq!(
        proof_of(&r),
        (OidcProof::Unproven, vec![OidcRowState::InDoubt; 4])
    );
}

#[test]
fn a_forged_or_flipped_entry_makes_the_file_unusable() {
    let w = crash_at(right_data_back(), RefusalFault::BeforeAcceptCommit);
    let good = file_text(&w);
    let path = refusal::path_for(&w.path);
    // An entry for the stored data, written without the key, and a flipped byte in the entry.
    let stored = {
        let (_, set, _) = integrity_row(&w.store);
        set.trim_start_matches("X'")
            .trim_end_matches('\'')
            .to_lowercase()
    };
    let line = good
        .lines()
        .find(|l| l.starts_with("accepting-set-mac "))
        .unwrap()
        .to_owned();
    // The MAC is random: its last byte must change whatever it is.
    let (rest, last) = line.split_at(line.len() - 2);
    let flipped = format!("{rest}{}", if last == "00" { "01" } else { "00" });
    assert_ne!(flipped, line);
    let cases = [
        good.replace(&line, &format!("accepting-set-mac {stored}")),
        good.replace(&line, &flipped),
        good.replace("accepting-generation ", "accepting-generation 1"),
    ];
    let mut w = w;
    for (i, bad) in cases.into_iter().enumerate() {
        assert!(bad != good, "case {i} changed nothing");
        std::fs::write(&path, bad).unwrap();
        w = restart(w);
        let r = report(&w.store);
        assert!(
            r.refusal.as_ref().is_some_and(|f| !f.is_finding()),
            "case {i}: the file was used"
        );
        assert_eq!(proof_of(&r).0, OidcProof::Unproven);
        assert!(matches!(
            accept(&w.store),
            Err(AccessError::OidcRowsChanged)
        ));
    }
}

/// A refused server without job-token rows.
fn right_data_back_without_rows() -> World {
    let w = world();
    add_other_data(&w.store);
    // No rows: only the other tables.
    w.store.plant(|d| {
        d.trust.clear();
        d.repositories.clear();
        d.issuers.clear();
    });
    let older = state_sql(&w.store);
    w.store
        .create_identity(
            &seraf_core::IdentityName::new("later").unwrap(),
            seraf_core::IdentityKind::Runner,
        )
        .unwrap();
    let newer = state_sql(&w.store);
    live(&w, &older);
    let probe = seraf_core::IdentityName::new("probe").unwrap();
    assert!(matches!(
        w.store
            .create_identity(&probe, seraf_core::IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    live(&w, &newer);
    restart(w)
}

#[test]
fn without_job_token_rows_the_file_stays_version_1_and_accept_is_as_before() {
    let w = right_data_back_without_rows();
    assert!(is_failed(&w.store));
    let before = file_bytes(&w);
    assert!(before.starts_with(b"seraf-access-refused 1\n"));
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeAcceptCommit), false);
    assert!(accept(&w.store).is_err());
    assert_eq!(file_bytes(&w), before, "nothing was added");
    let w = restart(w);
    assert!(accept(&w.store).is_ok());
    assert!(!is_failed(&w.store));
    assert!(!refusal::path_for(&w.path).exists());
}

#[test]
fn a_failed_save_fails_the_accept_and_changes_nothing() {
    let w = right_data_back();
    let before_file = file_bytes(&w);
    let before_state = state_sql(&w.store);
    let audit = w.store.audit_events(1000).unwrap().len();
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeCreate), false);
    let result = accept(&w.store);
    assert!(
        matches!(result, Err(AccessError::Store(StoreError::Io(_)))),
        "{result:?}"
    );
    assert!(is_failed(&w.store));
    assert_eq!(file_bytes(&w), before_file);
    assert_eq!(state_sql(&w.store), before_state);
    assert_eq!(w.store.audit_events(1000).unwrap().len(), audit);
    // And it works without the fault.
    w.store.set_refusal_fault(None, false);
    assert!(accept(&w.store).is_ok());
}

#[test]
fn an_unsaved_finding_with_the_verified_copy_in_memory_is_saved_with_the_entry() {
    // Noticed in this process, and the file could not be written then.
    let w = world();
    add_other_data(&w.store);
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeCreate), false);
    super::tests::fail(&w);
    assert!(!refusal::path_for(&w.path).exists());
    assert!(matches!(
        w.store.failed_note().unwrap().kind,
        NoteKind::Unsaved { .. }
    ));
    // The report is made while the file still cannot be written.
    let r = report(&w.store);
    assert!(!refusal::path_for(&w.path).exists());
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeAcceptCommit), false);
    let result = w
        .store
        .accept_access(r.generation.unwrap(), &r.fingerprint());
    assert!(result.is_err());
    // The finding and the entry were saved together, before the commit.
    let text = file_text(&w);
    assert!(text.starts_with("seraf-access-refused 2\n"), "{text}");
    assert!(text.contains("verified-generation "));
    // Only the data about to be accepted: the stored set does not match the stored rows (a row
    // was changed), so an entry for the stored data would prove nothing about them.
    assert_eq!(text.matches("accepting-generation").count(), 1);
    assert!(matches!(
        w.store.failed_note().unwrap().kind,
        NoteKind::Saved { .. }
    ));
    w.store.set_refusal_fault(None, false);
    let r = report(&w.store);
    assert!(
        w.store
            .accept_access(r.generation.unwrap(), &r.fingerprint())
            .is_ok()
    );
    assert!(!refusal::path_for(&w.path).exists());
}

// ---- the entry for the stored data needs a stored set that matches the stored rows ----

/// Stops the server, puts `sql` into the database and `file` at the refusal path, and starts it
/// again.
fn reopen_with(w: World, sql: &str, file: &[u8]) -> World {
    drop(w.store);
    edit(&w.path, sql);
    std::fs::write(refusal::path_for(&w.path), file).unwrap();
    World {
        store: super::tests::open(&w.path),
        ..w
    }
}

fn assert_all_in_doubt_and_refused(w: &World, what: &str) {
    let r = report(&w.store);
    assert!(r.set_mac_ok && r.failed_rows.is_empty(), "{what}");
    let (proof, states) = proof_of(&r);
    assert_eq!(proof, OidcProof::Unproven, "{what}");
    assert!(
        !states.is_empty() && states.iter().all(|s| *s == OidcRowState::InDoubt),
        "{what}: {states:?}"
    );
    assert!(
        matches!(accept(&w.store), Err(AccessError::OidcRowsChanged)),
        "{what}"
    );
    assert!(is_failed(&w.store), "{what}");
}

#[test]
fn an_older_copy_put_back_after_a_removal_and_an_interrupted_accept_stays_in_doubt() {
    // (A) The older copy is noticed live. Its extra policy is removed in this process. The
    // accept stops before its commit: the stored set is still the older copy's, so it does not
    // match the stored rows, and it must not be named by the file.
    let n = noticed();
    let older = state_sql(&n.w.store);
    let removal = OidcRemoval::Rows(vec![id_of_gone(&n.w.store)]);
    let p = plan(&n.w.store, &removal);
    n.w.store.remove_oidc_rows(&removal, &p).unwrap();
    let w = crash_at(n.w, RefusalFault::BeforeAcceptCommit);
    let file = file_bytes(&w);
    let text = file_text(&w);
    // Only the data about to be accepted.
    assert_eq!(text.matches("accepting-generation").count(), 1, "{text}");
    // The older copy put back with that file, and the server restarted.
    let w = reopen_with(w, &older, &file);
    assert_all_in_doubt_and_refused(&w, "older copy with the file of the interrupted accept");
}

#[test]
fn only_the_older_integrity_row_written_back_is_not_named_by_an_accept() {
    // (B) The integrity row of an older state is written back, the rows are not: the stored set
    // does not match the stored rows. Whether the accept stops before its commit or after it,
    // the file does not name that stored set, so the older database with that file stays in
    // doubt.
    for stop in [
        RefusalFault::BeforeAcceptCommit,
        RefusalFault::AfterAcceptCommit,
    ] {
        let w = world();
        add_other_data(&w.store);
        w.store.plant(|d| {
            let p = super::testing::policy(
                GONE,
                super::testing::id(super::tests::ISSUER),
                "74",
                super::testing::id(super::tests::JOB),
                "refs/heads/gone",
            );
            d.trust.insert(super::testing::id(GONE), p);
        });
        let older = state_sql(&w.store);
        let older_integrity = row_sql(&w.store, "access_integrity", "1 = 1");
        w.store.plant(|d| {
            d.trust.remove(&super::testing::id(GONE));
        });
        live(
            &w,
            &format!("DELETE FROM access_integrity; {older_integrity}"),
        );
        let probe = seraf_core::IdentityName::new("probe").unwrap();
        assert!(
            w.store
                .create_identity(&probe, seraf_core::IdentityKind::Runner)
                .is_err()
        );
        assert!(is_failed(&w.store), "{stop:?}");
        w.store.set_refusal_fault(Some(stop), false);
        let result = accept(&w.store);
        assert!(result.is_err(), "{stop:?}: {result:?}");
        // After the commit but before the delete, the file is copied at this point.
        let file = file_bytes(&w);
        let text = String::from_utf8(file.clone()).unwrap();
        assert_eq!(
            text.matches("accepting-generation").count(),
            1,
            "{stop:?}: {text}"
        );
        let w = reopen_with(w, &older, &file);
        assert_all_in_doubt_and_refused(&w, &format!("{stop:?}"));
    }
}

// ---- failed at unseal, with no refusal ----

#[test]
fn data_that_failed_at_unseal_and_verifies_now_proves_no_rows() {
    let w = world();
    let genuine = row_sql(&w.store, "oidc_trust", "1 = 1");
    // Failed at unseal: a row fails its check; the stored set proves the rest.
    let w = super::tests::at_rest(w, "UPDATE oidc_trust SET ref_value = 'refs/heads/zz'");
    assert!(is_failed(&w.store));
    assert!(!refusal::path_for(&w.path).exists());
    let r = report(&w.store);
    assert_eq!(r.oidc_proof, OidcProof::StoredSet);
    // The row is put right behind the server's back: everything verifies now, and the data
    // changed after the check failed.
    live(&w, &genuine);
    let r = report(&w.store);
    assert!(r.set_mac_ok && r.failed_rows.is_empty());
    assert_eq!(
        proof_of(&r),
        (OidcProof::Unproven, vec![OidcRowState::InDoubt; 3])
    );
    assert!(matches!(
        accept(&w.store),
        Err(AccessError::OidcRowsChanged)
    ));
}

// ---- the advice ----

/// A server that noticed an older copy with one row more, removed that row, and was restarted:
/// the set does not match, and the rows left are in doubt.
fn removed_and_restarted() -> World {
    let n = noticed();
    let what = OidcRemoval::Rows(vec![id_of_gone(&n.w.store)]);
    let p = plan(&n.w.store, &what);
    n.w.store.remove_oidc_rows(&what, &p).unwrap();
    restart(n.w)
}

fn advice(store: &Store) -> String {
    report(store).advice()
}

#[test]
fn advice_t1_comes_before_the_refusal_text_when_rows_are_unproven() {
    // Saved finding, the data verifies, rows unproven.
    let n = noticed();
    let w = restart(n.w);
    let text = advice(&w.store);
    let (front, rest) = text.split_once("About the refusal itself: ").unwrap();
    assert_eq!(format!("{front}About the refusal itself: "), T1);
    assert!(
        rest.contains("this is not the data this server verified last"),
        "{rest}"
    );
    assert!(rest.contains("access accept --generation"));
}

#[test]
fn advice_t2_after_rows_were_removed_from_refused_data() {
    // In the same process: the removal's reference proves the rows that are left.
    let n = noticed();
    let what = OidcRemoval::Rows(vec![id_of_gone(&n.w.store)]);
    let p = plan(&n.w.store, &what);
    n.w.store.remove_oidc_rows(&what, &p).unwrap();
    let r = report(&n.w.store);
    assert!(r.failed_rows.is_empty() && !r.set_mac_ok);
    assert!(r.oidc_rows.iter().all(|x| x.state == OidcRowState::Current));
    let text = r.advice();
    assert!(
        text.starts_with(
            "every row verifies, but the set does not match. That is expected only if you removed job-token rows just now; if you did not, someone deleted or changed rows: run `serafd access reset` (every machine must enroll again). This server had already refused the data: it verified generation "
        ),
        "{text}"
    );
    assert!(text.contains("so this may also be an older copy that someone put back. Review it with `serafd identity ls` and `serafd rule ls`."));
    assert!(text.contains(
        "first block the runners' access to the port, then run `serafd access accept --generation"
    ));
    assert!(!text.contains("About the refusal itself: "));
    drop(n.w);
}

#[test]
fn advice_t3_puts_the_set_text_before_the_text_for_an_unusable_file() {
    // No job-token rows: only the set does not match, and the file cannot be used.
    let w = right_data_back_without_rows();
    let w = reopen_with(w, "DELETE FROM protected_environments", b"damaged");
    let r = report(&w.store);
    assert!(r.failed_rows.is_empty() && !r.set_mac_ok);
    let text = r.advice();
    let rest = text.strip_prefix(T3).expect(&text);
    assert!(
        rest.starts_with("this server refused its access data earlier, but "),
        "{rest}"
    );
    assert!(!text.starts_with("nothing proves"));
}

#[test]
fn advice_t2_is_not_shown_when_the_cas_differ() {
    // The set does not match because job-token rows were removed, and the CAs differ from the
    // finding too: the text about the CAs applies, not the one about the removal.
    let n = noticed();
    live(
        &n.w,
        "DELETE FROM certificates; DELETE FROM certificate_authorities",
    );
    let what = OidcRemoval::Rows(vec![id_of_gone(&n.w.store)]);
    let p = plan(&n.w.store, &what);
    n.w.store.remove_oidc_rows(&what, &p).unwrap();
    let w = restart(n.w);
    let r = report(&w.store);
    assert!(r.failed_rows.is_empty() && !r.set_mac_ok);
    let text = r.advice();
    assert!(
        text.contains(", and its CAs differ too, so `serafd access accept` refuses it."),
        "{text}"
    );
    assert!(!text.contains("That is expected only if you removed job-token rows"));
}

#[test]
fn advice_t1_and_t2_after_a_restart_with_the_rows_in_doubt() {
    let w = removed_and_restarted();
    let r = report(&w.store);
    assert!(r.failed_rows.is_empty() && !r.set_mac_ok);
    assert!(r.oidc_rows.iter().all(|x| x.state == OidcRowState::InDoubt));
    let text = r.advice();
    let rest = text.strip_prefix(T1).unwrap();
    assert!(rest.starts_with("every row verifies, but the set does not match. That is expected only if you removed job-token rows just now;"));
}

#[test]
fn advice_with_an_unusable_file_after_a_removal_shows_the_approved_texts() {
    let w = removed_and_restarted();
    std::fs::write(refusal::path_for(&w.path), b"damaged").unwrap();
    let w = restart(w);
    let text = advice(&w.store);
    let rest = text.strip_prefix(T1).unwrap();
    let rest = rest.strip_prefix(T3).unwrap();
    assert!(
        rest.starts_with("this server refused its access data earlier, but "),
        "{rest}"
    );
    assert!(rest.contains("cannot be used (it is damaged or was cut off)"));
    assert!(!rest.contains("That is expected only if you removed job-token rows just now"));
    // A file of a later master key.
    let good = {
        let n = noticed();
        let what = OidcRemoval::Rows(vec![id_of_gone(&n.w.store)]);
        let p = plan(&n.w.store, &what);
        n.w.store.remove_oidc_rows(&what, &p).unwrap();
        file_text(&n.w)
    };
    let w = removed_and_restarted();
    std::fs::write(
        refusal::path_for(&w.path),
        good.replacen("master-key 1", "master-key 9", 1),
    )
    .unwrap();
    let w = restart(w);
    let text = advice(&w.store);
    let rest = text.strip_prefix(T1).unwrap();
    let rest = rest.strip_prefix(T3).unwrap();
    assert!(
        rest.contains("says that this server last ran with master key 9"),
        "{rest}"
    );
}

#[test]
fn advice_keeps_the_job_token_text_without_a_refusal_or_with_other_rows_failing() {
    // No refusal: failed at unseal.
    let w = super::tests::at_rest(world(), "UPDATE oidc_trust SET ref_value = 'refs/heads/zz'");
    let text = advice(&w.store);
    assert!(text.starts_with("nothing proves that every job-token row is current, so `serafd access accept` refuses the data: remove"), "{text}");
    // A refusal, and a row of another table fails too.
    let n = noticed();
    let w = restart(n.w);
    drop(w.store);
    edit(&w.path, "UPDATE access_rules SET mac = zeroblob(32)");
    let w = World {
        store: super::tests::open(&w.path),
        ..w
    };
    let r = report(&w.store);
    assert!(!r.failed_rows.is_empty());
    let text = r.advice();
    assert!(!text.contains("About the refusal itself: "), "{text}");
    assert!(text.starts_with("nothing proves that every job-token row is current, so `serafd access accept` refuses the data: remove"), "{text}");
}

#[test]
fn advice_never_says_every_row_verifies_beside_a_failed_job_token_row() {
    let w = removed_and_restarted();
    live(&w, "UPDATE oidc_trust SET ref_value = 'refs/heads/zz'");
    let r = report(&w.store);
    assert!(!r.failed_rows.is_empty() && r.refusal.is_some());
    let text = r.advice();
    assert!(text.starts_with("nothing proves that every job-token row is current"));
    assert!(text.contains("then run `serafd access verify` again, or run `serafd access reset`"));
    assert!(!text.contains("every row verifies"), "{text}");
    assert!(!text.contains("access accept --generation"), "{text}");
}

#[test]
fn advice_has_no_sentence_in_front_when_every_row_is_proven() {
    let n = noticed();
    live(&n.w, &n.newer);
    let w = restart(n.w);
    let text = advice(&w.store);
    assert!(
        text.starts_with("the data is again the data this server verified last"),
        "{text}"
    );
    let _ = GONE;
}

#[test]
fn a_crash_after_the_save_in_the_running_server_keeps_the_rows_for_a_second_accept() {
    // The server noticed an older copy whose job-token rows are the verified ones, and the
    // operator accepts at once, in the same process. Stored is then the older copy, which neither
    // the finding nor the new data: the file names it as the data stored now.
    let w = world();
    add_other_data(&w.store);
    let older = state_sql(&w.store);
    w.store
        .create_identity(
            &seraf_core::IdentityName::new("later").unwrap(),
            seraf_core::IdentityKind::Runner,
        )
        .unwrap();
    live(&w, &older);
    let probe = seraf_core::IdentityName::new("probe").unwrap();
    assert!(matches!(
        w.store
            .create_identity(&probe, seraf_core::IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    let w = crash_at(w, RefusalFault::BeforeAcceptCommit);
    let r = report(&w.store);
    assert_eq!(
        proof_of(&r),
        (OidcProof::StoredSet, vec![OidcRowState::Current; 3])
    );
    assert!(accept(&w.store).is_ok());
    assert_eq!(report(&w.store).oidc_rows.len(), 3);
    assert!(!is_failed(&w.store));
}

fn temp_file(w: &World) -> std::path::PathBuf {
    refusal::temp_path(&refusal::path_for(&w.path))
}

#[test]
fn the_old_file_is_complete_or_the_new_one_is_at_every_step_and_the_temp_file_is_gone() {
    for fault in STEPS {
        let w = right_data_back();
        let old = file_bytes(&w);
        w.store.set_refusal_fault(Some(fault), false);
        assert!(accept(&w.store).is_err(), "{fault:?}");
        let now = file_bytes(&w);
        // Either version is whole and readable; never a cut-off file.
        assert!(
            now == old || now.starts_with(b"seraf-access-refused 2\n"),
            "{fault:?}"
        );
        assert!(!temp_file(&w).exists(), "{fault:?}");
        // A write-back at verify leaves what is at the path as it is.
        let _ = report(&w.store);
        assert_eq!(file_bytes(&w), now, "{fault:?}");
        let w = restart(w);
        assert_eq!(
            proof_of(&report(&w.store)),
            (OidcProof::StoredSet, vec![OidcRowState::Current; 3]),
            "{fault:?}"
        );
        assert!(accept(&w.store).is_ok(), "{fault:?}");
        assert_eq!(report(&w.store).oidc_rows.len(), 3);
    }
}

#[test]
fn a_failed_write_leaves_the_old_file_byte_for_byte() {
    for fault in [
        RefusalFault::BeforeCreate,
        RefusalFault::AfterCreate,
        RefusalFault::AfterHalfWrite,
        RefusalFault::AfterWrite,
    ] {
        let w = right_data_back();
        let old = file_bytes(&w);
        w.store.set_refusal_fault(Some(fault), false);
        assert!(accept(&w.store).is_err());
        assert_eq!(file_bytes(&w), old, "{fault:?}");
        assert!(!temp_file(&w).exists(), "{fault:?}");
    }
}

#[test]
fn a_leftover_temp_file_is_replaced_and_never_counts() {
    let w = right_data_back();
    // A leftover with garbage, and a symlink: the target is not touched.
    let target = w.dir.path().join("target");
    std::fs::write(&target, b"keep").unwrap();
    std::os::unix::fs::symlink(&target, temp_file(&w)).unwrap();
    assert!(accept(&w.store).is_ok());
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    assert!(!temp_file(&w).exists());
    // Only a temp file, no refusal file: nothing is refused.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = Store::open(&path).unwrap();
    store
        .initialize(
            &super::tests::pass(),
            &crate::recovery::RecoveryKey::generate().unwrap(),
            crate::kdf::KdfParams::insecure_for_tests(),
        )
        .unwrap();
    drop(store);
    std::fs::write(refusal::temp_path(&refusal::path_for(&path)), b"junk").unwrap();
    let store = super::tests::open(&path);
    assert!(!is_failed(&store));
}

#[test]
fn a_directory_at_the_temp_name_fails_the_accept_and_names_the_path() {
    let w = right_data_back();
    let old = file_bytes(&w);
    std::fs::create_dir(temp_file(&w)).unwrap();
    std::fs::write(temp_file(&w).join("keep"), b"x").unwrap();
    let result = accept(&w.store);
    let Err(AccessError::Store(StoreError::Io(e))) = &result else {
        panic!("{result:?}");
    };
    assert!(
        e.to_string().contains(".new"),
        "the error names the path: {e}"
    );
    assert_eq!(file_bytes(&w), old);
    assert!(is_failed(&w.store));
}

#[test]
fn the_temp_file_goes_where_the_refusal_goes() {
    let w = right_data_back();
    std::fs::write(temp_file(&w), b"junk").unwrap();
    assert!(accept(&w.store).is_ok());
    assert!(!temp_file(&w).exists());
    assert!(!refusal::path_for(&w.path).exists());
    // reset too
    let n = noticed();
    std::fs::write(temp_file(&n.w), b"junk").unwrap();
    n.w.store.reset_access().unwrap();
    assert!(!temp_file(&n.w).exists());
}

#[test]
fn a_finding_that_could_not_be_saved_with_entries_in_the_note_keeps_its_advice() {
    // The entries were saved before a crash; the older copy is stored. Then the file is deleted
    // and cannot be written again.
    let w = world();
    add_other_data(&w.store);
    let older = state_sql(&w.store);
    w.store
        .create_identity(
            &seraf_core::IdentityName::new("later").unwrap(),
            seraf_core::IdentityKind::Runner,
        )
        .unwrap();
    live(&w, &older);
    let probe = seraf_core::IdentityName::new("probe").unwrap();
    assert!(
        w.store
            .create_identity(&probe, seraf_core::IdentityKind::Runner)
            .is_err()
    );
    let w = crash_at(w, RefusalFault::BeforeAcceptCommit);
    assert!(file_text(&w).starts_with("seraf-access-refused 2\n"));
    std::fs::remove_file(refusal::path_for(&w.path)).unwrap();
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeCreate), false);
    let text = report(&w.store).advice();
    let rest = text.strip_prefix(T1).unwrap_or_else(|| panic!("{text}"));
    assert!(
        rest.contains("This finding could not be saved") && rest.contains("do not seal or restart"),
        "{rest}"
    );
    // Written again, with the entries, once the disk works.
    w.store.set_refusal_fault(None, false);
    let _ = report(&w.store);
    assert!(file_text(&w).starts_with("seraf-access-refused 2\n"));
}
