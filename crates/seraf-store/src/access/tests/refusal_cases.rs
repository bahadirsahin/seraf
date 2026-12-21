//! The saved refusal (ADR 0029): what the server remembers across a seal and a restart after
//! it noticed that its access data was not the data it verified last.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use tempfile::TempDir;

use super::*;
use crate::access::integrity::{AccessKey, ca_mac, set_mac};
use crate::access::refusal::{self, NoteKind};
use crate::access::snapshot::load;
use crate::error::StoreError;
use crate::rekey::RekeyBlocker;

/// A temporary directory with a canonical path (macOS `/var` is a symlink, which the backup
/// directory check refuses) that only this user can use.
fn private_dir() -> TempDir {
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let dir = tempfile::tempdir_in(base).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// A file store with a CA and an enrolled runner `r1`, still running.
struct World {
    dir: TempDir,
    path: PathBuf,
    store: Store,
    cert: PresentedCertificate,
    recovery: RecoveryKey,
}

impl World {
    fn refusal_file(&self) -> PathBuf {
        refusal::path_for(&self.path)
    }

    fn file_text(&self) -> String {
        String::from_utf8(std::fs::read(self.refusal_file()).unwrap()).unwrap()
    }

    /// Seals, then opens the same database again and unseals it, as a restart does.
    fn restart(self) -> Self {
        let Self {
            dir,
            path,
            store,
            cert,
            recovery,
        } = self;
        drop(store);
        let store = reopen(&path);
        Self {
            dir,
            path,
            store,
            cert,
            recovery,
        }
    }
}

fn world() -> World {
    let dir = private_dir();
    let path = dir.path().join("seraf.db");
    let store = Store::open(&path).unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    store
        .initialize(&pass(), &recovery, KdfParams::insecure_for_tests())
        .unwrap();
    add_ca(&store, 1, CaState::Active);
    let cert = enroll(&store, "r1", IdentityKind::Runner, 1, T0);
    World {
        dir,
        path,
        store,
        cert,
        recovery,
    }
}

/// The access tables of an older complete copy, kept in temporary tables, and put back later.
const KEEP_OLDER: &str = "CREATE TEMP TABLE old_ids AS SELECT * FROM identities; \
     CREATE TEMP TABLE old_certs AS SELECT * FROM certificates; \
     CREATE TEMP TABLE old_tokens AS SELECT * FROM enrollment_tokens; \
     CREATE TEMP TABLE old_rules AS SELECT * FROM access_rules; \
     CREATE TEMP TABLE old_set AS SELECT * FROM access_integrity";
const PUT_OLDER_BACK: &str = "PRAGMA foreign_keys = OFF; \
     DELETE FROM enrollment_tokens; DELETE FROM certificates; DELETE FROM access_rules; \
     DELETE FROM identities; DELETE FROM access_integrity; \
     INSERT INTO identities SELECT * FROM old_ids; \
     INSERT INTO access_rules SELECT * FROM old_rules; \
     INSERT INTO certificates SELECT * FROM old_certs; \
     INSERT INTO enrollment_tokens SELECT * FROM old_tokens; \
     INSERT INTO access_integrity SELECT * FROM old_set; \
     PRAGMA foreign_keys = ON";

/// A running store whose database holds a complete older copy of the access data (from before
/// `r1` was revoked), written back behind its back. The server has not noticed yet. Returns
/// the older generation and the generation verified last.
fn older_copy_swapped_in() -> (World, u64, u64) {
    let w = world();
    let old = generation(&w.store);
    exec(&w.store, KEEP_OLDER);
    w.store.revoke_identity(&n("r1")).unwrap();
    let verified = generation(&w.store);
    exec(&w.store, PUT_OLDER_BACK);
    (w, old, verified)
}

/// Puts an older generation with a different CA row (a valid MAC, a valid set MAC) into the
/// database, behind the running server's back: the data of someone who held an older copy.
fn plant_older_copy_with_another_ca(store: &Store) -> u64 {
    store
        .with_unsealed(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            let mut loaded = load(conn, &key)?;
            let older = loaded.report.generation.unwrap() - 1;
            let row = loaded.data.cas.get_mut(&1).unwrap();
            row.cert_der = vec![0x30, 0x03, 0xee];
            let mac = ca_mac(&key, row)?;
            conn.execute(
                "UPDATE certificate_authorities SET cert_der = ?1, mac = ?2 WHERE ca_id = 1",
                rusqlite::params![vec![0x30_u8, 0x03, 0xee], mac.as_slice()],
            )?;
            let set = set_mac(&key, older, &loaded.data.macs(&key)?)?;
            conn.execute(
                "UPDATE access_integrity SET generation = ?1, set_mac = ?2",
                rusqlite::params![i64::try_from(older).unwrap(), set.as_slice()],
            )?;
            Ok(older)
        })
        .unwrap()
}

fn refused_audit_rows(store: &Store) -> Vec<crate::AuditEvent> {
    audit_actions(store, "access.refused")
}

fn failed_report(store: &Store) -> IntegrityReport {
    let AccessStatus::Failed(report) = store.access_status() else {
        panic!(
            "the access data must be failed: {:?}",
            store.access_status()
        );
    };
    report
}

fn finding_of(report: &IntegrityReport) -> (i64, u64) {
    match &report.refusal.as_ref().expect("a saved refusal").kind {
        RefusalKind::Finding {
            noticed_at,
            verified_generation,
            ..
        } => (*noticed_at, *verified_generation),
        other @ RefusalKind::Unusable { .. } => panic!("not a finding: {other:?}"),
    }
}

fn note_kind(store: &Store) -> NoteKind {
    store.failed_note().unwrap().kind
}

// ---- detection saves the finding, and a restart keeps it -------------------------------------

/// How a test makes the server notice an older copy.
type Notice = fn(&World);

/// The ways the server notices an older copy.
fn notice_by_change(w: &World) {
    assert!(matches!(
        w.store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
}
fn notice_by_verify(w: &World) {
    assert!(!w.store.verify_access().unwrap().is_ok());
}
fn notice_by_backup(w: &World) {
    let out = private_dir();
    std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        w.store.backup_into(out.path(), false),
        Err(StoreError::BackupAccessUnverified)
    ));
}
fn notice_by_rekey(w: &World) {
    let new = Passphrase::from_bytes(b"another horse battery staple").unwrap();
    assert!(matches!(
        w.store.rekey(
            &pass(),
            &new,
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests()
        ),
        Err(StoreError::RekeyRefused(RekeyBlocker::AccessNotVerified))
    ));
}

#[test]
fn an_older_copy_is_still_refused_after_a_restart_however_it_was_noticed() {
    let ways: [(&str, Notice); 4] = [
        ("a change", notice_by_change),
        ("verify", notice_by_verify),
        ("a backup", notice_by_backup),
        ("a rekey", notice_by_rekey),
    ];
    for (way, notice) in ways {
        let (w, old, verified) = older_copy_swapped_in();
        assert!(
            matches!(w.store.access_status(), AccessStatus::Verified { .. }),
            "{way}: not noticed yet"
        );
        notice(&w);
        // The file is there before anything else happens, with mode 0600 and the facts.
        let file = w.refusal_file();
        assert!(file.exists(), "{way}");
        let meta = std::fs::metadata(&file).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{way}");
        assert!(
            w.file_text()
                .contains(&format!("verified-generation {verified}\n"))
        );
        assert_eq!(refused_audit_rows(&w.store).len(), 1, "{way}");
        // A restart does not clear it, although the database verifies on its own.
        let w = w.restart();
        let report = failed_report(&w.store);
        assert_eq!(finding_of(&report).1, verified, "{way}");
        assert!(report.refused, "{way}");
        assert!(matches!(
            w.store.authenticate(&w.cert, T0 + 5, peer()),
            Err(AccessError::AccessIntegrity)
        ));
        let verify = w.store.verify_access().unwrap();
        assert!(!verify.is_ok() && verify.refused, "{way}");
        assert_eq!(verify.generation, Some(old), "{way}");
        assert!(verify.failed_rows.is_empty() && verify.set_mac_ok, "{way}");
        // A seal and an unseal do not clear it either.
        w.store.seal();
        w.store.unseal(&pass()).unwrap();
        assert_eq!(finding_of(&failed_report(&w.store)).1, verified, "{way}");
    }
}

#[test]
fn the_failed_state_is_set_whatever_the_save_does() {
    // A directory where the file belongs: nothing can be written there.
    let (w, _, verified) = older_copy_swapped_in();
    std::fs::create_dir(w.refusal_file()).unwrap();
    notice_by_change(&w);
    assert!(matches!(
        w.store.authenticate(&w.cert, T0 + 5, peer()),
        Err(AccessError::AccessIntegrity)
    ));
    let NoteKind::Unsaved { finding, error, .. } = note_kind(&w.store) else {
        panic!("the save must have failed");
    };
    assert_eq!(finding.generation, verified);
    assert!(!error.is_empty());
    // The audit row is still written once.
    assert_eq!(refused_audit_rows(&w.store).len(), 1);
}

#[test]
fn a_finding_that_could_not_be_saved_is_tried_again_at_verify_and_not_by_runner_calls() {
    let (w, _, verified) = older_copy_swapped_in();
    std::fs::create_dir(w.refusal_file()).unwrap();
    notice_by_change(&w);
    std::fs::remove_dir(w.refusal_file()).unwrap();
    // Runner calls, and more changes, never write it.
    for _ in 0..20 {
        assert!(w.store.authenticate(&w.cert, T0 + 5, peer()).is_err());
        assert!(
            w.store
                .create_identity(&n("y"), IdentityKind::Runner)
                .is_err()
        );
    }
    assert!(!w.refusal_file().exists());
    assert_eq!(refused_audit_rows(&w.store).len(), 1);
    // `verify` does, and says so.
    let report = w.store.verify_access().unwrap();
    assert!(w.refusal_file().exists());
    assert!(matches!(note_kind(&w.store), NoteKind::Saved { .. }));
    assert_eq!(finding_of(&report).1, verified);
    assert!(report.refusal.unwrap().save_error.is_none());
    assert_eq!(refused_audit_rows(&w.store).len(), 1);
    // And it holds across a restart.
    let w = w.restart();
    assert_eq!(finding_of(&failed_report(&w.store)).1, verified);
}

#[test]
fn verify_says_when_the_finding_could_not_be_saved() {
    let (w, _, _) = older_copy_swapped_in();
    std::fs::create_dir(w.refusal_file()).unwrap();
    notice_by_change(&w);
    let report = w.store.verify_access().unwrap();
    let facts = report.refusal.as_ref().unwrap();
    assert!(facts.save_error.is_some());
    let advice = report.advice();
    assert!(
        advice.contains("This finding could not be saved ("),
        "{advice}"
    );
    assert!(
        advice.contains("do not seal or restart the server"),
        "{advice}"
    );
    assert!(!advice.contains("serafd access accept"), "{advice}");
}

#[test]
fn seal_saves_a_finding_that_is_not_in_its_file() {
    // Not saved at first.
    let (w, _, verified) = older_copy_swapped_in();
    std::fs::create_dir(w.refusal_file()).unwrap();
    notice_by_change(&w);
    std::fs::remove_dir(w.refusal_file()).unwrap();
    w.store.seal();
    assert!(w.refusal_file().exists());
    w.store.unseal(&pass()).unwrap();
    assert_eq!(finding_of(&failed_report(&w.store)).1, verified);

    // Deleted while the server runs.
    let (w, _, verified) = older_copy_swapped_in();
    notice_by_change(&w);
    std::fs::remove_file(w.refusal_file()).unwrap();
    w.store.seal();
    assert!(w.refusal_file().exists(), "seal writes it back");
    w.store.unseal(&pass()).unwrap();
    assert_eq!(finding_of(&failed_report(&w.store)).1, verified);

    // Damaged while the server runs: the finding and its CAs are still known after a restart.
    let (w, _, verified) = older_copy_swapped_in();
    notice_by_change(&w);
    let before = w.file_text();
    std::fs::write(w.refusal_file(), b"").unwrap();
    w.store.seal();
    assert_eq!(w.file_text(), before);
    w.store.unseal(&pass()).unwrap();
    assert_eq!(finding_of(&failed_report(&w.store)).1, verified);
}

#[test]
fn verify_writes_a_deleted_file_back() {
    let (w, _, verified) = older_copy_swapped_in();
    notice_by_change(&w);
    let before = w.file_text();
    std::fs::remove_file(w.refusal_file()).unwrap();
    let report = w.store.verify_access().unwrap();
    assert_eq!(w.file_text(), before);
    assert_eq!(finding_of(&report).1, verified);
    // One audit row all along.
    assert_eq!(refused_audit_rows(&w.store).len(), 1);
}

#[test]
fn fifty_parallel_calls_after_a_swap_make_one_file_and_one_audit_row() {
    let (w, _, _) = older_copy_swapped_in();
    std::thread::scope(|scope| {
        for i in 0..50 {
            let w = &w;
            scope.spawn(move || {
                let _ = w
                    .store
                    .create_identity(&n(&format!("p{i}")), IdentityKind::Runner);
                let _ = w.store.authenticate(&w.cert, T0 + 5, peer());
            });
        }
    });
    assert_eq!(refused_audit_rows(&w.store).len(), 1);
    let before = std::fs::read(w.refusal_file()).unwrap();
    // Further runner calls write nothing.
    for _ in 0..20 {
        let _ = w.store.authenticate(&w.cert, T0 + 6, peer());
        let _ = w.store.create_identity(&n("late"), IdentityKind::Runner);
    }
    assert_eq!(std::fs::read(w.refusal_file()).unwrap(), before);
    assert_eq!(refused_audit_rows(&w.store).len(), 1);
    let entries = std::fs::read_dir(w.dir.path()).unwrap().count();
    assert!(entries <= 5, "no stray files: {entries}");
}

#[test]
fn the_audit_row_names_the_generations_and_the_file_holds_no_secret() {
    let (w, old, verified) = older_copy_swapped_in();
    notice_by_change(&w);
    let rows = refused_audit_rows(&w.store);
    assert_eq!(rows[0].actor, "system");
    assert_eq!(rows[0].outcome, AuditOutcome::Error);
    assert_eq!(
        rows[0].detail,
        format!(
            "the access data is not the data this server verified last: generation {old} in the database, generation {verified} verified last"
        )
    );
    let text = w.file_text();
    assert!(!text.contains("r1"));
    assert!(text.lines().count() <= 7);
}

// ---- what does not make a file --------------------------------------------------------------

#[test]
fn no_file_appears_for_a_healthy_change_a_failure_at_unseal_or_a_clean_restart() {
    let w = world();
    w.store
        .create_identity(&n("healthy"), IdentityKind::Runner)
        .unwrap();
    assert!(!w.refusal_file().exists());
    let w = w.restart();
    assert!(!w.refusal_file().exists());
    // A failure found at unseal is not saved: a broken database fails again by itself.
    let World {
        dir, path, store, ..
    } = w;
    drop(store);
    exec_file(
        &path,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    let store = reopen(&path);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    assert!(failed_report(&store).refusal.is_none());
    store.verify_access().unwrap();
    assert!(!refusal::path_for(&path).exists());
    drop(dir);
}

/// Edits the database file with a separate connection, like an offline attacker.
fn exec_file(path: &std::path::Path, sql: &str) {
    Connection::open(path).unwrap().execute_batch(sql).unwrap();
}

#[test]
fn an_older_database_swapped_while_stopped_is_accepted_as_before() {
    // The documented limit: nothing was noticed, so there is no file.
    let w = world();
    let old_generation = generation(&w.store);
    let backup = w.dir.path().join("backup.db");
    drop(w.store);
    std::fs::copy(&w.path, &backup).unwrap();
    let store = reopen(&w.path);
    store.revoke_identity(&n("r1")).unwrap();
    drop(store);
    std::fs::remove_file(w.dir.path().join("seraf.db-wal")).ok();
    std::fs::copy(&backup, &w.path).unwrap();
    let store = reopen(&w.path);
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified {
            generation: old_generation
        }
    );
}

// ---- the file is the whole story: damaged, planted or foreign files still refuse ---------------

/// A store with a saved finding, sealed.
fn sealed_with_finding() -> (World, Vec<u8>) {
    let (w, _, _) = older_copy_swapped_in();
    notice_by_change(&w);
    let bytes = std::fs::read(w.refusal_file()).unwrap();
    w.store.seal();
    (w, bytes)
}

fn refused_with(w: &World) -> RefusalKind {
    w.store.unseal(&pass()).unwrap();
    let kind = failed_report(&w.store).refusal.expect("refused").kind;
    assert!(matches!(
        w.store.authenticate(&w.cert, T0 + 5, peer()),
        Err(AccessError::AccessIntegrity)
    ));
    w.store.seal();
    kind
}

fn unusable_reason(kind: RefusalKind) -> String {
    match kind {
        RefusalKind::Unusable { reason, .. } => reason,
        other @ RefusalKind::Finding { .. } => panic!("expected an unusable file: {other:?}"),
    }
}

#[test]
fn an_empty_cut_off_or_flipped_file_refuses() {
    let (w, bytes) = sealed_with_finding();
    let file = w.refusal_file();
    std::fs::write(&file, b"").unwrap();
    assert_eq!(
        unusable_reason(refused_with(&w)),
        "it is damaged or was cut off"
    );
    std::fs::write(&file, &bytes[..bytes.len() - 1]).unwrap();
    assert_eq!(
        unusable_reason(refused_with(&w)),
        "it is damaged or was cut off"
    );
    for i in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[i] ^= 0x01;
        std::fs::write(&file, &bad).unwrap();
        let kind = refused_with(&w);
        assert!(
            matches!(kind, RefusalKind::Unusable { .. }),
            "byte {i} changed and the file is still taken as a finding"
        );
    }
    // The untouched file is a finding again.
    std::fs::write(&file, &bytes).unwrap();
    assert!(matches!(refused_with(&w), RefusalKind::Finding { .. }));
}

#[test]
fn a_file_over_four_kib_a_symlink_a_fifo_or_a_directory_refuses() {
    let (w, bytes) = sealed_with_finding();
    let file = w.refusal_file();

    let mut big = bytes.clone();
    big.resize(4097, b'\n');
    std::fs::write(&file, &big).unwrap();
    assert!(unusable_reason(refused_with(&w)).contains("damaged"));

    // A symlink to a good file is not followed.
    std::fs::remove_file(&file).unwrap();
    let elsewhere = w.dir.path().join("elsewhere");
    std::fs::write(&elsewhere, &bytes).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
    assert!(unusable_reason(refused_with(&w)).contains("cannot be read"));

    // A dangling symlink.
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(w.dir.path().join("nothing"), &file).unwrap();
    assert!(unusable_reason(refused_with(&w)).contains("cannot be read"));

    // A directory.
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    assert!(unusable_reason(refused_with(&w)).contains("cannot be read"));
    std::fs::remove_dir(&file).unwrap();

    // A hard link: two names for the file.
    std::fs::write(&file, &bytes).unwrap();
    std::fs::hard_link(&file, w.dir.path().join("second-name")).unwrap();
    assert!(unusable_reason(refused_with(&w)).contains("cannot be read"));
    std::fs::remove_file(w.dir.path().join("second-name")).unwrap();

    // A FIFO must not hang the unseal.
    std::fs::remove_file(&file).unwrap();
    nix::unistd::mkfifo(&file, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            tx.send(unusable_reason(refused_with(&w))).unwrap();
        });
        let reason = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the unseal hung on a FIFO");
        assert!(reason.contains("cannot be read"), "{reason}");
    });
}

#[test]
fn a_file_under_another_master_key_is_told_apart() {
    let (w, bytes) = sealed_with_finding();
    let text = String::from_utf8(bytes).unwrap();
    let later = text.replace("master-key 1\n", "master-key 2\n");
    assert_ne!(later, text);
    std::fs::write(w.refusal_file(), &later).unwrap();
    let RefusalKind::Unusable { reason, later_key } = refused_with(&w) else {
        panic!("expected an unusable file");
    };
    assert_eq!(later_key, Some((2, 1)));
    assert_eq!(
        reason,
        "it was written under master key 2, and this database uses master key 1"
    );
    let earlier = text.replace("master-key 1\n", "master-key 0\n");
    std::fs::write(w.refusal_file(), &earlier).unwrap();
    let RefusalKind::Unusable { later_key, .. } = refused_with(&w) else {
        panic!("expected an unusable file");
    };
    assert_eq!(later_key, None);
}

#[test]
fn a_file_made_by_someone_else_with_the_right_form_is_refused_as_a_finding_only_with_the_mac() {
    // The file of a database with another master key, or forged text: still refuses.
    let (w, bytes) = sealed_with_finding();
    let text = String::from_utf8(bytes).unwrap();
    let forged = text.replace("verified-generation ", "verified-generation 1");
    std::fs::write(w.refusal_file(), forged).unwrap();
    assert_eq!(
        unusable_reason(refused_with(&w)),
        "it is damaged or was cut off"
    );
}

#[test]
fn an_empty_file_made_by_a_full_disk_refuses_and_accept_works_without_the_facts() {
    let (w, _) = sealed_with_finding();
    std::fs::write(w.refusal_file(), b"").unwrap();
    w.store.unseal(&pass()).unwrap();
    let report = w.store.verify_access().unwrap();
    assert!(!report.is_ok());
    let advice = report.advice();
    assert!(
        advice.contains("there is nothing to compare the data with"),
        "{advice}"
    );
    // Accept is allowed with an unusable file, and says so in the audit log.
    let generation = w
        .store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    assert!(!w.refusal_file().exists());
    assert!(matches!(
        w.store.access_status(),
        AccessStatus::Verified { generation: g } if g == generation
    ));
    let accepted = audit_actions(&w.store, "access.accept");
    assert!(
        accepted[0]
            .detail
            .contains("; the saved finding could not be used"),
        "{}",
        accepted[0].detail
    );
}

#[test]
fn reset_with_an_unusable_file_deletes_every_ca() {
    let (w, _) = sealed_with_finding();
    std::fs::write(w.refusal_file(), b"").unwrap();
    w.store.unseal(&pass()).unwrap();
    let outcome = w.store.reset_access().unwrap();
    assert_eq!(outcome.dropped_cas, [1]);
    assert_eq!(w.store.ca_records().unwrap(), vec![]);
    assert!(!w.refusal_file().exists());
    let notice = outcome.notice().unwrap();
    assert!(
        notice.contains("failed their integrity check, or may be older copies, and were deleted"),
        "{notice}"
    );
}

// ---- accept ----------------------------------------------------------------------------------

#[test]
fn the_right_data_back_is_still_refused_until_accept() {
    let w = world();
    let verified = generation(&w.store);
    // The data is touched, the server notices, and the data is put back as it was.
    set_generation(&w.store, verified + 1);
    assert!(!w.store.verify_access().unwrap().is_ok());
    set_generation(&w.store, verified);
    let w = w.restart();
    let report = w.store.verify_access().unwrap();
    assert!(report.refused && !report.is_ok());
    assert_eq!(report.generation, Some(verified));
    assert!(matches!(
        report.refusal.as_ref().unwrap().kind,
        RefusalKind::Finding {
            is_verified_data: true,
            cas_differ: false,
            ..
        }
    ));
    assert!(
        report.advice().starts_with(
            "the data is again the data this server verified last, but it was changed in between"
        ),
        "{}",
        report.advice()
    );
    assert!(matches!(
        w.store.authenticate(&w.cert, T0 + 5, peer()),
        Err(AccessError::AccessIntegrity)
    ));
    // One accept ends it, and the generation goes up.
    let accepted = w
        .store
        .accept_access(verified, &report.fingerprint())
        .unwrap();
    assert!(accepted > verified);
    assert!(w.store.authenticate(&w.cert, T0 + 5, peer()).is_ok());
}

/// Writes the integrity row of the generation `g` with the set MAC that belongs to it, as an
/// `accept` or a `reset` would have committed it.
fn set_generation(store: &Store, g: u64) {
    store
        .with_unsealed(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            let loaded = load(conn, &key)?;
            let set = set_mac(&key, g, &loaded.data.macs(&key)?)?;
            conn.execute(
                "UPDATE access_integrity SET generation = ?1, set_mac = ?2",
                rusqlite::params![i64::try_from(g).unwrap(), set.as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn accept_after_a_restart_ends_the_refusal_and_deletes_the_file() {
    let (w, _, verified) = older_copy_swapped_in();
    notice_by_change(&w);
    let w = w.restart();
    let report = w.store.verify_access().unwrap();
    let generation = w
        .store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    // Above the generation verified last, so no generation is ever repeated.
    assert!(generation > verified, "{generation} vs {verified}");
    assert!(!w.refusal_file().exists());
    assert!(w.store.verify_access().unwrap().is_ok());
    let accepted = audit_actions(&w.store, "access.accept");
    assert!(
        accepted[0].detail.contains("is below generation"),
        "{}",
        accepted[0].detail
    );
    // And it stays accepted across another restart.
    let w = w.restart();
    assert!(w.store.verify_access().unwrap().is_ok());
}

#[test]
fn accept_after_a_restart_refuses_changed_ca_rows() {
    let w = world();
    plant_older_copy_with_another_ca(&w.store);
    assert!(!w.store.verify_access().unwrap().is_ok());
    assert!(w.refusal_file().exists());
    let w = w.restart();
    let report = w.store.verify_access().unwrap();
    assert!(report.failed_rows.is_empty(), "the planted row verifies");
    let RefusalKind::Finding { cas_differ, .. } = report.refusal.as_ref().unwrap().kind else {
        panic!("expected a finding");
    };
    assert!(cas_differ);
    assert!(report.advice().contains("and its CAs differ too"));
    assert!(matches!(
        w.store
            .accept_access(report.generation.unwrap(), &report.fingerprint()),
        Err(AccessError::CaRowsChanged)
    ));
    assert!(w.refusal_file().exists(), "nothing was accepted");
}

#[test]
fn accept_when_the_file_cannot_be_deleted_still_accepts_and_warns() {
    let (w, _, _) = older_copy_swapped_in();
    notice_by_change(&w);
    let w = w.restart();
    let report = w.store.verify_access().unwrap();
    // A directory with something in it cannot be removed as a file.
    std::fs::remove_file(w.refusal_file()).unwrap();
    std::fs::create_dir(w.refusal_file()).unwrap();
    std::fs::write(w.refusal_file().join("keep"), b"x").unwrap();
    let generation = w
        .store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    let warning = w.store.take_refusal_file_warning().unwrap();
    assert!(
        warning.starts_with("warning: ") && warning.contains("could not be deleted"),
        "{warning}"
    );
    assert!(warning.contains("will refuse this data again after the next unseal"));
    assert_eq!(w.store.take_refusal_file_warning(), None);
    assert!(matches!(
        w.store.access_status(),
        AccessStatus::Verified { generation: g } if g == generation
    ));
}

// ---- reset -----------------------------------------------------------------------------------

/// A store where variable `A` of repository `web` has an enabled lifecycle row, and its
/// older complete copy (with the row enabled) is swapped in after the row was disabled.
#[test]
fn reset_after_a_restart_disables_the_older_lifecycle_rows() {
    use crate::lifecycle::{ExpirySpec, LifecycleChange};
    use crate::variables::TargetName;

    let w = world();
    let web = w.store.ensure_repository(&repo("web")).unwrap();
    w.store
        .set_variable(&Target::Repository(web), &var("A"), &val("a"), false)
        .unwrap();
    let target = TargetName::Repository(repo("web"));
    w.store
        .set_variable_lifecycle_as(
            &seraf_auth::audit::Actor::Container,
            &target,
            &var("A"),
            &LifecycleChange {
                expiry: ExpirySpec::Days(30),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    exec(
        &w.store,
        &format!("{KEEP_OLDER}; CREATE TEMP TABLE old_lc AS SELECT * FROM variable_lifecycle"),
    );
    w.store
        .set_variable_lifecycle_as(
            &seraf_auth::audit::Actor::Container,
            &target,
            &var("A"),
            &LifecycleChange {
                enabled: Some(false),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    exec(
        &w.store,
        &format!(
            "{PUT_OLDER_BACK}; DELETE FROM variable_lifecycle; \
             INSERT INTO variable_lifecycle SELECT * FROM old_lc"
        ),
    );
    // The older copy has the row enabled. The server notices, and a restart keeps the refusal.
    assert!(!w.store.verify_access().unwrap().is_ok());
    let w = w.restart();
    let report = failed_report(&w.store);
    assert!(report.failed_rows.is_empty() && report.set_mac_ok);

    let outcome = w.store.reset_access().unwrap();
    assert!(outcome.lifecycle_kept.is_empty(), "{outcome:?}");
    assert_eq!(outcome.lifecycle_disabled, ["variable:repository:web::A"]);
    let row = w.store.variable_lifecycle(&target, &var("A")).unwrap();
    assert!(!row.enabled, "the older copy must not bring the row back");
    assert!(!w.refusal_file().exists());
}

#[test]
fn reset_keeps_the_lifecycle_rows_when_the_data_is_exactly_the_verified_data() {
    use crate::lifecycle::{ExpirySpec, LifecycleChange};
    use crate::variables::TargetName;

    let w = world();
    let web = w.store.ensure_repository(&repo("web")).unwrap();
    w.store
        .set_variable(&Target::Repository(web), &var("A"), &val("a"), false)
        .unwrap();
    let target = TargetName::Repository(repo("web"));
    w.store
        .set_variable_lifecycle_as(
            &seraf_auth::audit::Actor::Container,
            &target,
            &var("A"),
            &LifecycleChange {
                expiry: ExpirySpec::Days(30),
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    // Noticed by a change in the integrity row that is then undone: the data is back.
    exec(
        &w.store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    assert!(!w.store.verify_access().unwrap().is_ok());
    exec(
        &w.store,
        "UPDATE access_integrity SET generation = generation - 5",
    );
    let w = w.restart();
    let report = w.store.verify_access().unwrap();
    // Still refused, although it is the verified data.
    assert!(report.refused && !report.is_ok());
    assert!(matches!(
        report.refusal.as_ref().unwrap().kind,
        RefusalKind::Finding {
            is_verified_data: true,
            ..
        }
    ));
    let outcome = w.store.reset_access().unwrap();
    assert_eq!(outcome.lifecycle_kept, ["variable:repository:web::A"]);
    assert!(outcome.lifecycle_disabled.is_empty());
}

#[test]
fn reset_after_a_restart_deletes_a_ca_that_is_not_in_the_file() {
    let w = world();
    plant_older_copy_with_another_ca(&w.store);
    assert!(!w.store.verify_access().unwrap().is_ok());
    let w = w.restart();
    let outcome = w.store.reset_access().unwrap();
    assert_eq!(outcome.dropped_cas, [1]);
    assert_eq!(w.store.ca_records().unwrap(), vec![]);
    assert!(!w.refusal_file().exists());
    assert!(matches!(
        w.store.access_status(),
        AccessStatus::Verified { .. }
    ));
}

#[test]
fn reset_after_a_restart_keeps_the_cas_that_are_in_the_file() {
    let (w, _, _) = older_copy_swapped_in();
    notice_by_change(&w);
    let w = w.restart();
    let outcome = w.store.reset_access().unwrap();
    assert!(outcome.dropped_cas.is_empty(), "{outcome:?}");
    assert_eq!(w.store.ca_records().unwrap().len(), 1);
}

// ---- init, restore, rekey and the other commands ---------------------------------------------

#[test]
fn init_removes_a_file_left_by_an_earlier_database() {
    let dir = private_dir();
    let path = dir.path().join("seraf.db");
    let leftover = refusal::path_for(&path);
    std::fs::write(&leftover, b"left behind").unwrap();
    let store = Store::open(&path).unwrap();
    store
        .initialize(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    assert!(!leftover.exists());
    store.seal();
    store.unseal(&pass()).unwrap();
    assert!(!matches!(store.access_status(), AccessStatus::Failed(_)));
}

#[test]
fn restore_removes_a_file_left_beside_the_target_and_makes_none() {
    let w = world();
    let out = private_dir();
    std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (backup, _) = w.store.backup_into(out.path(), false).unwrap();
    // A normal restore into a new volume makes no file.
    let volume = private_dir();
    let target = volume.path().join("seraf.db");
    crate::restore(&mut std::fs::File::open(&backup).unwrap(), &target).unwrap();
    assert!(!refusal::path_for(&target).exists());
    // A file left where the database was deleted is removed.
    let volume = private_dir();
    let target = volume.path().join("seraf.db");
    std::fs::write(refusal::path_for(&target), b"left behind").unwrap();
    crate::restore(&mut std::fs::File::open(&backup).unwrap(), &target).unwrap();
    assert!(!refusal::path_for(&target).exists());
}

#[test]
fn a_rekey_while_failed_is_refused_and_the_file_stays() {
    let (w, _, _) = older_copy_swapped_in();
    notice_by_change(&w);
    let new = Passphrase::from_bytes(b"another horse battery staple").unwrap();
    assert!(matches!(
        w.store.rekey(
            &pass(),
            &new,
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests()
        ),
        Err(StoreError::RekeyRefused(RekeyBlocker::AccessNotVerified))
    ));
    assert!(w.refusal_file().exists());
    assert_eq!(refused_audit_rows(&w.store).len(), 1);
}

#[test]
fn the_recovery_key_and_a_new_passphrase_keep_the_refusal() {
    let (w, _, verified) = older_copy_swapped_in();
    notice_by_change(&w);
    w.store.seal();
    let new = Passphrase::from_bytes(b"another horse battery staple").unwrap();
    w.store
        .recover(&w.recovery, &new, KdfParams::insecure_for_tests())
        .unwrap();
    let report = failed_report(&w.store);
    assert_eq!(finding_of(&report).1, verified);
    // The same master key: the facts are readable.
    w.store.seal();
    w.store.unseal(&new).unwrap();
    assert_eq!(finding_of(&failed_report(&w.store)).1, verified);
}

#[test]
fn an_older_database_from_before_a_rekey_is_refused_with_its_own_text() {
    let w = world();
    let before_rekey = w.dir.path().join("before-rekey.db");
    exec(&w.store, "PRAGMA wal_checkpoint(TRUNCATE)");
    std::fs::copy(&w.path, &before_rekey).unwrap();
    let new = Passphrase::from_bytes(b"another horse battery staple").unwrap();
    w.store
        .rekey(
            &pass(),
            &new,
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    // Noticed after the rekey: the file is written under the new master key.
    exec(
        &w.store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    assert!(!w.store.verify_access().unwrap().is_ok());
    assert!(w.file_text().contains("master-key 2\n"));
    let World {
        dir, path, store, ..
    } = w;
    drop(store);
    // The database from before the rekey comes back, with the file beside it.
    for suffix in ["-wal", "-shm"] {
        let mut name = path.clone().into_os_string();
        name.push(suffix);
        std::fs::remove_file(PathBuf::from(name)).ok();
    }
    std::fs::copy(&before_rekey, &path).unwrap();
    let store = reopen(&path);
    let report = store.verify_access().unwrap();
    let facts = report.refusal.as_ref().unwrap();
    assert!(matches!(
        facts.kind,
        RefusalKind::Unusable {
            later_key: Some((2, 1)),
            ..
        }
    ));
    // Deleted while the server runs, it comes back with what it says.
    std::fs::remove_file(refusal::path_for(&path)).unwrap();
    store.seal();
    store.unseal(&pass()).unwrap();
    let advice = store.verify_access().unwrap().advice();
    assert!(
        advice.contains(
            "says that this server last ran with master key 2, but the database uses master key 1"
        ),
        "{advice}"
    );
    drop(dir);
}

// ---- the texts ------------------------------------------------------------------------------

#[test]
fn the_next_step_after_a_restart_is_by_case() {
    // A restart with an older copy: the text with the generation verified last.
    let (w, old, verified) = older_copy_swapped_in();
    notice_by_change(&w);
    let w = w.restart();
    let report = w.store.verify_access().unwrap();
    let advice = report.advice();
    assert!(
        advice.starts_with(&format!(
            "this is not the data this server verified last (generation {verified}), so it may be an older copy that someone put back. The list of differences was lost at the last seal or restart"
        )),
        "{advice}"
    );
    assert_eq!(report.generation, Some(old));
    assert!(advice.contains(&report.fingerprint()));

    // The server stopped while `accept` was finishing: the data is above the generation
    // verified last.
    let w = world();
    let verified = generation(&w.store);
    set_generation(&w.store, verified + 1);
    assert!(!w.store.verify_access().unwrap().is_ok());
    set_generation(&w.store, verified + 2);
    let w = w.restart();
    let report = w.store.verify_access().unwrap();
    let advice = report.advice();
    assert_eq!(report.generation, Some(verified + 2));
    assert!(
        advice.starts_with(&format!(
            "the data has a higher generation than the data this server verified last (generation {verified}). That happens if the server stopped while `serafd access accept` or `serafd access reset` was finishing: then run `serafd access accept --generation {} --fingerprint ",
            verified + 2
        )),
        "{advice}"
    );
}

#[test]
fn the_next_step_while_running_depends_on_whether_the_finding_was_saved() {
    let (w, _, verified) = older_copy_swapped_in();
    notice_by_change(&w);
    let report = w.store.verify_access().unwrap();
    let advice = report.advice();
    assert!(
        advice.starts_with("the data verifies on its own, but it is not the data this server verified last, so it may be an older copy that someone put back. A seal or restart does not clear this, but the list of differences above is lost then, so save this output first. Stop whoever can write to the volume, then run `serafd access reset`"),
        "{advice}"
    );
    assert_eq!(finding_of(&report).1, verified);
    // With equal CA rows `accept` can work, so the text offers it.
    assert!(
        advice.contains("`serafd access accept --generation"),
        "{advice}"
    );
    assert!(!advice.contains("its CAs differ too"), "{advice}");
}

#[test]
fn the_next_step_while_running_names_the_cas_when_they_differ() {
    let w = world();
    let verified = generation(&w.store);
    plant_older_copy_with_another_ca(&w.store);
    let report = w.store.verify_access().unwrap();
    assert!(report.failed_rows.is_empty(), "the planted row verifies");
    assert!(
        report
            .differences_from_memory
            .as_ref()
            .is_some_and(|d| !d.is_empty())
    );
    let RefusalKind::Finding {
        cas_differ,
        verified_generation,
        ..
    } = report.refusal.as_ref().unwrap().kind
    else {
        panic!("expected a finding");
    };
    assert!(cas_differ);
    assert_eq!(verified_generation, verified);
    let advice = report.advice();
    assert!(
        advice.starts_with(&format!(
            "this is not the data this server verified last (generation {verified}), and its CAs differ too, so `serafd access accept` refuses it. First stop whoever can write to the volume"
        )),
        "{advice}"
    );
    assert!(!advice.contains("access accept --generation"), "{advice}");
    // What the text says is what the operation does.
    assert!(matches!(
        w.store
            .accept_access(report.generation.unwrap(), &report.fingerprint()),
        Err(AccessError::CaRowsChanged)
    ));
}

#[test]
fn the_file_from_a_database_that_is_empty_of_cas_still_works() {
    // A store with no CA yet: the finding has no `verified-ca` lines.
    let dir = private_dir();
    let path = dir.path().join("seraf.db");
    let store = file_store(&path);
    store
        .create_identity(&n("r1"), IdentityKind::Runner)
        .unwrap();
    let verified = generation(&store);
    set_generation(&store, verified + 1);
    assert!(!store.verify_access().unwrap().is_ok());
    let text = std::fs::read_to_string(refusal::path_for(&path)).unwrap();
    assert!(!text.contains("verified-ca"));
    drop(store);
    let store = reopen(&path);
    assert_eq!(finding_of(&failed_report(&store)).1, verified);
}

// ---- the log ----------------------------------------------------------------------------------

static LOG: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
static LOG_ONCE: std::sync::Once = std::sync::Once::new();

struct LogWriter;

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogWriter {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> LogWriter {
        LogWriter
    }
}

/// Everything logged so far by every test, after `run`. One global subscriber: a subscriber
/// set for one thread would miss a call site that another test registered first. Tests look
/// for lines with their own directory in them.
fn logged(run: impl FnOnce()) -> String {
    LOG_ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer(LogWriter)
                .finish(),
        );
    });
    run();
    String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned()
}

#[test]
fn the_log_lines_say_what_is_saved_and_name_only_the_generation_verified_last() {
    let (w, _, verified) = older_copy_swapped_in();
    let path = w.refusal_file();
    let saved = logged(|| notice_by_change(&w));
    assert!(
        saved.contains(&format!(
            "access data changed behind the server's back: the runner API refuses every call; generation {verified} was verified last; this is saved in {}, so a restart does not clear it; run serafd access verify",
            path.display()
        )),
        "{saved}"
    );
    // At unseal.
    w.store.seal();
    let at_unseal = logged(|| w.store.unseal(&pass()).unwrap());
    assert!(
        at_unseal.contains(&format!(
            "access data refused: on {} UTC this server noticed that it was not the data it verified last (generation {verified}): the runner API refuses every call; run serafd access verify",
            format_utc(finding_of(&failed_report(&w.store)).0)
        )),
        "{at_unseal}"
    );
    // An unusable file.
    w.store.seal();
    std::fs::write(&path, b"").unwrap();
    let unusable = logged(|| w.store.unseal(&pass()).unwrap());
    assert!(
        unusable.contains(&format!(
            "access data refused: {} exists but cannot be used (it is damaged or was cut off): the runner API refuses every call; run serafd access verify",
            path.display()
        )),
        "{unusable}"
    );
}

#[test]
fn the_log_says_when_the_finding_could_not_be_saved_and_when_it_is_saved_later() {
    let (w, _, verified) = older_copy_swapped_in();
    std::fs::create_dir(w.refusal_file()).unwrap();
    let failed = logged(|| notice_by_change(&w));
    assert!(
        failed.contains(&format!(
            "generation {verified} was verified last; this could not be saved ("
        )) && failed.contains(
            "): do not seal or restart the server; free disk space or repair the data volume, then run serafd access verify"
        ),
        "{failed}"
    );
    std::fs::remove_dir(w.refusal_file()).unwrap();
    let later = logged(|| {
        w.store.verify_access().unwrap();
    });
    assert!(
        later.contains(&format!(
            "the refusal of the access data is now saved in {}",
            w.refusal_file().display()
        )),
        "{later}"
    );
}

#[test]
fn init_says_when_it_removes_a_leftover_file() {
    let dir = private_dir();
    let path = dir.path().join("seraf.db");
    std::fs::write(refusal::path_for(&path), b"left behind").unwrap();
    let log = logged(|| {
        let store = Store::open(&path).unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
    });
    assert!(
        log.contains(&format!(
            "removed {}, left behind by an earlier database",
            refusal::path_for(&path).display()
        )),
        "{log}"
    );
}

/// A world whose finding is in the file, opened again with the older copy in the database.
fn restarted_with_finding() -> World {
    let (w, _, _) = older_copy_swapped_in();
    notice_by_change(&w);
    w.restart()
}

#[test]
fn an_unusable_file_deleted_while_the_server_runs_is_made_again() {
    let (w, _, _) = older_copy_swapped_in();
    notice_by_change(&w);
    std::fs::write(w.refusal_file(), b"cut off").unwrap();
    // As after a crash: nothing writes the facts back.
    let World {
        dir,
        path,
        store,
        cert,
        recovery,
    } = w;
    store.set_refusal_fault(Some(RefusalFault::BeforeCreate), false);
    drop(store);
    std::fs::write(refusal::path_for(&path), b"").unwrap();
    let store = reopen(&path);
    let w = World {
        dir,
        path,
        store,
        cert,
        recovery,
    };
    let unusable = |w: &World| {
        matches!(
            failed_report(&w.store).refusal.unwrap().kind,
            RefusalKind::Unusable { .. }
        )
    };
    assert!(unusable(&w));
    for by_seal in [true, false] {
        std::fs::remove_file(w.refusal_file()).unwrap();
        if by_seal {
            w.store.seal();
        } else {
            w.store.verify_access().unwrap();
        }
        assert!(w.refusal_file().exists());
        w.store.seal();
        w.store.unseal(&pass()).unwrap();
        assert!(unusable(&w), "still refused");
        assert!(w.store.authenticate(&w.cert, T0 + 5, peer()).is_err());
    }
    // It cannot be made again: the text says not to restart.
    std::fs::remove_file(w.refusal_file()).unwrap();
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeCreate), false);
    let advice = w.store.verify_access().unwrap().advice();
    assert!(advice.contains("do not seal or restart"), "{advice}");
    w.store.set_refusal_fault(None, false);
    let advice = w.store.verify_access().unwrap().advice();
    assert!(!advice.contains("do not seal or restart"), "{advice}");
}

#[test]
fn after_a_restart_verify_says_when_the_finding_is_no_longer_saved() {
    let w = restarted_with_finding();
    std::fs::remove_file(w.refusal_file()).unwrap();
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeCreate), false);
    let advice = w.store.verify_access().unwrap().advice();
    assert!(
        advice.contains("This finding could not be saved") && advice.contains("do not seal or"),
        "{advice}"
    );
    w.store.set_refusal_fault(None, false);
    let advice = w.store.verify_access().unwrap().advice();
    assert!(!advice.contains("could not be saved"), "{advice}");
    assert!(w.refusal_file().exists());
}

/// A world where variable `A` was disabled after the older copy was taken. In that copy `A`
/// has an expiry (`has_row`) or no lifecycle row.
fn disabled_since_the_older_copy(has_row: bool) -> (World, crate::variables::TargetName) {
    use crate::lifecycle::{ExpirySpec, LifecycleChange};
    let w = world();
    let web = w.store.ensure_repository(&repo("web")).unwrap();
    w.store
        .set_variable(&Target::Repository(web), &var("A"), &val("a"), false)
        .unwrap();
    let target = crate::variables::TargetName::Repository(repo("web"));
    let change = |change: &LifecycleChange| {
        w.store
            .set_variable_lifecycle_as(
                &seraf_auth::audit::Actor::Container,
                &target,
                &var("A"),
                change,
            )
            .unwrap();
    };
    if has_row {
        change(&LifecycleChange {
            expiry: ExpirySpec::Days(30),
            ..LifecycleChange::default()
        });
    }
    exec(
        &w.store,
        &format!("{KEEP_OLDER}; CREATE TEMP TABLE old_lc AS SELECT * FROM variable_lifecycle"),
    );
    change(&LifecycleChange {
        enabled: Some(false),
        ..LifecycleChange::default()
    });
    (w, target)
}

const LIFECYCLE_BACK: &str =
    "DELETE FROM variable_lifecycle; INSERT INTO variable_lifecycle SELECT * FROM old_lc";

#[test]
fn reset_after_a_restart_tells_to_check_every_variable() {
    let (w, _) = disabled_since_the_older_copy(false);
    exec(&w.store, &format!("{PUT_OLDER_BACK}; {LIFECYCLE_BACK}"));
    assert!(!w.store.verify_access().unwrap().is_ok());
    let w = w.restart();
    let outcome = w.store.reset_access().unwrap();
    assert!(outcome.lifecycle_disabled.is_empty());
    let notice = outcome.notice().unwrap();
    assert!(notice.contains("check every variable"), "{notice}");
    assert!(
        !notice.contains("ca show"),
        "the file proves the CA: {notice}"
    );
    // With verified data there is nothing to tell.
    assert_eq!(w.store.reset_access().unwrap().notice(), None);
}

#[test]
fn reset_does_not_trust_an_older_copy_put_in_after_a_failed_unseal() {
    let (w, target) = disabled_since_the_older_copy(true);
    w.store.seal();
    exec(
        &w.store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    w.store.unseal(&pass()).unwrap();
    exec(&w.store, &format!("{PUT_OLDER_BACK}; {LIFECYCLE_BACK}"));
    assert!(w.store.verify_access().unwrap().set_mac_ok);
    let outcome = w.store.reset_access().unwrap();
    assert!(outcome.lifecycle_kept.is_empty());
    assert_eq!(outcome.lifecycle_disabled.len(), 1);
    // The CA is kept, as after a restore, and the operator is told to check it.
    assert!(outcome.dropped_cas.is_empty());
    let notice = outcome.notice().unwrap();
    assert!(notice.contains("serafd ca show"), "{notice}");
    assert!(
        !w.store
            .variable_lifecycle(&target, &var("A"))
            .unwrap()
            .enabled
    );
}

#[test]
fn a_file_that_accept_could_not_delete_is_deleted_later_but_never_a_new_finding() {
    for how in ["verify", "reset", "seal"] {
        let w = restarted_with_finding();
        let bytes = std::fs::read(w.refusal_file()).unwrap();
        let report = w.store.verify_access().unwrap();
        std::fs::remove_file(w.refusal_file()).unwrap();
        std::fs::create_dir(w.refusal_file()).unwrap();
        w.store
            .accept_access(report.generation.unwrap(), &report.fingerprint())
            .unwrap();
        assert!(w.store.take_refusal_file_warning().is_some());
        std::fs::remove_dir(w.refusal_file()).unwrap();
        std::fs::write(w.refusal_file(), &bytes).unwrap();
        match how {
            "verify" => drop(w.store.verify_access().unwrap()),
            "reset" => drop(w.store.reset_access().unwrap()),
            _ => drop(w.store.seal()),
        }
        assert!(!w.refusal_file().exists(), "{how}");
    }
    // A new finding after the failed delete stays.
    let w = restarted_with_finding();
    let report = w.store.verify_access().unwrap();
    std::fs::remove_file(w.refusal_file()).unwrap();
    std::fs::create_dir(w.refusal_file()).unwrap();
    w.store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    std::fs::remove_dir(w.refusal_file()).unwrap();
    exec(&w.store, KEEP_OLDER);
    w.store
        .create_identity(&n("newer"), IdentityKind::Runner)
        .unwrap();
    exec(&w.store, PUT_OLDER_BACK);
    notice_by_change(&w);
    w.store.verify_access().unwrap();
    w.store.seal();
    assert!(w.refusal_file().exists());
}

#[test]
fn a_finding_that_is_not_saved_is_told_first_even_if_rows_fail() {
    let (w, _, _) = older_copy_swapped_in();
    w.store
        .set_refusal_fault(Some(RefusalFault::BeforeCreate), false);
    // Half of the older copy: the rows no longer fit the set.
    exec(
        &w.store,
        "UPDATE access_integrity SET generation = generation + 7",
    );
    notice_by_change(&w);
    let report = w.store.verify_access().unwrap();
    assert!(!report.set_mac_ok);
    let advice = report.advice();
    assert!(advice.contains("do not seal or restart"), "{advice}");
}

// ---- the file itself is swapped while the server runs ----

/// What a swap does to the files of a running server.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Swap {
    /// The older file is written over the open one.
    InPlace,
    /// Only its first half is, so old and new pages are mixed.
    Half,
    /// Another file takes its place.
    Rename,
    /// The file is gone.
    Delete,
    /// Only the write-ahead log is replaced, by an empty file.
    Log,
    /// The write-ahead log is cut off in place, so it stays the same file.
    CutLog,
    /// A rollback journal is planted for the next open to play back.
    Journal,
    /// The same file, but reached through a link.
    Link,
    /// A link to itself.
    Loop,
}

/// A server whose database is big enough that SQLite's cache does not hold all of it, and an
/// older copy of the file from before `r1` was revoked.
fn big_world() -> (World, Vec<u8>) {
    let w = world();
    w.store
        .with_conn_raw(|c| {
            c.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000) \
                 INSERT INTO audit_log (created_at, actor, action, outcome, detail) \
                 SELECT 1, 'system', 'fill', 'success', hex(randomblob(700)) FROM n",
            )
        })
        .unwrap();
    w.store.with_conn_raw(crate::store::checkpoint);
    let older = std::fs::read(&w.path).unwrap();
    w.store.revoke_identity(&n("r1")).unwrap();
    (w, older)
}

/// A rollback journal that holds every page of `older` (format: the SQLite documentation).
fn hot_journal(older: &[u8]) -> Vec<u8> {
    const PAGE: usize = 4096;
    const NONCE: u32 = 7;
    let pages = u32::try_from(older.len() / PAGE).unwrap();
    let mut j = vec![0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    for n in [pages, NONCE, pages, 512, 4096] {
        j.extend(n.to_be_bytes());
    }
    j.resize(512, 0);
    for (i, page) in older.chunks(PAGE).enumerate() {
        j.extend((u32::try_from(i).unwrap() + 1).to_be_bytes());
        j.extend(page);
        let sum = (1..)
            .map(|k| PAGE.checked_sub(200 * k))
            .map_while(|at| at.filter(|at| *at > 0))
            .fold(NONCE, |sum, at| sum.wrapping_add(u32::from(page[at])));
        j.extend(sum.to_be_bytes());
    }
    j
}

fn swap(w: &World, older: &[u8], how: Swap) {
    use std::os::unix::fs::FileExt;
    let beside = w.dir.path().join("other");
    // Opening the database by its path and closing it would drop the server's own locks, but
    // this process is also the attacker here.
    let write = |bytes: &[u8]| {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&w.path)
            .unwrap();
        f.write_all_at(bytes, 0).unwrap();
    };
    match how {
        Swap::InPlace => {
            w.store.with_conn_raw(crate::store::checkpoint);
            write(older);
        }
        Swap::Half => {
            w.store.with_conn_raw(crate::store::checkpoint);
            write(&older[..older.len() / 2 / 4096 * 4096]);
        }
        Swap::Rename => {
            std::fs::write(&beside, older).unwrap();
            std::fs::rename(&beside, &w.path).unwrap();
        }
        Swap::Delete => std::fs::remove_file(&w.path).unwrap(),
        Swap::CutLog => std::fs::OpenOptions::new()
            .write(true)
            .open(w.dir.path().join("seraf.db-wal"))
            .unwrap()
            .set_len(0)
            .unwrap(),
        Swap::Journal => {
            std::fs::write(w.dir.path().join("seraf.db-journal"), hot_journal(older)).unwrap();
        }
        Swap::Link => {
            std::fs::rename(&w.path, &beside).unwrap();
            std::os::unix::fs::symlink("other", &w.path).unwrap();
        }
        Swap::Loop => {
            std::fs::remove_file(&w.path).unwrap();
            std::os::unix::fs::symlink("seraf.db", &w.path).unwrap();
        }
        Swap::Log => {
            std::fs::write(&beside, b"").unwrap();
            std::fs::rename(&beside, w.dir.path().join("seraf.db-wal")).unwrap();
        }
    }
}

fn refused(store: &Store) -> bool {
    matches!(store.access_status(), AccessStatus::Failed(_))
}

#[test]
fn verify_notices_a_file_that_was_swapped_while_the_server_runs() {
    for how in [
        Swap::InPlace,
        Swap::Rename,
        Swap::Delete,
        Swap::Log,
        Swap::CutLog,
        Swap::Journal,
        Swap::Link,
        Swap::Loop,
    ] {
        let (w, older) = big_world();
        assert!(w.store.verify_access().unwrap().is_ok(), "{how:?}");
        // So that the log holds something again.
        w.store
            .create_identity(&n("later"), IdentityKind::Runner)
            .unwrap();
        swap(&w, &older, how);
        let report = w.store.verify_access().unwrap();
        assert!(!report.is_ok(), "{how:?}");
        assert!(refused(&w.store), "{how:?}");
        assert!(refusal::path_for(&w.path).exists(), "{how:?}");
        let next = match how {
            Swap::InPlace => "it may be an older copy",
            Swap::CutLog => "is damaged",
            Swap::Log => "is not the write-ahead log this server opened",
            Swap::Journal => "do not restart the server on this volume",
            _ => "is not the file this server opened",
        };
        assert!(
            report.advice().contains(next),
            "{how:?}: {}",
            report.advice()
        );
    }
}

#[test]
fn a_seal_notices_a_swap_so_that_a_restart_refuses_the_older_copy() {
    for how in [Swap::InPlace, Swap::Rename, Swap::CutLog, Swap::Journal] {
        let (w, older) = big_world();
        swap(&w, &older, how);
        assert!(!refused(&w.store), "{how:?}: nothing looked yet");
        w.store.seal();
        // A killed process: its log is not folded in by a close.
        std::mem::forget(w.store);
        let files = w.dir.path().join("restart");
        std::fs::create_dir(&files).unwrap();
        for name in [
            "seraf.db",
            "seraf.db-wal",
            "seraf.db-journal",
            "seraf.db-access-refused",
        ] {
            let _ = std::fs::copy(w.dir.path().join(name), files.join(name));
        }
        let store = reopen(&files.join("seraf.db"));
        assert!(refused(&store), "{how:?}");
        assert!(
            store.authenticate(&w.cert, T0 + 10, peer()).is_err(),
            "{how:?}"
        );
    }
}

#[test]
fn a_mix_of_old_and_new_pages_is_never_used_without_a_word() {
    let (w, older) = big_world();
    swap(&w, &older, Swap::Half);
    // The server goes on and writes from its cache into the swapped file.
    let _ = w.store.create_identity(&n("later"), IdentityKind::Runner);
    w.store.with_conn_raw(crate::store::checkpoint);
    let same = w.store.verify_access().is_ok_and(|r| r.is_ok());
    assert!(!same);
    assert!(refused(&w.store));
    w.store.seal();
    let _ = w.store.unseal(&pass());
    assert!(refused(&w.store));
}

#[test]
fn nothing_writes_to_a_file_that_was_replaced() {
    let (w, older) = big_world();
    swap(&w, &older, Swap::Rename);
    // A change would be lost at the next restart.
    assert!(matches!(
        w.store.create_identity(&n("x"), IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    let report = w.store.verify_access().unwrap();
    // Accept and reset would delete the saved refusal, which guards the file at the path.
    assert!(matches!(
        w.store
            .accept_access(report.generation.unwrap(), &report.fingerprint()),
        Err(AccessError::Store(StoreError::File(_)))
    ));
    assert!(matches!(
        w.store.reset_access(),
        Err(AccessError::Store(StoreError::File(_)))
    ));
    assert!(refusal::path_for(&w.path).exists());
    // The open file is the last one with the right data, and a backup still gets it out.
    let out = private_dir();
    let (_, summary) = w.store.backup_into(out.path(), false).unwrap();
    assert_eq!(summary.generation, report.generation);
}

#[test]
fn backup_and_rekey_read_the_file_too() {
    for rekey in [false, true] {
        let (w, older) = big_world();
        swap(&w, &older, Swap::InPlace);
        if rekey {
            notice_by_rekey(&w);
        } else {
            notice_by_backup(&w);
        }
        assert!(refused(&w.store));
        assert!(refusal::path_for(&w.path).exists());
    }
}

#[test]
fn a_file_that_is_no_database_any_more_is_refused_and_verify_says_so() {
    let (w, older) = big_world();
    let garbage = vec![0x5a; older.len()];
    swap(&w, &garbage, Swap::InPlace);
    let report = w.store.verify_access().unwrap();
    assert!(matches!(
        report.file_problem,
        Some(FileProblem::Unreadable(_))
    ));
    assert!(report.advice().contains("restore a backup"));
    assert!(refused(&w.store));
}

#[test]
fn the_checks_leave_an_untouched_server_alone() {
    let (w, _) = big_world();
    for _ in 0..3 {
        assert!(w.store.verify_access().unwrap().is_ok());
        let out = private_dir();
        w.store.backup_into(out.path(), false).unwrap();
        w.store.seal();
        w.store.unseal(&pass()).unwrap();
        w.store
            .create_identity(
                &n(&format!("x{}", generation(&w.store))),
                IdentityKind::Runner,
            )
            .unwrap();
    }
    assert!(!refusal::path_for(&w.path).exists());
}

#[test]
fn a_seal_leaves_nothing_in_the_log_whose_loss_would_bring_back_older_data() {
    let (w, _) = big_world();
    let log = w.dir.path().join("seraf.db-wal");
    assert!(std::fs::metadata(&log).unwrap().len() > 0);
    w.store.seal();
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
}

#[test]
fn status_compares_with_the_file() {
    let (w, older) = big_world();
    assert!(w.store.check_access_file().unwrap());
    swap(&w, &older, Swap::InPlace);
    assert!(!w.store.check_access_file().unwrap());
    assert!(refused(&w.store));
    // Refused already, or sealed: nothing to compare.
    assert!(w.store.check_access_file().unwrap());
    w.store.seal();
    assert!(w.store.check_access_file().unwrap());
}

#[test]
fn a_database_behind_a_link_is_not_opened_so_a_saved_refusal_is_not_lost() {
    let (w, _, _) = older_copy_swapped_in();
    notice_by_verify(&w);
    swap(&w, &[], Swap::Link);
    assert!(!w.store.verify_access().unwrap().is_ok());
    w.store.seal();
    assert!(matches!(
        Store::open(&w.path),
        Err(StoreError::DatabaseIsLink(_))
    ));
    // Back in its place, it is refused as before.
    drop(w.store);
    std::fs::rename(w.dir.path().join("other"), &w.path).unwrap();
    assert!(refused(&reopen(&w.path)));
}

#[test]
fn a_planted_journal_would_bring_the_older_copy_back() {
    // Proves that the journal of these tests is one that SQLite plays back.
    let (w, older) = big_world();
    w.store.seal();
    drop(w.store);
    std::fs::write(w.dir.path().join("seraf.db-journal"), hot_journal(&older)).unwrap();
    let store = reopen(&w.path);
    assert!(store.authenticate(&w.cert, T0 + 10, peer()).is_ok());
    assert!(!w.dir.path().join("seraf.db-journal").exists());
}

#[test]
fn a_journal_left_from_before_the_start_is_removed_and_does_not_refuse() {
    let (w, _) = big_world();
    drop(w.store);
    let journal = w.dir.path().join("seraf.db-journal");
    std::fs::write(&journal, b"left over").unwrap();
    let store = reopen(&w.path);
    assert!(!journal.exists());
    assert!(store.verify_access().unwrap().is_ok());
}

#[test]
fn changes_that_a_restart_would_lose_are_refused() {
    let (w, older) = big_world();
    w.store
        .set_variable(&Target::Global, &var("A"), &val("a"), false)
        .unwrap();
    swap(&w, &older, Swap::Rename);
    let new = Passphrase::from_bytes(b"another horse battery staple").unwrap();
    let lost = |r: Result<(), StoreError>| matches!(r, Err(StoreError::File(_)));
    assert!(lost(w.store.change_passphrase(
        &pass(),
        &new,
        KdfParams::insecure_for_tests()
    )));
    assert!(lost(w.store.ensure_repository(&repo("new")).map(|_| ())));
    // A new version of a variable that exists needs no access data, and is lost as well.
    assert!(matches!(
        w.store
            .set_variable(&Target::Global, &var("A"), &val("b"), false),
        Err(StoreError::File(_))
    ));
    // Passphrase and data are as before.
    w.store.seal();
    w.store.unseal(&pass()).unwrap();
}

#[test]
fn several_backups_after_a_replaced_file_make_one_finding() {
    let (w, older) = big_world();
    swap(&w, &older, Swap::Rename);
    let entries = || -> i64 {
        w.store.with_conn_raw(|c| {
            c.query_row(
                "SELECT count(*) FROM audit_log WHERE action = 'access.refused'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        })
    };
    // The open file changes too, so the backups are refused.
    w.store
        .with_conn_raw(|c| c.execute_batch("UPDATE access_integrity SET generation = 1"))
        .unwrap();
    for _ in 0..3 {
        let out = private_dir();
        assert!(w.store.backup_into(out.path(), false).is_err());
    }
    assert_eq!(entries(), 1);
}

#[test]
fn a_file_that_took_the_place_of_the_database_is_not_damaged_by_the_old_log() {
    let (w, _) = big_world();
    // A whole, different database, as a restore by hand would put there.
    let other = world();
    other.store.seal();
    drop(other.store);
    let good = std::fs::read(&other.path).unwrap();
    swap(&w, &good, Swap::Rename);
    assert!(!w.store.check_access_file().unwrap());
    let log = w.dir.path().join("seraf.db-wal");
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
    let out = private_dir();
    w.store.backup_into(out.path(), false).unwrap();
    w.store.seal();
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
    // A backup while sealed writes to the log too, and the stop seals once more.
    let out = private_dir();
    w.store.backup_into(out.path(), false).unwrap();
    w.store.seal();
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
    drop(w.store);
    // The file opens, and the saved refusal still guards it.
    assert!(refused(&reopen(&w.path)));
}

#[test]
fn a_folder_link_that_is_pointed_at_an_older_copy_is_noticed() {
    let (w, older) = big_world();
    w.store.seal();
    drop(w.store);
    let older_dir = w.dir.path().join("older");
    std::fs::create_dir(&older_dir).unwrap();
    std::fs::write(older_dir.join("seraf.db"), &older).unwrap();
    let link = w.dir.path().join("data");
    std::os::unix::fs::symlink(w.dir.path(), &link).unwrap();
    let path = link.join("seraf.db");
    let store = reopen(&path);
    assert!(store.verify_access().unwrap().is_ok());
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&older_dir, &link).unwrap();
    assert!(!store.check_access_file().unwrap());
    store.seal();
    drop(store);
    assert!(refused(&reopen(&path)));
}

// ---- a reset that is refused leaves the saved refusal as it is -------------------------------

#[test]
fn a_refused_reset_leaves_the_saved_refusal_and_a_later_reset_removes_it() {
    use super::reset_keeps_cases::{damaged_rows_sql, stored_variables_sql};
    let (w, _old, _verified) = older_copy_swapped_in();
    notice_by_change(&w);
    let w = w.restart();
    assert!(w.refusal_file().exists());
    let before = std::fs::read(w.refusal_file()).unwrap();
    // More settings to keep than the limit allows.
    w.store.ensure_repository(&repo("web")).unwrap();
    let count = u32::try_from(crate::access::ops::MAX_RESET_UNREADABLE).unwrap() + 1;
    exec(&w.store, &stored_variables_sql(count));
    exec(&w.store, &damaged_rows_sql(count));
    let err = w.store.reset_access().unwrap_err();
    assert!(
        matches!(err, AccessError::ResetWouldDropSettings),
        "{err:?}"
    );
    assert_eq!(std::fs::read(w.refusal_file()).unwrap(), before);
    // With the extra rows gone, the reset goes through and the saved refusal is removed.
    exec(&w.store, "DELETE FROM variable_lifecycle");
    w.store.reset_access().unwrap();
    assert!(!w.refusal_file().exists());
}
