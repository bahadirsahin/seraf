//! The planned CA rollover, the store side (ADR 0023, section 1): `ca rotate`, readiness,
//! `ca activate` with the destruction of the old key, and the deletion of the retired CA.
//!
//! Time is injected: readiness takes `now` as a parameter. Only the rotate commit time
//! comes from the store's own clock, so every other time here is relative to it.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use common::{edit, new_db, params, pass, recovery, reopen};
use rusqlite::Connection;
use seraf_core::{IdentityKind, IdentityName};
use seraf_store::{
    AccessError, AccessStatus, AuditOutcome, CaActivatePins, CaInvariant, CaKey, CaRecord,
    CaReplacePins, CaState, IdentityStatus, KdfParams, NewCertificate, Passphrase,
    PresentedCertificate, Store, ca_certificate_fingerprint,
};

const DAY: i64 = 86_400;
const HOUR: i64 = 3600;

fn peer() -> std::net::SocketAddr {
    "127.0.0.1:4000".parse().unwrap()
}

fn iname(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

fn der(id: u32) -> Vec<u8> {
    vec![0x30, 0x03, id.to_le_bytes()[0]]
}

fn record(id: u32, state: CaState) -> CaRecord {
    CaRecord {
        ca_id: id,
        state,
        cert_der: der(id),
        // The store ignores this for a next CA: it takes the commit time itself.
        created_at: 1,
    }
}

fn ca_key(id: u32) -> CaKey {
    CaKey::new(vec![0xa0 + id.to_le_bytes()[0]; 64])
}

fn real_now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn rp(old: &[u32], new: u32) -> CaReplacePins {
    CaReplacePins {
        old: old.iter().map(|i| (*i, format!("sha256:pin{i}"))).collect(),
        new: format!("sha256:pin{new}"),
    }
}

fn ap(ids: &[u32]) -> CaActivatePins {
    CaActivatePins {
        pins: ids.iter().map(|i| (*i, format!("sha256:pin{i}"))).collect(),
    }
}

fn open_new(path: &Path) -> Store {
    let store = Store::open(path).unwrap();
    store
        .initialize(&pass(), &recovery(), KdfParams::insecure_for_tests())
        .unwrap();
    store
}

/// A new identity that enrolls with one certificate.
fn enroll_at(
    store: &Store,
    name: &str,
    serial: u8,
    ca_id: u32,
    issued_at: i64,
    not_after: i64,
) -> seraf_store::IdentityInfo {
    store
        .create_identity(&iname(name), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &iname(name),
            [serial; 10],
            &[9; 32],
            IdentityKind::Runner,
            issued_at,
            // The store prunes tokens that ended long before its own clock.
            issued_at.max(real_now()) + 900,
        )
        .unwrap();
    store
        .complete_enrollment(
            [serial; 10],
            &NewCertificate {
                serial: [serial; 16],
                ca_id,
                issued_at,
                not_after,
            },
            issued_at,
            peer(),
        )
        .unwrap()
}

fn presented(
    info: &seraf_store::IdentityInfo,
    serial: u8,
    not_after: i64,
    ca_id: u32,
) -> PresentedCertificate {
    PresentedCertificate {
        identity: info.id,
        kind: info.kind,
        serial: [serial; 16],
        not_after,
        issuer_fingerprint: ca_certificate_fingerprint(&der(ca_id)),
    }
}

/// Renews `old` (a current certificate of CA 1) with `new_serial`, at `now`.
fn renew(
    store: &Store,
    info: &seraf_store::IdentityInfo,
    old: (u8, i64),
    new: (u8, i64, i64),
    now: i64,
) {
    let principal = store
        .authenticate(&presented(info, old.0, old.1, 1), now, peer())
        .unwrap();
    store
        .record_renewal(
            &principal,
            &NewCertificate {
                serial: [new.0; 16],
                ca_id: 1,
                issued_at: new.1,
                not_after: new.2,
            },
            now,
            peer(),
        )
        .unwrap();
}

fn use_cert(store: &Store, info: &seraf_store::IdentityInfo, serial: u8, not_after: i64, now: i64) {
    store
        .authenticate(&presented(info, serial, not_after, 1), now, peer())
        .unwrap();
}

fn generation(store: &Store) -> u64 {
    match store.access_status() {
        AccessStatus::Verified { generation } => generation,
        other => panic!("not verified: {other:?}"),
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn wal_of(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", path.display()))
}

fn blob_of(path: &Path, id: u32) -> Vec<u8> {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT key_blob FROM certificate_authorities WHERE ca_id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
}

fn events(store: &Store, action: &str) -> Vec<seraf_store::AuditEvent> {
    store
        .audit_events(1000)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == action)
        .collect()
}

fn failed_report(store: &Store) -> seraf_store::IntegrityReport {
    match store.access_status() {
        AccessStatus::Failed(r) => r,
        other => panic!("expected a failed check, got {other:?}"),
    }
}

/// What the tests need to know about a store in phase 1.
struct World {
    store: Store,
    path: PathBuf,
    dir: tempfile::TempDir,
    /// When the rotate committed.
    r: i64,
    /// `r1`'s first certificate (serial 1): issued before the rotate, from CA 1.
    r1: seraf_store::IdentityInfo,
    s1_not_after: i64,
}

impl World {
    /// Closes the store (the database is opened exclusively) and keeps the directory alive.
    fn close(self) -> (PathBuf, tempfile::TempDir) {
        drop(self.store);
        (self.path, self.dir)
    }
}

/// CA 1 active, `r1` enrolled (serial 1, issued ten days ago), an unused token for the
/// pending `p1`, then `ca rotate`: CA 2 is next.
fn rolled() -> World {
    let (dir, path) = new_db();
    let store = open_new(&path);
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    let old = real_now() - 10 * DAY;
    let s1_not_after = old + 30 * DAY;
    let r1 = enroll_at(&store, "r1", 1, 1, old, s1_not_after);
    store
        .create_identity(&iname("p1"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &iname("p1"),
            [0x42; 10],
            &[9; 32],
            IdentityKind::Runner,
            old,
            real_now() + DAY,
        )
        .unwrap();
    let outcome = store
        .ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &rp(&[1], 2))
        .unwrap();
    World {
        store,
        path,
        dir,
        r: outcome.rotated_at,
        r1,
        s1_not_after,
    }
}

/// Phase 1 where every certificate that was accepted before the rotate has been replaced:
/// `r1` renewed at `r + 4000` (serial 2) and used the new certificate at `r + 4001`. The
/// store is ready from `r + 4001 + 1 h`.
fn ready_world() -> (World, i64) {
    let w = rolled();
    let (issued, not_after) = (w.r + 4000, w.r + 4000 + 30 * DAY);
    renew(
        &w.store,
        &w.r1,
        (1, w.s1_not_after),
        (2, issued, not_after),
        issued,
    );
    use_cert(&w.store, &w.r1, 2, not_after, issued + 1);
    let ready = issued + 1 + HOUR;
    (w, ready)
}

// ---- rotate ----

#[test]
fn rotate_writes_the_row_with_its_key_context_generation_and_audit() {
    let (dir, path) = new_db();
    let store = open_new(&path);
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    let before = generation(&store);
    let plan = store.ca_rotate_plan().unwrap();
    assert_eq!(plan.cas.iter().map(|c| c.ca_id).collect::<Vec<_>>(), [1]);
    assert_eq!((plan.next_ca_id, plan.generation), (2, before));

    let started = real_now();
    let outcome = store
        .ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &rp(&[1], 2))
        .unwrap();
    assert_eq!((outcome.ca_id, outcome.generation), (2, before + 1));
    // The store took the commit time itself, not the 1 that the caller put in the record.
    assert!(outcome.rotated_at >= started && outcome.rotated_at <= real_now());
    let records = store.ca_records().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(
        (records[1].ca_id, records[1].state, records[1].created_at),
        (2, CaState::Next, outcome.rotated_at)
    );
    assert_eq!(generation(&store), before + 1);

    // Both keys open under their own numbers (the context is `lp8("ca-key") | ca_id`).
    let cas = store.cas().unwrap();
    assert_eq!(cas[0].1.as_bytes(), [0xa1; 64].as_slice());
    assert_eq!(cas[1].1.as_bytes(), [0xa2; 64].as_slice());

    let audit = events(&store, "ca.rotate");
    assert_eq!(audit.len(), 1);
    assert_eq!(
        (audit[0].actor.as_str(), audit[0].outcome),
        ("container", AuditOutcome::Success)
    );
    assert!(
        audit[0]
            .detail
            .contains("ca 2 sha256:pin2 created as the next CA")
    );
    assert!(audit[0].detail.contains("ca 1 sha256:pin1 stays active"));
    assert!(
        audit[0]
            .detail
            .contains(&format!("generation {}", before + 1))
    );
    assert!(!audit[0].detail.contains("a2a2a2a2"));

    // After a reopen everything verifies, and the next CA is still next.
    drop(store);
    let store = reopen(&path);
    assert!(store.verify_access().unwrap().is_ok());
    assert_eq!(generation(&store), before + 1);
    let records = store.ca_records().unwrap();
    assert_eq!(records[1].state, CaState::Next);
    assert_eq!(store.cas().unwrap()[1].1.as_bytes(), [0xa2; 64].as_slice());
    drop(dir);
}

#[test]
fn rotate_is_refused_in_each_state_that_breaks_a_rule() {
    // No CA.
    let (_dir, path) = new_db();
    let store = open_new(&path);
    assert!(matches!(store.ca_rotate_plan(), Err(AccessError::NoCa)));
    assert!(matches!(
        store.ca_rotate(&record(1, CaState::Next), &ca_key(1), &[], &rp(&[], 1)),
        Err(AccessError::NoCa)
    ));
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();

    // A request that is not a next CA with a certificate and a key.
    let mut empty = record(2, CaState::Next);
    empty.cert_der = Vec::new();
    for bad in [
        record(2, CaState::Active),
        record(2, CaState::Retired),
        record(0, CaState::Next),
        empty,
    ] {
        assert!(matches!(
            store.ca_rotate(&bad, &ca_key(2), &[1], &rp(&[1], 2)),
            Err(AccessError::CaRequestInvalid)
        ));
    }
    assert!(matches!(
        store.ca_rotate(
            &record(2, CaState::Next),
            &CaKey::new(Vec::new()),
            &[1],
            &rp(&[1], 2)
        ),
        Err(AccessError::CaRequestInvalid)
    ));
    // Not the numbers of the plan, or not the number after the highest.
    for (id, planned) in [(2_u32, vec![]), (2, vec![1, 2]), (3, vec![1]), (1, vec![1])] {
        assert!(
            matches!(
                store.ca_rotate(
                    &record(id, CaState::Next),
                    &ca_key(id),
                    &planned,
                    &rp(&planned, id)
                ),
                Err(AccessError::CaPlanChanged)
            ),
            "id {id} planned {planned:?}"
        );
    }
    assert_eq!(store.ca_records().unwrap().len(), 1);
    let before = generation(&store);
    store
        .ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &rp(&[1], 2))
        .unwrap();

    // A second rotate while a next CA exists, with the plan and without.
    assert!(matches!(
        store.ca_rotate_plan(),
        Err(AccessError::CaRolloverInProgress)
    ));
    assert!(matches!(
        store.ca_rotate(
            &record(3, CaState::Next),
            &ca_key(3),
            &[1, 2],
            &rp(&[1, 2], 3)
        ),
        Err(AccessError::CaRolloverInProgress)
    ));
    assert_eq!(generation(&store), before + 1, "nothing was written");
}

#[test]
fn rotate_is_refused_while_a_retired_ca_exists_and_says_until_when() {
    let (w, ready) = ready_world();
    w.store
        .ca_activate_at(&[1, 2], &ap(&[1, 2]), ready)
        .unwrap();
    let last = w.r + 4000 + 30 * DAY;
    // The newest record that names the retired CA ends at `last`; it is pruned 7 days later.
    match w.store.ca_rotate_plan() {
        Err(e @ AccessError::CaRetiredPresent { delete_after }) => {
            assert_eq!(delete_after, Some(last + 7 * DAY));
            let text = e.to_string();
            assert!(
                text.contains("run `serafd ca rotate` again after"),
                "{text}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        w.store.ca_rotate(
            &record(3, CaState::Next),
            &ca_key(3),
            &[1, 2],
            &rp(&[1, 2], 3)
        ),
        Err(AccessError::CaRetiredPresent { .. })
    ));
}

#[test]
fn a_rotate_deletes_a_retired_ca_that_no_record_names_in_the_same_transaction() {
    let (_dir, path) = new_db();
    let store = open_new(&path);
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    store
        .ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &rp(&[1], 2))
        .unwrap();
    store
        .ca_activate_at(&[1, 2], &ap(&[1, 2]), real_now())
        .unwrap();
    // CA 1 is retired and nothing names it, but no change has happened since.
    assert_eq!(store.ca_records().unwrap().len(), 2);
    let plan = store.ca_rotate_plan().unwrap();
    assert_eq!(plan.retired_to_delete, Some(1));
    assert_eq!(plan.next_ca_id, 3);
    let before = generation(&store);
    let outcome = store
        .ca_rotate(
            &record(3, CaState::Next),
            &ca_key(3),
            &[1, 2],
            &rp(&[1, 2], 3),
        )
        .unwrap();
    // One transaction: one generation, both audit entries with it.
    assert_eq!((outcome.ca_id, outcome.generation), (3, before + 1));
    assert_eq!(generation(&store), before + 1);
    let records = store.ca_records().unwrap();
    assert_eq!(
        records
            .iter()
            .map(|c| (c.ca_id, c.state))
            .collect::<Vec<_>>(),
        [(2, CaState::Active), (3, CaState::Next)]
    );
    for action in ["ca.delete", "ca.rotate"] {
        let tag = format!("generation {}", before + 1);
        let found: Vec<_> = events(&store, action)
            .into_iter()
            .filter(|e| e.detail.contains(&tag))
            .collect();
        assert_eq!(found.len(), 1, "{action}");
    }
    assert_eq!(events(&store, "ca.delete").len(), 1);
    assert!(
        events(&store, "ca.delete")[0]
            .detail
            .contains("ca 1 deleted")
    );
    assert_eq!(store.cas().unwrap().len(), 2);
    drop(store);
    assert!(reopen(&path).verify_access().unwrap().is_ok());
}

#[test]
fn every_rollover_refusal_says_what_to_do_next() {
    for e in [
        AccessError::CaRolloverInProgress,
        AccessError::CaRetiredPresent {
            delete_after: Some(1_800_000_000),
        },
        AccessError::CaRetiredPresent { delete_after: None },
        AccessError::CaNoNext,
        AccessError::CaNotReady {
            blocking: 2,
            ready_by: Some(1_800_000_000),
        },
        AccessError::CaNotReady {
            blocking: 1,
            ready_by: None,
        },
        AccessError::CaRequestInvalid,
        AccessError::CaSetDamaged(CaInvariant::KeyUnreadable),
    ] {
        let text = e.to_string();
        assert!(
            text.contains("`serafd") || text.contains("report a bug"),
            "{text}"
        );
        assert!(!text.contains("BEGIN") && !text.contains("PKCS"));
    }
    let ready = AccessError::CaNotReady {
        blocking: 2,
        ready_by: Some(1_800_000_000),
    }
    .to_string();
    assert!(ready.contains("serafd identity revoke") && ready.contains("wait until"));
    assert!(
        AccessError::CaSetDamaged(CaInvariant::KeyUnreadable)
            .to_string()
            .contains("serafd ca replace")
    );
    assert!(
        AccessError::CaNoNext
            .to_string()
            .contains("`serafd ca rotate`")
    );
}

// ---- readiness ----

/// Whether the store is ready at `now`, in a world where `r1` holds one certificate that
/// was issued at `r + issued_offset` and ends at `r + 30 days`.
fn ready_with_issue_offset(issued_offset: i64) -> bool {
    let (_dir, path) = new_db();
    let store = open_new(&path);
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    let r = store
        .ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &rp(&[1], 2))
        .unwrap()
        .rotated_at;
    enroll_at(&store, "r1", 1, 1, r + issued_offset, r + 30 * DAY);
    let plan = store.ca_activate_plan(r + 100).unwrap();
    assert_eq!(plan.rotated_at, r);
    assert_eq!(plan.ready, plan.blocking.is_empty());
    let activated = store.ca_activate_at(&[1, 2], &ap(&[1, 2]), r + 100);
    assert_eq!(
        plan.ready,
        activated.is_ok(),
        "the plan and the commit agree"
    );
    plan.ready
}

#[test]
fn the_readiness_boundary_is_one_hour_after_the_rotate() {
    assert!(!ready_with_issue_offset(HOUR - 1), "+1 h - 1 s blocks");
    assert!(ready_with_issue_offset(HOUR), "+1 h does not");
    assert!(!ready_with_issue_offset(-DAY), "an older one blocks");
    assert!(!ready_with_issue_offset(0));
    assert!(ready_with_issue_offset(HOUR + 1));
}

#[test]
fn the_plan_lists_the_blockers_and_the_latest_ready_date() {
    let w = rolled();
    let plan = w.store.ca_activate_plan(w.r + 100).unwrap();
    assert!(!plan.ready);
    assert_eq!(plan.blocking.len(), 1);
    assert_eq!(plan.blocking[0].identity, iname("r1"));
    assert_eq!(plan.blocking[0].not_after, w.s1_not_after);
    // In the first hour a certificate issued meanwhile still counts as old: the later time.
    assert!(w.s1_not_after < w.r + HOUR + 30 * DAY);
    assert_eq!(plan.ready_by, Some(w.r + HOUR + 30 * DAY));
    // After that hour the end of the blocking certificate alone.
    let later = w.store.ca_activate_plan(w.r + HOUR).unwrap();
    assert_eq!(later.ready_by, Some(w.s1_not_after));
    assert_eq!((plan.activate_ca_id, plan.retire_ca_id), (2, 1));
    assert_eq!(plan.generation, generation(&w.store));
    // The unused token of `p1` is listed: it is kept, its holder needs the new pin.
    assert_eq!(plan.unused_tokens, [(iname("p1"), "42".repeat(10))]);
    match w.store.ca_activate_at(&[1, 2], &ap(&[1, 2]), w.r + 100) {
        Err(e @ AccessError::CaNotReady { blocking, ready_by }) => {
            assert_eq!((blocking, ready_by), (1, Some(w.r + HOUR + 30 * DAY)));
            assert!(e.to_string().contains("serafd identity revoke"));
        }
        other => panic!("{other:?}"),
    }
    // Once the blocking certificate has ended, nothing blocks.
    let plan = w.store.ca_activate_plan(w.s1_not_after).unwrap();
    assert!(plan.ready && plan.blocking.is_empty() && plan.ready_by.is_none());
}

#[test]
fn a_previous_certificate_blocks_in_grace_and_with_an_unused_successor() {
    let w = rolled();
    let (issued, not_after) = (w.r + 4000, w.r + 4000 + 30 * DAY);
    renew(
        &w.store,
        &w.r1,
        (1, w.s1_not_after),
        (2, issued, not_after),
        issued,
    );
    // Serial 1 is previous and its successor was never used: the server still accepts it,
    // however much later it is.
    for now in [issued + 1, issued + 10 * DAY] {
        let plan = w.store.ca_activate_plan(now).unwrap();
        assert!(!plan.ready, "at {now}");
        assert_eq!(plan.blocking[0].identity, iname("r1"));
    }
    // The successor is used: serial 1 is in grace for an hour.
    let used = issued + 5000;
    use_cert(&w.store, &w.r1, 2, not_after, used);
    assert!(!w.store.ca_activate_plan(used + HOUR - 1).unwrap().ready);
    // After the grace the server refuses it, and the new certificate was issued after the
    // rotate came with the bundle: ready.
    assert!(w.store.ca_activate_plan(used + HOUR).unwrap().ready);
}

#[test]
fn revoked_replaced_and_expired_certificates_do_not_block() {
    // Revoked.
    let w = rolled();
    assert!(!w.store.ca_activate_plan(w.r + 100).unwrap().ready);
    w.store.revoke_identity(&iname("r1")).unwrap();
    assert!(w.store.ca_activate_plan(w.r + 100).unwrap().ready);
    let r1 = w
        .store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name == iname("r1"))
        .unwrap();
    assert_eq!(r1.status, IdentityStatus::Revoked);

    // Replaced: serial 1 was replaced by two renewals.
    let w = rolled();
    let (i2, n2) = (w.r + 4000, w.r + 4000 + 30 * DAY);
    renew(&w.store, &w.r1, (1, w.s1_not_after), (2, i2, n2), i2);
    let (i3, n3) = (w.r + 5000, w.r + 5000 + 30 * DAY);
    renew(&w.store, &w.r1, (2, n2), (3, i3, n3), i3);
    // Serial 2 is previous with an unused successor; it was issued after the cutoff, so it
    // does not block either.
    let plan = w.store.ca_activate_plan(i3 + 1).unwrap();
    assert!(plan.ready, "{:?}", plan.blocking);

    // Expired: it blocks until its last second.
    let w = rolled();
    let short = enroll_at(&w.store, "r2", 7, 1, w.r - DAY, w.r + 1000);
    let _ = short;
    let plan = w.store.ca_activate_plan(w.r + 999).unwrap();
    assert!(plan.blocking.iter().any(|b| b.identity == iname("r2")));
    let plan = w.store.ca_activate_plan(w.r + 1000).unwrap();
    assert!(plan.blocking.iter().all(|b| b.identity != iname("r2")));
    // r1 still blocks, and `ready_by` is the first-hour time (later than its end).
    assert_eq!(plan.ready_by, Some(w.r + HOUR + 30 * DAY));
}

#[test]
fn readiness_is_checked_again_at_commit_time() {
    let (w, ready) = ready_world();
    assert!(w.store.ca_activate_plan(ready).unwrap().ready);
    // A certificate issued on the old cycle after the plan, before the commit, blocks.
    enroll_at(&w.store, "late", 9, 1, w.r + 10, w.r + 30 * DAY);
    assert!(matches!(
        w.store.ca_activate_at(&[1, 2], &ap(&[1, 2]), ready),
        Err(AccessError::CaNotReady { blocking: 1, .. })
    ));
    assert_eq!(generation(&w.store), generation(&w.store));
    assert_eq!(w.store.ca_records().unwrap()[0].state, CaState::Active);
}

// ---- activate ----

#[test]
fn activate_swaps_the_states_destroys_the_key_and_keeps_the_tokens() {
    let (w, ready) = ready_world();
    let before = generation(&w.store);
    let outcome = w
        .store
        .ca_activate_at(&[1, 2], &ap(&[1, 2]), ready)
        .unwrap();
    assert_eq!(
        (
            outcome.generation,
            outcome.activated_ca_id,
            outcome.retired_ca_id
        ),
        (before + 1, 2, 1)
    );
    assert_eq!(generation(&w.store), before + 1);

    let records = w.store.ca_records().unwrap();
    assert_eq!((records[0].ca_id, records[0].state), (1, CaState::Retired));
    assert_eq!((records[1].ca_id, records[1].state), (2, CaState::Active));
    // Only CA 2 has a key now.
    let cas = w.store.cas().unwrap();
    assert_eq!(cas.len(), 1);
    assert_eq!(cas[0].1.as_bytes(), [0xa2; 64].as_slice());

    // The unused token is kept.
    assert!(w.store.enrollment_token([0x42; 10]).unwrap().is_some());
    // The audit entry names ids, not keys.
    let audit = events(&w.store, "ca.activate");
    assert_eq!(audit.len(), 1);
    for part in [
        "ca 2 sha256:pin2 activated",
        "ca 1 sha256:pin1 retired",
        "key destroyed",
        "1 unused tokens kept",
    ] {
        assert!(
            audit[0].detail.contains(part),
            "{part}: {}",
            audit[0].detail
        );
    }
    assert!(
        audit[0]
            .detail
            .contains(&format!("generation {}", before + 1))
    );
    assert!(!audit[0].detail.contains("a1a1a1a1") && !audit[0].detail.contains("a2a2a2a2"));
    assert!(
        events(&w.store, "ca.delete").is_empty(),
        "records still name CA 1"
    );

    // New certificate records name the active CA only.
    w.store
        .create_identity(&iname("r3"), IdentityKind::Runner)
        .unwrap();
    for (serial, ca_id) in [(0x31_u8, 1_u32), (0x32, 1)] {
        w.store
            .put_enrollment_token(
                &iname("r3"),
                [serial; 10],
                &[9; 32],
                IdentityKind::Runner,
                ready,
                ready + 900,
            )
            .unwrap();
        let attempt = w.store.complete_enrollment(
            [serial; 10],
            &NewCertificate {
                serial: [serial; 16],
                ca_id,
                issued_at: ready,
                not_after: ready + DAY,
            },
            ready,
            peer(),
        );
        assert!(matches!(
            attempt,
            Err(AccessError::CaInvariant(CaInvariant::NotActive))
        ));
    }
    w.store
        .complete_enrollment(
            [0x32; 10],
            &NewCertificate {
                serial: [0x32; 16],
                ca_id: 2,
                issued_at: ready,
                not_after: ready + DAY,
            },
            ready,
            peer(),
        )
        .unwrap();

    // The retired blob is empty in the file; the active one is not.
    let (path, _dir) = w.close();
    assert_eq!(blob_of(&path, 1).len(), 0, "the retired blob is empty");
    assert_ne!(blob_of(&path, 2).len(), 0);
    // After a reopen the retired CA loads with no key, and the access data verifies.
    let store = reopen(&path);
    assert!(store.verify_access().unwrap().is_ok());
    assert_eq!(store.cas().unwrap().len(), 1);
    assert_eq!(store.ca_records().unwrap()[0].state, CaState::Retired);
    // Nothing more to activate.
    assert!(matches!(
        store.ca_activate_plan(ready),
        Err(AccessError::CaNoNext)
    ));
}

#[test]
fn pins_that_do_not_fit_the_plan_are_refused_and_nothing_is_written() {
    let w = rolled();
    let before = generation(&w.store);
    // A rotate or an activation whose pins miss a planned CA, or carry an unusable pin.
    let (_d2, p2) = new_db();
    let s2 = open_new(&p2);
    s2.put_ca(&record(1, CaState::Active), &ca_key(1)).unwrap();
    let mut missing = rp(&[1], 2);
    missing.old.clear();
    assert!(matches!(
        s2.ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &missing),
        Err(AccessError::CaPlanChanged)
    ));
    let mut blank = rp(&[1], 2);
    blank.new = String::new();
    assert!(matches!(
        s2.ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &blank),
        Err(AccessError::CaRequestInvalid)
    ));
    assert_eq!(s2.ca_records().unwrap().len(), 1);
    let ready = w.r + 10 * DAY * 4;
    for bad in [ap(&[1]), ap(&[2]), ap(&[1, 2, 3])] {
        assert!(matches!(
            w.store.ca_activate_at(&[1, 2], &bad, ready),
            Err(AccessError::CaPlanChanged)
        ));
    }
    assert_eq!(generation(&w.store), before);
    assert_eq!(events(&w.store, "ca.activate").len(), 0);
}

#[test]
fn activate_is_refused_without_a_next_ca_or_on_a_mismatch() {
    let (_dir, path) = new_db();
    let store = open_new(&path);
    assert!(matches!(store.ca_activate_plan(1), Err(AccessError::NoCa)));
    assert!(matches!(
        store.ca_activate_at(&[], &ap(&[]), 1),
        Err(AccessError::NoCa)
    ));
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    assert!(matches!(
        store.ca_activate_plan(1),
        Err(AccessError::CaNoNext)
    ));
    assert!(matches!(
        store.ca_activate_at(&[1], &ap(&[1]), 1),
        Err(AccessError::CaNoNext)
    ));
    store
        .ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &rp(&[1], 2))
        .unwrap();
    let before = generation(&store);
    for planned in [vec![1], vec![2], vec![1, 2, 3], vec![]] {
        assert!(
            matches!(
                store.ca_activate_at(&planned, &ap(&planned), real_now() + 100 * DAY),
                Err(AccessError::CaPlanChanged)
            ),
            "{planned:?}"
        );
    }
    assert_eq!(generation(&store), before);
    // A store that is sealed refuses.
    drop(store);
    let sealed = Store::open(&path).unwrap();
    assert!(sealed.ca_activate_plan(1).is_err());
    assert!(sealed.ca_activate_at(&[1, 2], &ap(&[1, 2]), 1).is_err());
    assert!(sealed.ca_rotate_plan().is_err());
}

#[test]
fn a_retired_ca_that_no_record_names_is_deleted_at_the_next_change() {
    let (_dir, path) = new_db();
    let store = open_new(&path);
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    store
        .ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &rp(&[1], 2))
        .unwrap();
    let before = generation(&store);
    store
        .ca_activate_at(&[1, 2], &ap(&[1, 2]), real_now())
        .unwrap();
    // The change that retires a CA does not delete it.
    assert_eq!(generation(&store), before + 1);
    assert_eq!(store.ca_records().unwrap().len(), 2);
    assert_eq!(events(&store, "ca.delete").len(), 0);
    // The first change after that does, with its audit entry in the same transaction.
    store
        .create_identity(&iname("r1"), IdentityKind::Runner)
        .unwrap();
    assert_eq!(generation(&store), before + 2);
    let deleted = events(&store, "ca.delete");
    assert_eq!(deleted.len(), 1);
    assert!(deleted[0].detail.contains("ca 1 deleted"));
    assert!(
        deleted[0]
            .detail
            .contains(&format!("generation {}", before + 2))
    );
    let records = store.ca_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!((records[0].ca_id, records[0].state), (2, CaState::Active));
    // The next rotate takes the next number.
    assert_eq!(store.ca_rotate_plan().unwrap().next_ca_id, 3);
    drop(store);
    assert!(reopen(&path).verify_access().unwrap().is_ok());
}

#[test]
fn the_old_key_ciphertext_is_gone_from_the_file_and_the_log_after_activation() {
    let (w, ready) = ready_world();
    let (path, _dir) = w.close();
    let blob = blob_of(&path, 1);
    let parts = [&blob[8..40], &blob[49..]];
    // Control: before the activation the ciphertext is in the file.
    let before = std::fs::read(&path).unwrap();
    for part in parts {
        assert!(contains(&before, part), "control");
    }
    let store = reopen(&path);
    store.ca_activate_at(&[1, 2], &ap(&[1, 2]), ready).unwrap();
    let wal = std::fs::read(wal_of(&path)).unwrap_or_default();
    let file = std::fs::read(&path).unwrap();
    assert!(wal.is_empty(), "the log is truncated after the activation");
    for part in parts {
        assert!(!contains(&wal, part), "the log still holds the old key");
        assert!(!contains(&file, part), "the file still holds the old key");
    }
}

// ---- deleting the retired CA ----

#[test]
fn the_retired_ca_is_deleted_only_after_its_last_record_is_pruned() {
    let (w, ready) = ready_world();
    w.store
        .ca_activate_at(&[1, 2], &ap(&[1, 2]), ready)
        .unwrap();
    // Serial 1 ends at s1_not_after, serial 2 at the later `last`. Records are pruned 7 days
    // after they end; each step is a change of the access data at an injected time.
    let last = w.r + 4000 + 30 * DAY;
    assert!(w.s1_not_after < last);
    let mut serial = 0x50_u8;
    let mut change_at = |now: i64| {
        serial += 1;
        let name = format!("c{serial}");
        enroll_at(&w.store, &name, serial, 2, now, now + DAY);
    };
    // After serial 1 is pruned and serial 2 is not, CA 1 stays.
    change_at(w.s1_not_after + 7 * DAY + 1);
    assert_eq!(w.store.ca_records().unwrap().len(), 2);
    // At exactly the end plus the retention, the record is still kept.
    change_at(last + 7 * DAY);
    assert_eq!(w.store.ca_records().unwrap().len(), 2);
    assert_eq!(events(&w.store, "ca.delete").len(), 0);
    // One second later it is pruned, and the retired CA is deleted in the same change.
    change_at(last + 7 * DAY + 1);
    let records = w.store.ca_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!((records[0].ca_id, records[0].state), (2, CaState::Active));
    // The deleting change is the last one: the entry carries the generation it made.
    let deleted = events(&w.store, "ca.delete");
    assert_eq!(deleted.len(), 1);
    assert!(deleted[0].detail.contains("ca 1 deleted"));
    assert!(
        deleted[0]
            .detail
            .contains(&format!("generation {}", generation(&w.store)))
    );
    assert_eq!(deleted[0].outcome, AuditOutcome::Success);
    // A rotate is possible again, with a number above every old one.
    assert_eq!(w.store.ca_rotate_plan().unwrap().next_ca_id, 3);
    let (path, _dir) = w.close();
    assert!(reopen(&path).verify_access().unwrap().is_ok());
}

#[test]
fn the_roots_need_a_retired_ca_only_while_an_accepted_record_names_it() {
    let (w, ready) = ready_world();
    assert_eq!(w.store.ca_ids_in_use(ready).unwrap(), [1]);
    w.store
        .ca_activate_at(&[1, 2], &ap(&[1, 2]), ready)
        .unwrap();
    // r1's current certificate (CA 1) is accepted.
    assert_eq!(w.store.ca_ids_in_use(ready).unwrap(), [1]);
    enroll_at(&w.store, "r3", 0x33, 2, ready, ready + DAY);
    assert_eq!(w.store.ca_ids_in_use(ready).unwrap(), [1, 2]);
    // Once r1's certificate has ended, or r1 is revoked, CA 1 is not needed as a root, though
    // its row stays until the records are pruned.
    let ended = w.r + 4000 + 30 * DAY;
    assert_eq!(w.store.ca_ids_in_use(ended).unwrap(), [] as [u32; 0]);
    w.store.revoke_identity(&iname("r1")).unwrap();
    assert_eq!(w.store.ca_ids_in_use(ready).unwrap(), [2]);
    assert_eq!(w.store.ca_records().unwrap().len(), 2);
}

// ---- rekey ----

#[test]
fn rekey_re_seals_the_next_ca_and_skips_the_retired_one() {
    let new_pass = Passphrase::from_bytes(b"a brand new rekey passphrase").unwrap();
    // With a next CA: both keys are re-sealed.
    let (_dir, path) = new_db();
    let store = open_new(&path);
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    store
        .ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &rp(&[1], 2))
        .unwrap();
    assert_eq!(store.rekey_plan().unwrap().ca_keys, 2);
    drop(store);
    let old = (blob_of(&path, 1), blob_of(&path, 2));
    let store = reopen(&path);
    let outcome = store
        .rekey(&pass(), &new_pass, &recovery(), params())
        .unwrap();
    assert_eq!(outcome.ca_keys, 2);
    assert!(store.verify_access().unwrap().is_ok());
    let cas = store.cas().unwrap();
    assert_eq!(cas[0].1.as_bytes(), [0xa1; 64].as_slice());
    assert_eq!(cas[1].1.as_bytes(), [0xa2; 64].as_slice());
    drop(store);
    assert_ne!(blob_of(&path, 1), old.0);
    assert_ne!(blob_of(&path, 2), old.1);
    let store = Store::open(&path).unwrap();
    store.unseal(&new_pass).unwrap();
    assert_eq!(store.cas().unwrap().len(), 2);
    drop(store);

    // With a retired CA: its empty blob is skipped, and counted as no key.
    let (w, ready) = ready_world();
    w.store
        .ca_activate_at(&[1, 2], &ap(&[1, 2]), ready)
        .unwrap();
    let plan = w.store.rekey_plan().unwrap();
    assert_eq!(plan.ca_keys, 1);
    assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
    let outcome = w
        .store
        .rekey(&pass(), &new_pass, &recovery(), params())
        .unwrap();
    assert_eq!(outcome.ca_keys, 1);
    let cas = w.store.cas().unwrap();
    assert_eq!((cas.len(), cas[0].0.ca_id), (1, 2));
    assert_eq!(cas[0].1.as_bytes(), [0xa2; 64].as_slice());
    assert!(w.store.verify_access().unwrap().is_ok());
    assert_eq!(w.store.ca_records().unwrap()[0].state, CaState::Retired);
    let (path, _dir) = w.close();
    assert_eq!(blob_of(&path, 1).len(), 0, "the retired blob stays empty");
    assert_ne!(blob_of(&path, 2).len(), 0);
}

// ---- tamper ----

#[test]
fn a_retired_ca_edited_back_to_active_is_detected() {
    let (w, ready) = ready_world();
    w.store
        .ca_activate_at(&[1, 2], &ap(&[1, 2]), ready)
        .unwrap();
    let (path, _dir) = w.close();
    // CA 1 active again (its key is gone, but the row says it signs) and CA 2 retired.
    edit(
        &path,
        "UPDATE certificate_authorities SET state = 3 WHERE ca_id = 2; \
         UPDATE certificate_authorities SET state = 1 WHERE ca_id = 1;",
    );
    let store = reopen(&path);
    let report = failed_report(&store);
    for id in ["ca 1", "ca 2"] {
        assert!(
            report
                .failed_rows
                .iter()
                .any(|(t, k)| t.name() == "certificate_authorities" && k == id),
            "{id}: {:?}",
            report.failed_rows
        );
    }
    assert!(store.ca_records().is_err());
    assert!(store.cas().is_err());
    assert!(matches!(
        store.accept_access(report.generation.unwrap(), &report.fingerprint()),
        Err(AccessError::CaRowsFailed)
    ));
}

#[test]
fn the_blob_of_ca_2_moved_into_ca_3_is_detected() {
    // CA 1 is active, CA 2 next; activate, a change that deletes CA 1 (nothing names it), then
    // rotate again: CA 2 active, CA 3 next.
    let (_dir, path) = new_db();
    let store = open_new(&path);
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    store
        .ca_rotate(&record(2, CaState::Next), &ca_key(2), &[1], &rp(&[1], 2))
        .unwrap();
    store
        .ca_activate_at(&[1, 2], &ap(&[1, 2]), real_now())
        .unwrap();
    store
        .create_identity(&iname("x"), IdentityKind::Runner)
        .unwrap();
    store
        .ca_rotate(&record(3, CaState::Next), &ca_key(3), &[2], &rp(&[2], 3))
        .unwrap();
    assert_eq!(store.cas().unwrap()[1].1.as_bytes(), [0xa3; 64].as_slice());
    drop(store);
    edit(
        &path,
        "UPDATE certificate_authorities SET key_blob = \
         (SELECT key_blob FROM certificate_authorities WHERE ca_id = 2) WHERE ca_id = 3",
    );
    let store = reopen(&path);
    let report = failed_report(&store);
    assert!(
        report
            .failed_rows
            .iter()
            .any(|(t, k)| t.name() == "certificate_authorities" && k == "ca 3")
    );
    assert!(store.cas().is_err());
}

#[test]
fn an_inserted_retired_row_with_no_key_is_detected() {
    let (w, ready) = ready_world();
    let _ = ready;
    let (path, _dir) = w.close();
    edit(
        &path,
        "INSERT INTO certificate_authorities (ca_id, state, cert_der, key_blob, created_at, mac) \
         VALUES (9, 3, x'300309', x'', 1, zeroblob(32))",
    );
    let store = reopen(&path);
    let report = failed_report(&store);
    assert!(
        report
            .failed_rows
            .iter()
            .any(|(t, k)| t.name() == "certificate_authorities" && k == "ca 9")
    );
    assert!(matches!(
        store.accept_access(report.generation.unwrap(), &report.fingerprint()),
        Err(AccessError::CaRowsFailed)
    ));
    // The way out drops the row that failed and keeps the others.
    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.dropped_cas, [9]);
    assert_eq!(store.ca_records().unwrap().len(), 2);
}
