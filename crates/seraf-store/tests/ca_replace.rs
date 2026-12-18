//! `ca replace`, the issuer binding of `authenticate` and the CA rules of `access accept`
//! (ADR 0023): what the store does with the CA rows, the records, the identities and the
//! tokens, and what it refuses.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{edit, new_db, pass, recovery, reopen};
use rusqlite::Connection;
use seraf_core::{IdentityId, IdentityKind, IdentityName};
use seraf_pki::{
    Ca, CaCertificate, CertificateDer, ClientCertRequest, ClientKey, UnixTime, VerifiedCsr,
};
use seraf_store::{
    AccessError, AccessStatus, AuditOutcome, AuthFailure, CaInvariant, CaKey, CaRecord,
    CaReplacePins, CaState, IdentityStatus, KdfParams, NewCertificate, PresentedCertificate, Rule,
    Store, ca_certificate_fingerprint,
};

const T0: i64 = 1_800_000_000;
const DAY: i64 = 86_400;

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
        created_at: T0,
    }
}

fn ca_key(id: u32) -> CaKey {
    CaKey::new(vec![0xa0 + id.to_le_bytes()[0]; 64])
}

fn cert(serial: u8, ca_id: u32, now: i64) -> NewCertificate {
    NewCertificate {
        serial: [serial; 16],
        ca_id,
        issued_at: now,
        not_after: now + 30 * DAY,
    }
}

fn pins(old: &[u32], new: u32) -> CaReplacePins {
    CaReplacePins {
        old: old
            .iter()
            .map(|id| (*id, format!("sha256:old{id}")))
            .collect(),
        new: format!("sha256:new{new}"),
    }
}

fn enroll(store: &Store, name: &str, serial: u8) -> seraf_store::IdentityInfo {
    if store
        .list_identities()
        .unwrap()
        .iter()
        .all(|i| i.name != iname(name))
    {
        store
            .create_identity(&iname(name), IdentityKind::Runner)
            .unwrap();
    }
    store
        .put_enrollment_token(
            &iname(name),
            [serial; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
        .complete_enrollment([serial; 10], &cert(serial, 1, T0), T0, peer())
        .unwrap()
}

fn presented(info: &seraf_store::IdentityInfo, serial: u8) -> PresentedCertificate {
    PresentedCertificate {
        identity: info.id,
        kind: info.kind,
        serial: [serial; 16],
        not_after: T0 + 30 * DAY,
        issuer_fingerprint: ca_certificate_fingerprint(&der(1)),
    }
}

/// Makes `rec` the next CA the only way there is: a rotate over the CAs that exist.
fn rotate_in(store: &Store, rec: &CaRecord, key: &CaKey) {
    let ids: Vec<u32> = store
        .ca_records()
        .unwrap()
        .iter()
        .map(|c| c.ca_id)
        .collect();
    store
        .ca_rotate(
            rec,
            key,
            &ids,
            &CaReplacePins {
                old: ids.iter().map(|i| (*i, format!("sha256:old{i}"))).collect(),
                new: format!("sha256:new{}", rec.ca_id),
            },
        )
        .unwrap();
}

fn open_new(path: &Path) -> Store {
    let store = Store::open(path).unwrap();
    store
        .initialize(&pass(), &recovery(), KdfParams::insecure_for_tests())
        .unwrap();
    store
}

/// CA 1 active and CA 2 next. Enrolled `r1` (serial 1) with a second, unused token and a
/// rule; enrolled and then revoked `r2`; pending `p1` with an unused token; enrolled `r3`.
fn world(path: &Path) -> Store {
    let store = open_new(path);
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    rotate_in(&store, &record(2, CaState::Next), &ca_key(2));
    enroll(&store, "r1", 1);
    store.add_rule(&iname("r1"), &Rule::Global).unwrap();
    enroll(&store, "r2", 2);
    store.revoke_identity(&iname("r2")).unwrap();
    enroll(&store, "r3", 3);
    store
        .put_enrollment_token(
            &iname("r1"),
            [0x41; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
        .create_identity(&iname("p1"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &iname("p1"),
            [0x42; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
}

fn generation(store: &Store) -> u64 {
    match store.access_status() {
        AccessStatus::Verified { generation } => generation,
        other => panic!("not verified: {other:?}"),
    }
}

fn status_of(store: &Store, name: &str) -> IdentityStatus {
    store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name == iname(name))
        .unwrap()
        .status
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn wal_of(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", path.display()))
}

// ---- replace ----

#[test]
fn replace_changes_rows_records_identities_and_tokens() {
    let (_dir, path) = new_db();
    let store = world(&path);
    let before = generation(&store);
    let plan = store.ca_replace_plan().unwrap();
    assert_eq!(plan.cas.iter().map(|c| c.ca_id).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(plan.next_ca_id, 3);
    assert_eq!(plan.generation, before);
    assert_eq!(plan.identities_to_enroll_again, [iname("r1"), iname("r3")]);
    let mut tokens = plan.unused_tokens.clone();
    tokens.sort();
    assert_eq!(
        tokens,
        [
            (iname("p1"), "42".repeat(10)),
            (iname("r1"), "41".repeat(10))
        ]
    );
    assert_eq!(plan.certificates, 3);

    let outcome = store
        .ca_replace(
            &record(3, CaState::Active),
            &CaKey::new(vec![0xb3; 64]),
            &[1, 2],
            &pins(&[1, 2], 3),
        )
        .unwrap();
    assert_eq!(outcome.old_ca_ids, [1, 2]);
    assert_eq!(outcome.new_ca_id, 3);
    assert_eq!(outcome.generation, before + 1);
    assert_eq!(
        (
            outcome.identities_reset,
            outcome.certificates_deleted,
            outcome.tokens_deleted
        ),
        (2, 3, 2)
    );
    assert_eq!(generation(&store), before + 1);

    // One CA, the new one, active, with its key.
    let cas = store.cas().unwrap();
    assert_eq!(cas.len(), 1);
    assert_eq!((cas[0].0.ca_id, cas[0].0.state), (3, CaState::Active));
    assert_eq!(cas[0].1.as_bytes(), [0xb3; 64].as_slice());
    assert_eq!(store.ca_records().unwrap().len(), 1);

    // Identities: active ones are pending, revoked and pending ones are unchanged.
    assert_eq!(status_of(&store, "r1"), IdentityStatus::Pending);
    assert_eq!(status_of(&store, "r3"), IdentityStatus::Pending);
    assert_eq!(status_of(&store, "r2"), IdentityStatus::Revoked);
    assert_eq!(status_of(&store, "p1"), IdentityStatus::Pending);
    // Rules are kept.
    assert_eq!(store.list_rules(Some(&iname("r1"))).unwrap().len(), 1);
    // Every certificate record is gone, so the old certificates are unknown.
    let report = store.verify_access().unwrap();
    assert!(report.is_ok());
    assert_eq!(report.counts[0], 1, "one CA row");
    assert_eq!(report.counts[4], 0, "no certificate records");
    let info = store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name == iname("r1"))
        .unwrap();
    assert!(matches!(
        store.authenticate(&presented(&info, 1), T0 + 10, peer()),
        Err(AccessError::Unauthenticated(
            AuthFailure::UnknownCertificate { .. }
        ))
    ));
    // Unused tokens are gone; used ones stay.
    assert!(store.enrollment_token([0x41; 10]).unwrap().is_none());
    assert!(store.enrollment_token([0x42; 10]).unwrap().is_none());
    assert!(store.enrollment_token([1; 10]).unwrap().is_some());
    assert!(store.enrollment_token([3; 10]).unwrap().is_some());

    // One audit entry, with ids, pins and counts, and no key material.
    let events: Vec<_> = store
        .audit_events(1000)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == "ca.replace")
        .collect();
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(
        (e.actor.as_str(), e.outcome),
        ("container", AuditOutcome::Success)
    );
    for part in [
        "ca 1 sha256:old1",
        "ca 2 sha256:old2",
        "ca 3 sha256:new3",
        "2 identities",
        "3 certificate records",
        "2 unused tokens",
        &format!("generation {}", before + 1),
    ] {
        assert!(e.detail.contains(part), "{part} not in {}", e.detail);
    }
    for secret in ["b3b3b3b3", "a1a1a1a1", "a2a2a2a2"] {
        assert!(!e.detail.contains(secret));
    }

    // The next CA after this one needs a higher number.
    assert_eq!(store.ca_replace_plan().unwrap().next_ca_id, 4);

    // After a reopen the access data verifies and the new key opens.
    drop(store);
    let store = reopen(&path);
    assert_eq!(generation(&store), before + 1);
    assert!(store.verify_access().unwrap().is_ok());
    assert_eq!(store.cas().unwrap()[0].1.as_bytes(), [0xb3; 64].as_slice());
}

#[test]
fn old_key_ciphertext_is_gone_from_the_file_and_the_log() {
    let (_dir, path) = new_db();
    let store = world(&path);
    drop(store);
    let blobs: Vec<Vec<u8>> = {
        let conn = Connection::open(&path).unwrap();
        (1_i64..=2)
            .map(|id| {
                conn.query_row(
                    "SELECT key_blob FROM certificate_authorities WHERE ca_id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
            })
            .collect()
    };
    // Control: before the replace the ciphertext is in the file.
    let before = std::fs::read(&path).unwrap();
    for blob in &blobs {
        assert!(contains(&before, &blob[8..40]) && contains(&before, &blob[49..]));
    }
    let store = reopen(&path);
    store
        .ca_replace(
            &record(3, CaState::Active),
            &CaKey::new(vec![0xb3; 64]),
            &[1, 2],
            &pins(&[1, 2], 3),
        )
        .unwrap();
    let file = std::fs::read(&path).unwrap();
    let wal = std::fs::read(wal_of(&path)).unwrap_or_default();
    assert!(wal.is_empty(), "the log is truncated after the replace");
    for blob in &blobs {
        // The ciphertext: past the version and nonce bytes, and its tail.
        for part in [&blob[8..40], &blob[49..]] {
            assert!(!contains(&file, part));
            assert!(!contains(&wal, part));
        }
    }
}

#[test]
fn replace_is_refused_when_sealed_unverified_without_a_ca_or_on_a_mismatch() {
    let (_dir, path) = new_db();
    let store = world(&path);
    let before = generation(&store);
    let new = |id| record(id, CaState::Active);
    let key = CaKey::new(vec![0xb3; 64]);

    // An id other than the highest plus one, or ids other than the plan's.
    for (id, planned) in [
        (2_u32, vec![1, 2]),
        (4, vec![1, 2]),
        (1, vec![1, 2]),
        (3, vec![1]),
        (3, vec![1, 2, 3]),
        (3, vec![]),
    ] {
        assert!(
            matches!(
                store.ca_replace(&new(id), &key, &planned, &pins(&[1, 2], id)),
                Err(AccessError::CaPlanChanged)
            ),
            "id {id} planned {planned:?}"
        );
    }
    // Pins for other CAs than the plan's.
    assert!(matches!(
        store.ca_replace(&new(3), &key, &[1, 2], &pins(&[1], 3)),
        Err(AccessError::CaPlanChanged)
    ));
    // A new CA that is not an active, non-empty record, or pins that do not fit.
    for bad in [
        record(3, CaState::Next),
        record(3, CaState::Retired),
        CaRecord {
            cert_der: vec![],
            ..new(3)
        },
        record(0, CaState::Active),
    ] {
        let refused = store
            .ca_replace(&bad, &key, &[1, 2], &pins(&[1, 2], 3))
            .unwrap_err();
        assert!(matches!(refused, AccessError::CaReplaceRequestInvalid));
        assert!(!refused.to_string().contains("backup"));
    }
    assert!(
        store
            .ca_replace(&new(3), &CaKey::new(vec![]), &[1, 2], &pins(&[1, 2], 3))
            .is_err()
    );
    let mut spaced = pins(&[1, 2], 3);
    spaced.new = "has space".to_owned();
    assert!(store.ca_replace(&new(3), &key, &[1, 2], &spaced).is_err());
    assert_eq!(generation(&store), before, "nothing was written");
    assert_eq!(store.cas().unwrap().len(), 2);

    // Sealed.
    store.seal();
    assert!(matches!(
        store.ca_replace(&new(3), &key, &[1, 2], &pins(&[1, 2], 3)),
        Err(AccessError::Sealed)
    ));
    assert!(matches!(store.ca_replace_plan(), Err(AccessError::Sealed)));
    drop(store);

    // Access data that failed its check.
    edit(
        &path,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    let store = reopen(&path);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    assert!(matches!(
        store.ca_replace(&new(3), &key, &[1, 2], &pins(&[1, 2], 3)),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(
        store.ca_replace_plan(),
        Err(AccessError::AccessIntegrity)
    ));
    drop(store);

    // No CA row at all.
    let (_d2, p2) = new_db();
    let empty = open_new(&p2);
    assert!(matches!(
        empty.ca_replace(&new(1), &key, &[], &pins(&[], 1)),
        Err(AccessError::NoCa)
    ));
    assert!(matches!(empty.ca_replace_plan(), Err(AccessError::NoCa)));
    assert!(AccessError::NoCa.to_string().contains("serafd ca init"));
}

#[test]
fn a_replace_can_follow_a_replace() {
    let (_dir, path) = new_db();
    let store = world(&path);
    for (old, new) in [(vec![1, 2], 3_u32), (vec![3], 4)] {
        store
            .ca_replace(
                &record(new, CaState::Active),
                &CaKey::new(vec![0xb0 + new.to_le_bytes()[0]; 64]),
                &old,
                &pins(&old, new),
            )
            .unwrap();
    }
    assert_eq!(store.cas().unwrap()[0].0.ca_id, 4);
    assert_eq!(
        store
            .audit_events(1000)
            .unwrap()
            .iter()
            .filter(|e| e.action == "ca.replace")
            .count(),
        2
    );
}

// ---- the issuer binding ----

fn leaf(ca: &Ca, id: IdentityId) -> (CertificateDer<'static>, [u8; 16]) {
    let key = ClientKey::generate().unwrap();
    let csr = VerifiedCsr::from_der(&key.csr_der().unwrap()).unwrap();
    let name = seraf_pki::IdentityName::new("r1").unwrap();
    let issued = ca
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: id,
                kind: seraf_pki::IdentityKind::Runner,
                name: &name,
                not_after_cap: None,
            },
            UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(T0).unwrap())),
        )
        .unwrap();
    (issued.der, *issued.serial.as_bytes())
}

/// What `serafd` does: finds which stored CA issued the leaf and names it by fingerprint.
fn issuer_of(store: &Store, leaf: &CertificateDer<'_>) -> [u8; 32] {
    store
        .ca_records()
        .unwrap()
        .into_iter()
        .find(|c| CaCertificate::from_der(&c.cert_der).is_ok_and(|ca| ca.issued(leaf)))
        .map_or([0; 32], |c| ca_certificate_fingerprint(&c.cert_der))
}

#[test]
fn a_certificate_of_another_ca_cannot_ride_on_a_record() {
    let now = UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(T0).unwrap()));
    let a = Ca::generate(now).unwrap();
    let b = Ca::generate(now).unwrap();
    let cert_record = |ca: &Ca, id, state| CaRecord {
        ca_id: id,
        state,
        cert_der: ca.certificate().der().as_ref().to_vec(),
        created_at: T0,
    };
    let store = Store::open_in_memory().unwrap();
    store
        .initialize(&pass(), &recovery(), KdfParams::insecure_for_tests())
        .unwrap();
    store
        .put_ca(&cert_record(&a, 1, CaState::Active), &ca_key(1))
        .unwrap();
    rotate_in(&store, &cert_record(&b, 2, CaState::Next), &ca_key(2));
    store
        .create_identity(&iname("r1"), IdentityKind::Runner)
        .unwrap();
    let info = store.list_identities().unwrap().remove(0);

    // The genuine certificate of CA 1 is recorded under CA 1 and works.
    let (genuine, serial) = leaf(&a, info.id);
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
                serial,
                ca_id: 1,
                issued_at: T0,
                not_after: T0 + 30 * DAY,
            },
            T0,
            peer(),
        )
        .unwrap();
    let present = |issuer_fingerprint| PresentedCertificate {
        identity: info.id,
        kind: info.kind,
        serial,
        not_after: T0 + 30 * DAY,
        issuer_fingerprint,
    };
    assert_eq!(
        issuer_of(&store, &genuine),
        ca_certificate_fingerprint(&cert_record(&a, 1, CaState::Active).cert_der)
    );
    assert!(
        store
            .authenticate(&present(issuer_of(&store, &genuine)), T0 + 10, peer())
            .is_ok()
    );

    // A certificate of CA 2 for the same identity, carrying the recorded serial.
    let (forged, _) = leaf(&b, info.id);
    let refused = store
        .authenticate(&present(issuer_of(&store, &forged)), T0 + 11, peer())
        .unwrap_err();
    let unknown = store
        .authenticate(
            &PresentedCertificate {
                serial: [0x77; 16],
                ..present([0; 32])
            },
            T0 + 11,
            peer(),
        )
        .unwrap_err();
    assert!(matches!(
        refused,
        AccessError::Unauthenticated(AuthFailure::UnknownCertificate { .. })
    ));
    // The caller learns nothing more than for an unknown certificate.
    assert_eq!(refused.to_string(), unknown.to_string());
    // No issuer found at all is refused the same way.
    assert!(matches!(
        store.authenticate(&present([0; 32]), T0 + 12, peer()),
        Err(AccessError::Unauthenticated(
            AuthFailure::UnknownCertificate { .. }
        ))
    ));
    // And the genuine one still works afterwards.
    assert!(
        store
            .authenticate(&present(issuer_of(&store, &genuine)), T0 + 13, peer())
            .is_ok()
    );
}

// ---- the invariants ----

#[test]
fn changes_that_break_the_ca_rules_are_refused() {
    let (_dir, path) = new_db();
    let store = open_new(&path);
    // A next CA is made by a rotate only, and a rotate needs a CA.
    assert!(matches!(
        store.put_ca(&record(1, CaState::Next), &ca_key(1)),
        Err(AccessError::CaUseRotate)
    ));
    assert!(matches!(
        store.ca_rotate(
            &record(1, CaState::Next),
            &ca_key(1),
            &[],
            &CaReplacePins {
                old: Vec::new(),
                new: "sha256:new1".to_owned(),
            }
        ),
        Err(AccessError::NoCa)
    ));
    assert_eq!(store.ca_records().unwrap().len(), 0);
    store
        .put_ca(&record(1, CaState::Active), &ca_key(1))
        .unwrap();
    // A retired CA holds no key, and only the rollover makes one.
    assert!(matches!(
        store.put_ca(&record(2, CaState::Retired), &ca_key(2)),
        Err(AccessError::CaInvariant(CaInvariant::KeyState))
    ));
    // `put_ca` never makes a next CA, so nothing is written and nothing is audited.
    let before = generation(&store);
    assert!(matches!(
        store.put_ca(&record(2, CaState::Next), &ca_key(2)),
        Err(AccessError::CaUseRotate)
    ));
    assert_eq!(generation(&store), before);
    assert_eq!(store.ca_records().unwrap().len(), 1);
    rotate_in(&store, &record(2, CaState::Next), &ca_key(2));
    // A second next, or a second active.
    assert!(matches!(
        store.put_ca(&record(3, CaState::Next), &ca_key(3)),
        Err(AccessError::CaUseRotate)
    ));
    assert!(matches!(
        store.ca_rotate(
            &record(3, CaState::Next),
            &ca_key(3),
            &[1, 2],
            &pins(&[1, 2], 3)
        ),
        Err(AccessError::CaRolloverInProgress)
    ));
    assert!(matches!(
        store.put_ca(&record(3, CaState::Active), &ca_key(3)),
        Err(AccessError::CaExists)
    ));
    assert_eq!(store.ca_records().unwrap().len(), 2);

    // A certificate record names the active CA only.
    store
        .create_identity(&iname("r1"), IdentityKind::Runner)
        .unwrap();
    for (i, ca_id) in [2_u32, 9].into_iter().enumerate() {
        let token = [u8::try_from(i).unwrap() + 1; 10];
        store
            .put_enrollment_token(
                &iname("r1"),
                token,
                &[9; 32],
                IdentityKind::Runner,
                T0,
                T0 + 900,
            )
            .unwrap();
        assert!(matches!(
            store.complete_enrollment(token, &cert(1, ca_id, T0), T0, peer()),
            Err(AccessError::CaInvariant(CaInvariant::NotActive))
        ));
        // The token was not used by the refused attempt.
        assert!(
            store
                .enrollment_token(token)
                .unwrap()
                .unwrap()
                .0
                .used_at
                .is_none()
        );
    }
    store
        .complete_enrollment([2; 10], &cert(1, 1, T0), T0, peer())
        .unwrap();
}

#[test]
fn every_ca_refusal_says_what_to_do_next() {
    for e in [
        AccessError::NoCa,
        AccessError::CaPlanChanged,
        AccessError::CaInvariant(CaInvariant::SecondNext),
        AccessError::CaSetDamaged(CaInvariant::NoActive),
        AccessError::CaRowsFailed,
        AccessError::CaRowsChanged,
        AccessError::CaReplaceRequestInvalid,
    ] {
        let text = e.to_string();
        assert!(
            text.contains("run `serafd")
                || text.contains("try again")
                || text.contains("report a bug"),
            "{text}"
        );
        assert!(!text.contains("BEGIN") && !text.contains("PKCS"));
    }
    let failed = AccessError::CaRowsFailed.to_string();
    assert!(failed.contains("serafd access reset") && failed.contains("serafd ca init"));
    let changed = AccessError::CaRowsChanged.to_string();
    assert!(changed.contains("serafd access reset") && changed.contains("serafd ca replace"));
    assert!(
        AccessError::CaSetDamaged(CaInvariant::KeyState)
            .to_string()
            .contains("serafd ca replace")
    );
}

// ---- access accept ----

fn failed_report(store: &Store) -> seraf_store::IntegrityReport {
    match store.access_status() {
        AccessStatus::Failed(r) => r,
        other => panic!("expected a failed check, got {other:?}"),
    }
}

#[test]
fn accept_refuses_ca_rows_that_failed_but_accepts_other_differences() {
    // An inserted retired row with no valid MAC.
    let (_dir, path) = new_db();
    let store = world(&path);
    drop(store);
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
    // Reset is the way out: it drops the CA that failed and keeps the others.
    let outcome = store.reset_access().unwrap();
    assert_eq!(outcome.dropped_cas, [9]);
    assert_eq!(store.ca_records().unwrap().len(), 2);
    drop(store);

    // A CA row whose certificate changed.
    let (_dir, path) = new_db();
    drop(world(&path));
    edit(
        &path,
        "UPDATE certificate_authorities SET cert_der = x'3003ff' WHERE ca_id = 1",
    );
    let store = reopen(&path);
    let report = failed_report(&store);
    assert!(matches!(
        store.accept_access(report.generation.unwrap(), &report.fingerprint()),
        Err(AccessError::CaRowsFailed)
    ));
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    drop(store);

    // Other differences are accepted as before.
    let (_dir, path) = new_db();
    drop(world(&path));
    edit(&path, "UPDATE identities SET status = 3 WHERE name = 'r3'");
    let store = reopen(&path);
    let report = failed_report(&store);
    store
        .accept_access(report.generation.unwrap(), &report.fingerprint())
        .unwrap();
    assert_eq!(status_of(&store, "r3"), IdentityStatus::Revoked);
}

// ---- tamper ----

#[test]
fn a_ca_row_spliced_from_a_copy_before_a_replace_is_detected() {
    let (dir, path) = new_db();
    let store = world(&path);
    drop(store);
    let old_copy = dir.path().join("before.db");
    std::fs::copy(&path, &old_copy).unwrap();
    let store = reopen(&path);
    store
        .ca_replace(
            &record(3, CaState::Active),
            &CaKey::new(vec![0xb3; 64]),
            &[1, 2],
            &pins(&[1, 2], 3),
        )
        .unwrap();
    drop(store);

    // The old CA 1 row, with its own valid MAC, replaces the new CA.
    let (state, cert_der, key_blob, created_at, mac): (i64, Vec<u8>, Vec<u8>, i64, Vec<u8>) = {
        let conn = Connection::open(&old_copy).unwrap();
        conn.query_row(
            "SELECT state, cert_der, key_blob, created_at, mac FROM certificate_authorities WHERE ca_id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap()
    };
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute("DELETE FROM certificate_authorities WHERE ca_id = 3", [])
            .unwrap();
        conn.execute(
            "INSERT INTO certificate_authorities (ca_id, state, cert_der, key_blob, created_at, mac) VALUES (1, ?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![state, cert_der, key_blob, created_at, mac],
        )
        .unwrap();
    }
    let store = reopen(&path);
    let report = failed_report(&store);
    assert!(
        !report.set_mac_ok,
        "the set MAC does not match the spliced rows"
    );
    // After a restart there is no verified copy to compare with, so only the set MAC
    // shows this. While the daemon runs and holds the last verified copy, `accept` refuses
    // such a row, whatever the order of the changes: the unit tests cover that case.
}

#[test]
fn the_audit_detail_says_identity_for_one_and_identities_for_none() {
    for (enrolled, word) in [
        (1, "1 identity set to pending"),
        (0, "0 identities set to pending"),
    ] {
        let (_dir, path) = new_db();
        let store = open_new(&path);
        store
            .put_ca(&record(1, CaState::Active), &ca_key(1))
            .unwrap();
        if enrolled == 1 {
            enroll(&store, "r1", 1);
        }
        store
            .ca_replace(
                &record(2, CaState::Active),
                &CaKey::new(vec![0xb3; 64]),
                &[1],
                &pins(&[1], 2),
            )
            .unwrap();
        let detail = store
            .audit_events(1000)
            .unwrap()
            .into_iter()
            .find(|e| e.action == "ca.replace")
            .unwrap()
            .detail;
        assert!(detail.contains(word), "{word} not in {detail}");
    }
}
