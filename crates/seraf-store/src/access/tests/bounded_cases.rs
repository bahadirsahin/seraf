//! The number of replaced certificates an identity keeps, and what the server says of one that
//! was deleted to keep it down.

use super::*;
use crate::access::snapshot::{LifecycleKey, LifecycleRow};

/// A certificate for `identity` with a serial of 16 bytes made from `n`.
fn serial_of(n: u32) -> [u8; 16] {
    let mut serial = [0xee; 16];
    serial[..4].copy_from_slice(&n.to_be_bytes());
    serial
}

fn new_cert(n: u32, now: i64) -> NewCertificate {
    NewCertificate {
        serial: serial_of(n),
        ca_id: 1,
        issued_at: now,
        not_after: now + 30 * DAY,
    }
}

fn presented_cert(info: &IdentityInfo, n: u32, now: i64) -> PresentedCertificate {
    PresentedCertificate {
        identity: info.id,
        kind: info.kind,
        serial: serial_of(n),
        not_after: new_cert(n, now).not_after,
        issuer_fingerprint: ca_certificate_fingerprint(&[0x30, 0x03, 1]),
    }
}

fn info_of(store: &Store, name: &str) -> IdentityInfo {
    store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name == n(name))
        .unwrap()
}

/// Renews `count` times from the current certificate, one every ten seconds from `T0`; the
/// certificates have the numbers 1 to `count + 1`. Returns the time of the last one.
fn renew_times(store: &Store, name: &str, count: u32) -> i64 {
    let info = info_of(store, name);
    let mut now = T0;
    for i in 1..=count {
        let current = presented_cert(&info, i, T0 + i64::from(i - 1) * 10);
        now = T0 + i64::from(i) * 10;
        let principal = store.authenticate(&current, now, peer()).unwrap();
        store
            .record_renewal(&principal, &new_cert(i + 1, now), now, peer())
            .unwrap();
    }
    now
}

fn enrolled_store() -> Store {
    let store = new_store();
    add_ca(&store, 1, CaState::Active);
    store
        .create_identity(&n("r1"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &n("r1"),
            [1; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
        .complete_enrollment([1; 10], &new_cert(1, T0), T0, peer())
        .unwrap();
    store
}

fn rows_of(store: &Store, identity: &str) -> usize {
    let id = info_of(store, identity).id;
    snap(store)
        .data
        .certs
        .values()
        .filter(|c| c.identity_id == id)
        .count()
}

#[test]
fn five_hundred_renewals_leave_twelve_certificate_rows() {
    let store = enrolled_store();
    renew_times(&store, "r1", 500);
    // The current one, the previous one and ten replaced ones.
    assert_eq!(rows_of(&store, "r1"), 12);
    let certs = &snap(&store).data.certs;
    let count = |s| certs.values().filter(|c| c.state == s).count();
    assert_eq!(count(CertificateState::Current), 1);
    assert_eq!(count(CertificateState::Previous), 1);
    assert_eq!(count(CertificateState::Replaced), 10);
    // The ten that are kept are the newest ones.
    assert!(certs.contains_key(&serial_of(490)));
    assert!(!certs.contains_key(&serial_of(489)));
    assert!(store.verify_access().unwrap().is_ok());
}

#[test]
fn a_deleted_replaced_certificate_is_still_refused_as_a_replaced_one_and_audited() {
    let store = enrolled_store();
    let last = renew_times(&store, "r1", 50);
    let info = info_of(&store, "r1");
    // Certificate 5 was replaced long ago, and its row is gone.
    let old = presented_cert(&info, 5, T0 + 40);
    assert!(!snap(&store).data.certs.contains_key(&old.serial));
    let before = audit_actions(&store, "certificate.reuse").len();
    let refused = store.authenticate(&old, last + 100, peer());
    assert!(
        matches!(
            refused,
            Err(AccessError::Unauthenticated(AuthFailure::Superseded))
        ),
        "{refused:?}"
    );
    assert_eq!(audit_actions(&store, "certificate.reuse").len(), before + 1);
    // Revoked: the same certificate is refused as revoked, then.
    store.revoke_identity(&n("r1")).unwrap();
    let refused = store.authenticate(&old, last + 200, peer());
    assert!(
        matches!(
            refused,
            Err(AccessError::Unauthenticated(AuthFailure::Revoked))
        ),
        "{refused:?}"
    );
}

#[test]
fn a_certificate_newer_than_every_row_or_from_another_ca_stays_unknown() {
    let store = enrolled_store();
    let last = renew_times(&store, "r1", 50);
    let info = info_of(&store, "r1");
    let unknown = |e: &Result<Principal, AccessError>| {
        matches!(
            e,
            Err(AccessError::Unauthenticated(
                AuthFailure::UnknownCertificate { .. }
            ))
        )
    };
    // Expires after everything the identity has: nothing says it was ever replaced.
    let newer = presented_cert(&info, 9_000, last + 100 * DAY);
    assert!(unknown(&store.authenticate(&newer, last + 10, peer())));
    // Expires early, but another CA signed it.
    let mut other = presented_cert(&info, 5, T0 + 40);
    other.issuer_fingerprint = [0x55; 32];
    assert!(unknown(&store.authenticate(&other, last + 10, peer())));
    // Another identity, or another kind.
    let mut stranger = presented_cert(&info, 5, T0 + 40);
    stranger.kind = IdentityKind::Personal;
    assert!(unknown(&store.authenticate(&stranger, last + 10, peer())));
    // An identity with few rows: a missing certificate is unknown, not replaced.
    store
        .create_identity(&n("fresh"), IdentityKind::Runner)
        .unwrap();
    let fresh = info_of(&store, "fresh");
    let missing = presented_cert(&fresh, 5, T0 + 40);
    assert!(unknown(&store.authenticate(&missing, last + 10, peer())));
}

#[test]
fn the_rows_of_other_identities_stay_and_a_retry_at_the_cap_works() {
    let store = enrolled_store();
    // A second identity with a few renewals of its own.
    store
        .create_identity(&n("r2"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &n("r2"),
            [2; 10],
            &[9; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
        .complete_enrollment([2; 10], &new_cert(100_001, T0), T0, peer())
        .unwrap();
    let r2 = info_of(&store, "r2");
    let p2 = store
        .authenticate(&presented_cert(&r2, 100_001, T0), T0 + 5, peer())
        .unwrap();
    store
        .record_renewal(&p2, &new_cert(100_002, T0 + 500), T0 + 500, peer())
        .unwrap();
    let before = rows_of(&store, "r2");
    renew_times(&store, "r1", 40);
    assert_eq!(rows_of(&store, "r2"), before);
    assert_eq!(rows_of(&store, "r1"), 12);
    // A renewal whose answer was lost is repeated from the previous certificate: it works at the
    // cap, and adds no row.
    let info = info_of(&store, "r1");
    let previous = presented_cert(&info, 40, T0 + 390);
    let principal = store.authenticate(&previous, T0 + 420, peer()).unwrap();
    assert!(principal.is_in_grace());
    store
        .record_renewal(&principal, &new_cert(9_999, T0 + 420), T0 + 420, peer())
        .unwrap();
    assert_eq!(rows_of(&store, "r1"), 12);
}

#[test]
fn a_renewal_at_the_row_limit_works_when_it_deletes_a_row_and_is_refused_when_it_adds_one() {
    let store = enrolled_store();
    renew_times(&store, "r1", 20);
    let rows: u64 = store
        .verify_access()
        .unwrap()
        .counts
        .iter()
        .map(|n| u64::from(*n))
        .sum();
    let fill = |count: u64| {
        store.plant(|d| {
            for i in 0..count {
                let key = LifecycleKey {
                    scope: 2,
                    repository: "web".to_owned(),
                    environment: String::new(),
                    name: format!("V{i}"),
                };
                d.lifecycle.insert(
                    key.clone(),
                    LifecycleRow {
                        key,
                        enabled: false,
                        expires_at: None,
                        remind_mask: 0,
                        updated_at: 1,
                    },
                );
            }
        });
    };
    fill(MAX_ACCESS_ROWS - rows);
    assert!(store.verify_access().unwrap().is_ok());
    // Twelve rows, ten of them replaced: the renewal adds one and deletes one.
    let info = info_of(&store, "r1");
    let current = presented_cert(&info, 21, T0 + 200);
    let principal = store.authenticate(&current, T0 + 300, peer()).unwrap();
    store
        .record_renewal(&principal, &new_cert(22, T0 + 300), T0 + 300, peer())
        .unwrap();
    assert_eq!(rows_of(&store, "r1"), 12);
    // A new identity needs a row more than there is room for.
    let err = store
        .create_identity(&n("one-more"), IdentityKind::Runner)
        .unwrap_err();
    assert!(matches!(
        err,
        AccessError::Store(StoreError::AccessFull { .. })
    ));
}
