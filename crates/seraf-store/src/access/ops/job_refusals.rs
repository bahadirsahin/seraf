//! A job identity cannot be stored yet, so every path that could meet one refuses it. These
//! tests put a job into the verified copy in memory (the database would refuse the row) and
//! check that each path says no and writes nothing.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use seraf_core::{IdentityKind, IdentityName};

use super::super::{AccessSnapshot, AccessState, NewCertificate, PresentedCertificate};
use super::*;
use crate::kdf::KdfParams;
use crate::passphrase::Passphrase;
use crate::recovery::RecoveryKey;

const T0: i64 = 1_800_000_000;
const CERT_DER: [u8; 3] = [0x30, 0x03, 0x01];

fn peer() -> SocketAddr {
    "127.0.0.1:4000".parse().unwrap()
}

fn iname(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

/// An unsealed store with a CA, an enrolled runner `r1` and a pending runner `p1` that has an
/// unused token.
fn world() -> (Store, PresentedCertificate) {
    let store = Store::open_in_memory().unwrap();
    store
        .initialize(
            &Passphrase::from_bytes(b"correct horse battery staple").unwrap(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store
        .put_ca(
            &CaRecord {
                ca_id: 1,
                state: crate::access::CaState::Active,
                cert_der: CERT_DER.to_vec(),
                created_at: T0,
            },
            &CaKey::new(vec![0xc1; 64]),
        )
        .unwrap();
    let mut presented = None;
    for (who, token) in [("r1", [1; 10]), ("p1", [2; 10])] {
        let info = store
            .create_identity(&iname(who), IdentityKind::Runner)
            .unwrap();
        store
            .put_enrollment_token(
                &iname(who),
                token,
                &[9; 32],
                IdentityKind::Runner,
                T0,
                T0 + 900,
            )
            .unwrap();
        if who == "r1" {
            store
                .complete_enrollment(
                    token,
                    &NewCertificate {
                        serial: [3; 16],
                        ca_id: 1,
                        issued_at: T0,
                        not_after: T0 + 86_400,
                    },
                    T0 + 1,
                    peer(),
                )
                .unwrap();
            presented = Some(PresentedCertificate {
                identity: info.id,
                kind: IdentityKind::Runner,
                serial: [3; 16],
                not_after: T0 + 86_400,
                issuer_fingerprint: ca_certificate_fingerprint(&CERT_DER),
            });
        }
    }
    (store, presented.unwrap())
}

/// Turns the identity `who` into a job in the verified copy only.
fn make_job(store: &Store, who: &str) {
    let snap = store.ready().unwrap();
    let mut data = snap.data.clone();
    for row in data.identities.values_mut() {
        if row.name.as_str() == who {
            row.kind = IdentityKind::Job;
        }
    }
    store.set_state(AccessState::Ready(Arc::new(AccessSnapshot {
        data,
        generation: snap.generation,
        set_mac: snap.set_mac,
    })));
}

fn audit_count(store: &Store) -> usize {
    store.audit_events(1000).unwrap().len()
}

#[test]
fn a_job_cannot_be_created_and_nothing_is_written() {
    let (store, _) = world();
    let (generation, audits) = (store.ready().unwrap().generation, audit_count(&store));
    assert!(matches!(
        store.create_identity(&iname("j1"), IdentityKind::Job),
        Err(AccessError::JobIdentity)
    ));
    assert_eq!(store.ready().unwrap().generation, generation);
    assert_eq!(audit_count(&store), audits);
    assert!(
        store
            .list_identities()
            .unwrap()
            .iter()
            .all(|i| i.name.as_str() != "j1")
    );
}

#[test]
fn a_token_cannot_be_made_for_a_job() {
    let (store, _) = world();
    let (generation, audits) = (store.ready().unwrap().generation, audit_count(&store));
    // Asked for with the job kind.
    assert!(matches!(
        store.put_enrollment_token(
            &iname("r1"),
            [5; 10],
            &[9; 32],
            IdentityKind::Job,
            T0,
            T0 + 900
        ),
        Err(AccessError::JobIdentity)
    ));
    // Asked for with the right kind, after the identity became a job.
    make_job(&store, "r1");
    for kind in [IdentityKind::Runner, IdentityKind::Job] {
        assert!(matches!(
            store.put_enrollment_token(&iname("r1"), [5; 10], &[9; 32], kind, T0, T0 + 900),
            Err(AccessError::JobIdentity)
        ));
    }
    assert_eq!(store.ready().unwrap().generation, generation);
    assert_eq!(audit_count(&store), audits);
}

#[test]
fn a_certificate_never_stands_for_a_job() {
    let (store, cert) = world();
    let principal = store.authenticate(&cert, T0 + 10, peer()).unwrap();
    assert!(store.renewal_cap(&principal, T0 + 10).is_ok());
    make_job(&store, "r1");
    let (generation, audits) = (store.ready().unwrap().generation, audit_count(&store));
    let as_job = PresentedCertificate {
        kind: IdentityKind::Job,
        ..cert
    };
    for presented in [cert, as_job] {
        assert!(matches!(
            store.authenticate(&presented, T0 + 10, peer()),
            Err(AccessError::Unauthenticated(
                AuthFailure::UnknownCertificate { .. }
            ))
        ));
    }
    // A principal that was accepted before is not accepted again.
    assert!(matches!(
        store.renewal_cap(&principal, T0 + 10),
        Err(AccessError::Unauthenticated(_))
    ));
    assert!(matches!(
        store.principal_status(&principal),
        Err(AccessError::Unauthenticated(_))
    ));
    assert!(matches!(
        store.unenroll(&principal, T0 + 10, peer()),
        Err(AccessError::Unauthenticated(_))
    ));
    let renewed = NewCertificate {
        serial: [6; 16],
        ca_id: 1,
        issued_at: T0 + 10,
        not_after: T0 + 86_400,
    };
    assert!(matches!(
        store.record_renewal(&principal, &renewed, T0 + 10, peer()),
        Err(AccessError::Unauthenticated(_))
    ));
    let context = Context {
        repository: RepositorySlug::new("web").unwrap(),
        environment: None,
    };
    let name = VariableName::new("NAME").unwrap();
    assert!(matches!(
        store.read_variable(&principal, &context, &name, None, peer()),
        Err(AccessError::Unauthenticated(_))
    ));
    assert_eq!(store.ready().unwrap().generation, generation);
    assert_eq!(audit_count(&store), audits);
}

#[test]
fn an_enrollment_cannot_complete_for_a_job() {
    let (store, _) = world();
    make_job(&store, "p1");
    let (generation, audits) = (store.ready().unwrap().generation, audit_count(&store));
    let result = store.complete_enrollment(
        [2; 10],
        &NewCertificate {
            serial: [4; 16],
            ca_id: 1,
            issued_at: T0,
            not_after: T0 + 86_400,
        },
        T0 + 5,
        peer(),
    );
    assert!(matches!(result, Err(AccessError::JobIdentity)));
    assert_eq!(store.ready().unwrap().generation, generation);
    assert_eq!(audit_count(&store), audits);
}

/// `ca replace` sends machines back to enrollment. A job has no certificate and cannot enroll,
/// so it must stay as it is, and it must not be listed as a machine to enroll again.
#[test]
fn a_replaced_ca_leaves_a_job_as_it_is() {
    let (store, _) = world();
    assert_eq!(
        store.ca_replace_plan().unwrap().identities_to_enroll_again,
        [iname("r1")]
    );
    make_job(&store, "r1");
    let plan = store.ca_replace_plan().unwrap();
    assert_eq!(plan.identities_to_enroll_again, []);
    let outcome = store
        .ca_replace(
            &CaRecord {
                ca_id: plan.next_ca_id,
                state: crate::access::CaState::Active,
                cert_der: vec![0x30, 0x03, 0x02],
                created_at: T0 + 10,
            },
            &CaKey::new(vec![0xc2; 64]),
            &[1],
            &crate::access::CaReplacePins {
                old: vec![(1, "old-pin".to_owned())],
                new: "new-pin".to_owned(),
            },
        )
        .unwrap();
    assert_eq!(outcome.identities_reset, 0);
    let snap = store.ready().unwrap();
    let job = snap
        .data
        .identities
        .values()
        .find(|i| i.name == iname("r1"))
        .unwrap();
    assert!(job.kind == IdentityKind::Job && job.status == IdentityStatus::Active);
}

#[test]
fn the_message_says_what_to_do_next() {
    let text = AccessError::JobIdentity.to_string();
    let (what, next) = text.split_once(": ").unwrap();
    assert!(!what.is_empty() && next.contains("identity ls"), "{text}");
}
