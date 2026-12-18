//! ADR 0023, section 1: the CA set in each phase of a planned rollover, the listener cycle
//! after `ca rotate` and `ca activate` (through the real control socket), and the
//! handshakes in phases 1 and 2.
//!
//! Like the other tests of the runner API, nothing here prints a key or a response.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use seraf_store::{CaActivatePins, CaRecord, CaReplacePins, CaState};

use super::*;
use crate::api::pki;
use crate::commands::{EXIT_OK, ca_activate_with, ca_rotate_with};
use crate::control::ControlServer;

const DAY: i64 = 86_400;

fn pins(store: &Store) -> Vec<(u32, String)> {
    store
        .ca_records()
        .unwrap()
        .iter()
        .map(|c| (c.ca_id, format!("sha256:test{}", c.ca_id)))
        .collect()
}

/// A rotate as the control server does it: the next CA is made and stored.
fn rotate(fx: &Fixture) -> CaRecord {
    let plan = fx.store.ca_rotate_plan().unwrap();
    let (mut record, key, summary) = ca::generate(plan.next_ca_id, ca::now()).unwrap();
    record.state = CaState::Next;
    let ids: Vec<u32> = plan.cas.iter().map(|c| c.ca_id).collect();
    fx.store
        .ca_rotate(
            &record,
            &key,
            &ids,
            &CaReplacePins {
                old: pins(&fx.store),
                new: summary.pin.to_string(),
            },
        )
        .unwrap();
    ca::refresh(&fx.store);
    record
}

/// An activation as the control server does it.
fn activate(fx: &Fixture) {
    let ids: Vec<u32> = fx
        .store
        .ca_records()
        .unwrap()
        .iter()
        .map(|c| c.ca_id)
        .collect();
    fx.store
        .ca_activate(
            &ids,
            &CaActivatePins {
                pins: pins(&fx.store),
            },
        )
        .unwrap();
    ca::refresh(&fx.store);
}

/// A runner of CA 1 whose certificate was issued after the readiness margin of the rotate
/// (as a renewal an hour or more after the rotate would be): it does not block the
/// activation, and it keeps CA 1 in use afterwards.
fn late_runner(fx: &Fixture, who: &str) -> Client {
    let name = IdentityName::new(who).unwrap();
    let info = fx
        .store
        .create_identity(&name, IdentityKind::Runner)
        .unwrap();
    for rule in web_rules() {
        fx.store.add_rule(&name, &rule).unwrap();
    }
    let now = ca::now_secs();
    fx.store
        .put_enrollment_token(
            &name,
            [200; 10],
            &[9; 32],
            IdentityKind::Runner,
            now,
            now + 900,
        )
        .unwrap();
    let key = keypair_p384();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap();
    let csr = VerifiedCsr::from_der(csr.der().as_ref()).unwrap();
    let issued = fx
        .active_ca()
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: info.id,
                kind: IdentityKind::Runner,
                name: &name,
                not_after_cap: None,
            },
            ca::now(),
        )
        .unwrap();
    let serial = *issued.serial.as_bytes();
    let not_after = i64::try_from(issued.validity.not_after.as_secs()).unwrap();
    fx.store
        .complete_enrollment(
            [200; 10],
            &NewCertificate {
                serial,
                ca_id: 1,
                issued_at: now + 3601,
                not_after,
            },
            now,
            "127.0.0.1:1".parse().unwrap(),
        )
        .unwrap();
    Client {
        name,
        id: info.id,
        serial,
        not_after,
        chain: vec![issued.der],
        key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    }
}

fn der_of(fx: &Fixture, id: u32) -> Vec<u8> {
    fx.store
        .ca_records()
        .unwrap()
        .into_iter()
        .find(|c| c.ca_id == id)
        .unwrap()
        .cert_der
}

#[test]
fn the_ca_set_follows_the_phases_of_a_rollover() {
    let fx = fixture();
    let now = ca::now_secs();
    // Phase 0: one CA.
    let set = pki::load(&fx.store, now).unwrap();
    assert!(set.roots.len() == 1 && set.bundle.len() == 1 && set.issuer_id == 1);
    assert!(set.epoch == vec![(1, CaState::Active, true)]);

    // Phase 1: A active, B next. Roots are A; the bundle is A and B; A signs.
    rotate(&fx);
    let set = pki::load(&fx.store, now).unwrap();
    assert!(set.issuer_id == 1);
    assert!(set.roots.len() == 1 && set.roots[0].der().as_ref() == der_of(&fx, 1).as_slice());
    assert!(set.bundle.len() == 2);
    assert!(set.epoch == vec![(1, CaState::Active, true), (2, CaState::Next, false)]);

    // Phase 2 with a certificate that names A: B active, A retired and still a root. The
    // bundle is B only, and B signs.
    late_runner(&fx, "ci-1");
    activate(&fx);
    let set = pki::load(&fx.store, now).unwrap();
    assert!(set.issuer_id == 2);
    assert!(
        set.roots.len() == 2,
        "the retired CA is a root while it is in use"
    );
    assert!(set.roots[0].der().as_ref() == der_of(&fx, 2).as_slice());
    assert!(set.roots[1].der().as_ref() == der_of(&fx, 1).as_slice());
    assert!(set.bundle.len() == 1 && set.bundle[0].der().as_ref() == der_of(&fx, 2).as_slice());
    assert!(set.epoch == vec![(1, CaState::Retired, true), (2, CaState::Active, true)]);

    // The same rows at a time when no certificate that names A is accepted any more: A
    // leaves the roots (the daemon's clock decides), and the epoch differs.
    let later = now + 40 * DAY;
    let set = pki::load(&fx.store, later).unwrap();
    assert!(
        set.roots.len() == 1,
        "a retired CA that is not in use is no root"
    );
    assert!(set.epoch == vec![(1, CaState::Retired, false), (2, CaState::Active, true)]);
}

#[test]
fn a_phase_2_set_without_a_certificate_naming_the_retired_ca_has_one_root() {
    let fx = fixture();
    rotate(&fx);
    // No runner: the store is ready at once.
    activate(&fx);
    let set = pki::load(&fx.store, ca::now_secs()).unwrap();
    assert!(set.roots.len() == 1 && set.bundle.len() == 1);
    assert!(set.epoch == vec![(1, CaState::Retired, false), (2, CaState::Active, true)]);
}

#[test]
fn a_rotate_and_an_activation_restart_the_listener_cycle_through_the_control_socket() {
    let fx = fixture();
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("c.sock");
    let server = ControlServer::bind(&socket, Arc::clone(&fx.store), kdf())
        .unwrap()
        .with_runner_api(fx.control.clone());
    std::thread::spawn(move || {
        let _ = server.serve();
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let before = server_certificate(fx.addr()).await;
        let old_ca = CaCertificate::from_der(&fx.ca_der).unwrap();
        assert!(old_ca.issued(&before));

        // Rotate: the cycle restarts (a new server key), and the server certificate still
        // comes from the active CA.
        let path = socket.clone();
        let code = tokio::task::spawn_blocking(move || ca_rotate_with(&path, || Ok(())))
            .await
            .unwrap();
        assert_eq!(code, EXIT_OK);
        let after_rotate = wait_for_a_new_cycle(&fx, &before).await;
        assert!(old_ca.issued(&after_rotate), "A still signs in phase 1");
        assert_eq!(fx.store.ca_records().unwrap().len(), 2);

        // Activate: another restart, and the server certificate now comes from B.
        let path = socket.clone();
        let code = tokio::task::spawn_blocking(move || ca_activate_with(&path, || Ok(())))
            .await
            .unwrap();
        assert_eq!(code, EXIT_OK);
        let after_activate = wait_for_a_new_cycle(&fx, &after_rotate).await;
        let new_ca = CaCertificate::from_der(&der_of(&fx, 2)).unwrap();
        assert!(
            new_ca.issued(&after_activate),
            "B signs after the activation"
        );
        assert!(!old_ca.issued(&after_activate));
    });
}

#[tokio::test]
async fn phase_2_accepts_a_retired_ca_certificate_with_its_record_and_phase_1_refuses_next() {
    let fx = fixture();
    let before = server_certificate(fx.addr()).await;
    let next = rotate(&fx);
    fx.poke(false);
    let after_rotate = wait_for_a_new_cycle(&fx, &before).await;

    // Phase 1: a certificate that the next CA signed is refused in the handshake, a runner
    // of the active CA is served.
    let subject = keypair_p384();
    let csr = CertificateParams::default()
        .serialize_request(&subject)
        .unwrap();
    let csr = VerifiedCsr::from_der(csr.der().as_ref()).unwrap();
    let key_of_next = {
        // The next CA's key is in the store: rebuild it as the daemon does.
        let cas = fx.store.cas().unwrap();
        let (record, key) = cas.iter().find(|(r, _)| r.ca_id == 2).unwrap();
        ca::rebuild(record, key).unwrap()
    };
    let early = key_of_next
        .issue_client(
            &ClientCertRequest {
                csr: &csr,
                identity: IdentityId::generate().unwrap(),
                kind: IdentityKind::Runner,
                name: &IdentityName::new("early").unwrap(),
                not_after_cap: None,
            },
            ca::now(),
        )
        .unwrap();
    let config = client_with(&fx, &subject, vec![early.der]);
    assert!(refused_by_tls(&probe(&fx, config).await));
    let runner = late_runner(&fx, "ci-1");
    let channel = fx.channel(Some(&runner)).await;
    assert!(answer(fx.identities(channel).get_status(GetStatusRequest {}).await) == Answer::Ok);

    // Phase 2: the same runner, whose certificate and record name A, is still served; the
    // server certificate comes from B, and the client trusts B only.
    activate(&fx);
    fx.poke(true);
    let after_activate = wait_for_a_new_cycle(&fx, &after_rotate).await;
    let b = CaCertificate::from_der(&record_der(&next)).unwrap();
    assert!(b.issued(&after_activate));
    let config = tls_trusting(&record_der(&next), Some(&runner));
    let channel = fx.channel_with(config).await.unwrap();
    assert!(
        answer(fx.identities(channel).get_status(GetStatusRequest {}).await) == Answer::Ok,
        "a certificate of the retired CA with its record is served in phase 2"
    );

    // A's key was destroyed at the activation: the daemon holds no key for the retired CA, so
    // nothing can sign for it any more.
    assert!(fx.store.cas().unwrap().iter().all(|(r, _)| r.ca_id != 1));
}

fn record_der(record: &CaRecord) -> Vec<u8> {
    record.cert_der.clone()
}

#[tokio::test]
async fn the_retired_ca_leaves_the_roots_when_the_daemon_clock_passes_its_last_certificate() {
    let fx = fixture();
    let before = server_certificate(fx.addr()).await;
    rotate(&fx);
    let runner = late_runner(&fx, "ci-1");
    activate(&fx);
    fx.poke(true);
    let in_phase_2 = wait_for_a_new_cycle(&fx, &before).await;
    let set = pki::load(&fx.store, ca::now_secs()).unwrap();
    assert!(set.roots.len() == 2);
    let _ = runner;

    // Nothing is requested: the daemon's clock passes the end of the runner's certificate,
    // and the cycle notices at its next look that A is no longer a root.
    fx.skew
        .store(u64::try_from(40 * DAY).unwrap(), Ordering::SeqCst);
    wait_for_a_new_cycle(&fx, &in_phase_2).await;
}

#[tokio::test]
async fn the_deletion_of_the_retired_ca_by_any_access_change_restarts_the_cycle() {
    let fx = fixture();
    let before = server_certificate(fx.addr()).await;
    rotate(&fx);
    // No runner: the store is ready at once, and no record names CA 1.
    activate(&fx);
    fx.poke(true);
    let in_phase_2 = wait_for_a_new_cycle(&fx, &before).await;
    assert_eq!(fx.store.ca_records().unwrap().len(), 2);

    // Any later change of the access data deletes the retired row. Nobody asks for a cycle:
    // the supervisor sees the new CA set at its next look.
    fx.store
        .create_identity(&IdentityName::new("ci-1").unwrap(), IdentityKind::Runner)
        .unwrap();
    assert_eq!(fx.store.ca_records().unwrap().len(), 1);
    fx.poke(false);
    wait_for_a_new_cycle(&fx, &in_phase_2).await;
}

#[test]
fn an_epoch_built_from_reads_that_disagree_never_equals_the_stores() {
    let fx = fixture();
    let now = ca::now_secs();
    let keyed = fx.store.cas().unwrap();
    // A rotate lands between the keyed read and the records read.
    rotate(&fx);
    let after = fx.store.ca_records().unwrap();
    let in_use = fx.store.ca_ids_in_use(now).unwrap();
    let mixed = pki::loaded_epoch(&keyed, &after, &in_use);
    assert!(mixed != pki::epoch(&fx.store, now).unwrap());
    // Reads that agree give the store's epoch.
    let keyed_now = fx.store.cas().unwrap();
    assert!(pki::loaded_epoch(&keyed_now, &after, &in_use) == pki::epoch(&fx.store, now).unwrap());
}
