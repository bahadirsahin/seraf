//! `ca replace` on the daemon side (ADR 0023, section 2): the plan, and the replace itself.
//!
//! The daemon makes the new CA (a P-384 key and certificate) before the store takes any
//! lock, and the store deletes every old CA row without decrypting a key, so a replace
//! works when the active CA is damaged. Nothing here puts key material in an answer, a
//! message or the log: the answers carry pins, numbers and counts.

use seraf_store::{AccessError, CaReplacePins, Store, StoreError};
use tracing::error;

use super::cas::{CaPlanRecord, CaReplaceRecord, UNREADABLE, texts};
use super::protocol::{CaAction, MAX_CA_IDS, Response, Status, WireState};
use crate::ca;

/// Every refusal says what to do next.
fn refuse(store: &Store, err: &AccessError) -> Response {
    let state = WireState::from(store.state());
    match err {
        AccessError::Sealed | AccessError::Store(StoreError::Sealed) => {
            Response::new(Status::InvalidState, state, texts::SEALED)
        }
        AccessError::Store(StoreError::NotInitialized) => {
            Response::new(Status::InvalidState, state, texts::NOT_INITIALIZED)
        }
        AccessError::AccessIntegrity => {
            Response::new(Status::AccessFailed, state, texts::ACCESS_FAILED)
        }
        AccessError::NoCa => Response::new(Status::NotFound, state, texts::NO_CA),
        AccessError::CaPlanChanged => Response::new(Status::Conflict, state, texts::PLAN_CHANGED),
        other => {
            error!("ca replace failed: {other}");
            Response::new(Status::Error, state, texts::FAILED)
        }
    }
}

/// `CA_PLAN`: what a replace would do. Reads only; changes nothing.
pub(super) fn plan(store: &Store, action: CaAction) -> Response {
    let CaAction::Replace = action;
    let state = WireState::from(store.state());
    let plan = match store.ca_replace_plan() {
        Ok(plan) => plan,
        Err(e) => return refuse(store, &e),
    };
    if plan.cas.len() > MAX_CA_IDS {
        return Response::new(Status::Error, state, texts::too_many_rows(plan.cas.len()));
    }
    match CaPlanRecord::from_plan(&plan).encode() {
        Ok(body) => Response::new(Status::Ok, state, "a CA replace can go ahead").with_body(body),
        Err(_) => Response::new(Status::Error, state, texts::PLAN_TOO_LARGE),
    }
}

/// `CA_REPLACE`: replaces every CA with a new one.
pub(super) fn replace(store: &Store, planned_ids: &[u32]) -> Response {
    let state = WireState::from(store.state());
    // The plan, to refuse a stale request before a key is made and to name the old pins.
    let plan = match store.ca_replace_plan() {
        Ok(plan) => plan,
        Err(e) => return refuse(store, &e),
    };
    let mut asked = planned_ids.to_vec();
    asked.sort_unstable();
    asked.dedup();
    let stored: Vec<u32> = plan.cas.iter().map(|c| c.ca_id).collect();
    if asked != stored {
        return refuse(store, &AccessError::CaPlanChanged);
    }
    let (record, key, summary) = match ca::generate(plan.next_ca_id, ca::now()) {
        Ok(made) => made,
        Err(e) => {
            error!("cannot generate the new CA: {e}");
            return Response::new(Status::Error, state, texts::CANNOT_GENERATE);
        }
    };
    let pins = CaReplacePins {
        old: plan
            .cas
            .iter()
            .map(|c| {
                let pin = ca::certificate_pin(&c.cert_der)
                    .map_or_else(|| UNREADABLE.to_owned(), |(p, _)| p.to_string());
                (c.ca_id, pin)
            })
            .collect(),
        new: summary.pin.to_string(),
    };
    let outcome = match store.ca_replace(&record, &key, planned_ids, &pins) {
        Ok(outcome) => outcome,
        Err(e) => return refuse(store, &e),
    };
    // The daemon's cached view of the CA, for `status`.
    ca::refresh(store);
    let record =
        CaReplaceRecord::from_outcome(&outcome, summary.pin.to_string(), summary.not_after);
    let message = format!(
        "CA replaced: the new CA is ca {} (pin {}); {} identities must enroll again",
        record.new_ca_id, record.new_pin, record.identities_reset
    );
    match record.encode() {
        Ok(body) => Response::new(Status::Ok, state, message).with_body(body),
        // The replace is done whatever the body says.
        Err(_) => Response::new(Status::Ok, state, message),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::too_many_lines)]
mod tests {
    use std::net::SocketAddr;

    use seraf_core::{IdentityKind, IdentityName};
    use seraf_store::{
        AuthFailure, CaState, IdentityStatus, KdfParams, NewCertificate, PresentedCertificate,
        RecoveryKey,
    };
    use zeroize::Zeroizing;

    use super::*;
    use crate::control::protocol::Request;
    use crate::control::records::{CaWire, StatusInfo};
    use crate::control::server::dispatch;

    const PW: &[u8] = b"a long enough test passphrase";

    fn kdf() -> KdfParams {
        KdfParams::insecure_for_tests()
    }

    fn ready() -> Store {
        let store = Store::open_in_memory().unwrap();
        let key = RecoveryKey::generate().unwrap();
        let r = dispatch(
            &store,
            kdf(),
            Request::Init {
                passphrase: Zeroizing::new(PW.to_vec()),
                recovery_key: Zeroizing::new(key.to_text().expose_secret().as_bytes().to_vec()),
            },
        );
        assert_eq!(r.status, Status::Ok);
        store
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:4000".parse().unwrap()
    }

    fn name(s: &str) -> IdentityName {
        IdentityName::new(s).unwrap()
    }

    /// An enrolled runner: its identity and the certificate the store recorded for it.
    fn enrolled(store: &Store, who: &str, serial: u8) -> PresentedCertificate {
        let now = ca::now_secs();
        let info = store
            .create_identity(&name(who), IdentityKind::Runner)
            .unwrap();
        store
            .put_enrollment_token(
                &name(who),
                [serial; 10],
                &[9; 32],
                IdentityKind::Runner,
                now,
                now + 900,
            )
            .unwrap();
        let cert = NewCertificate {
            serial: [serial; 16],
            ca_id: ca::FIRST_CA_ID,
            issued_at: now,
            not_after: now + 86_400,
        };
        store
            .complete_enrollment([serial; 10], &cert, now, peer())
            .unwrap();
        PresentedCertificate {
            identity: info.id,
            kind: IdentityKind::Runner,
            serial: cert.serial,
            not_after: cert.not_after,
            issuer_fingerprint: seraf_store::ca_certificate_fingerprint(
                &store.ca_records().unwrap()[0].cert_der,
            ),
        }
    }

    fn plan_of(store: &Store) -> CaPlanRecord {
        let r = dispatch(store, kdf(), Request::CaPlan(CaAction::Replace));
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        CaPlanRecord::decode(&r.body).unwrap()
    }

    fn no_key_material(text: &str) {
        for marker in ["BEGIN", "PRIVATE KEY", "PKCS8", "PKCS#8"] {
            assert!(!text.contains(marker), "{text}");
        }
    }

    #[test]
    fn a_plan_then_a_replace_makes_a_new_ca_and_ends_the_old_certificates() {
        let store = ready();
        let old = enrolled(&store, "ci-1", 1);
        store
            .create_identity(&name("ci-2"), IdentityKind::Runner)
            .unwrap();
        let now = ca::now_secs();
        store
            .put_enrollment_token(
                &name("ci-2"),
                [2; 10],
                &[9; 32],
                IdentityKind::Runner,
                now,
                now + 900,
            )
            .unwrap();
        let old_pin = ca::certificate_pin(&store.ca_records().unwrap()[0].cert_der)
            .unwrap()
            .0
            .to_string();
        assert!(store.authenticate(&old, now + 1, peer()).is_ok());

        let plan = plan_of(&store);
        assert_eq!(plan.ca_ids(), vec![1]);
        assert_eq!(plan.cas[0].pin, old_pin);
        assert_eq!(plan.cas[0].state, CaState::Active);
        assert_eq!(plan.next_ca_id, 2);
        assert_eq!(plan.identities, vec!["ci-1".to_owned()]);
        assert_eq!(plan.token_identities, vec!["ci-2".to_owned()]);
        assert_eq!((plan.unused_tokens, plan.certificates), (1, 1));
        // Planning changes nothing.
        assert_eq!(plan_of(&store), plan);
        assert_eq!(store.ca_records().unwrap().len(), 1);

        let r = dispatch(
            &store,
            kdf(),
            Request::CaReplace {
                planned_ids: plan.ca_ids(),
            },
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        no_key_material(&r.message);
        let done = CaReplaceRecord::decode(&r.body).unwrap();
        assert_eq!(done.old_ca_ids, vec![1]);
        assert_eq!(done.new_ca_id, 2);
        assert_eq!(
            (
                done.identities_reset,
                done.certificates_deleted,
                done.tokens_deleted
            ),
            (1, 1, 1)
        );
        // The new pin is the one printed, the one stored and the one `status` shows.
        let stored = store.ca_records().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!((stored[0].ca_id, stored[0].state), (2, CaState::Active));
        let (pin, not_after) = ca::certificate_pin(&stored[0].cert_der).unwrap();
        assert_eq!(done.new_pin, pin.to_string());
        assert_eq!(done.new_not_after, not_after);
        assert_ne!(done.new_pin, old_pin);
        assert!(r.message.contains(&done.new_pin));
        let status = dispatch(&store, kdf(), Request::Status);
        let info = StatusInfo::decode(&status.body).unwrap();
        assert!(matches!(info.ca, CaWire::Ready { pin: p, .. } if p == done.new_pin));
        assert_eq!(info.cas.len(), 1);

        // The old certificate is refused, the identity must enroll again, the rule holds.
        assert!(matches!(
            store.authenticate(&old, now + 2, peer()),
            Err(seraf_store::AccessError::Unauthenticated(
                AuthFailure::UnknownCertificate { .. }
            ))
        ));
        let identities = store.list_identities().unwrap();
        assert!(
            identities
                .iter()
                .any(|i| i.name == name("ci-1") && i.status == IdentityStatus::Pending)
        );
        // One audit entry, with pins and counts and no key.
        let event = store.audit_events(1).unwrap().remove(0);
        assert_eq!(event.action, "ca.replace");
        assert!(event.detail.contains(&old_pin) && event.detail.contains(&done.new_pin));
        no_key_material(&event.detail);

        // After it a plan shows the new CA only.
        let again = plan_of(&store);
        assert_eq!((again.ca_ids(), again.next_ca_id), (vec![2], 3));
    }

    #[test]
    fn a_stale_plan_is_refused_and_changes_nothing() {
        let store = ready();
        let plan = plan_of(&store);
        let first = dispatch(
            &store,
            kdf(),
            Request::CaReplace {
                planned_ids: plan.ca_ids(),
            },
        );
        assert_eq!(first.status, Status::Ok);
        let before = store.ca_records().unwrap();
        // The same request again names a CA that no longer exists, and so does a request
        // that names too many or too few.
        for ids in [vec![1], vec![1, 2], vec![3], vec![2, 2, 7]] {
            let r = dispatch(&store, kdf(), Request::CaReplace { planned_ids: ids });
            assert_eq!(r.status, Status::Conflict, "{}", r.message);
            assert!(r.message.contains("`serafd ca replace`"), "{}", r.message);
            assert!(r.message.contains("nothing was changed"), "{}", r.message);
        }
        let after = store.ca_records().unwrap();
        assert_eq!(
            after.iter().map(|c| c.ca_id).collect::<Vec<_>>(),
            before.iter().map(|c| c.ca_id).collect::<Vec<_>>()
        );
        assert_eq!(after[0].cert_der, before[0].cert_der);
    }

    #[test]
    fn a_replace_names_the_ids_it_was_planned_for_in_any_order_and_a_duplicate_is_harmless() {
        let store = ready();
        let (mut record, key, _) = ca::generate(2, ca::now()).unwrap();
        record.state = CaState::Next;
        store
            .ca_rotate(
                &record,
                &key,
                &[1],
                &seraf_store::CaReplacePins {
                    old: vec![(1, "sha256:test1".to_owned())],
                    new: "sha256:test2".to_owned(),
                },
            )
            .unwrap();
        let plan = plan_of(&store);
        assert_eq!(plan.ca_ids(), vec![1, 2]);
        assert_eq!(plan.next_ca_id, 3);
        let r = dispatch(
            &store,
            kdf(),
            Request::CaReplace {
                planned_ids: vec![2, 1, 2],
            },
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        let done = CaReplaceRecord::decode(&r.body).unwrap();
        assert_eq!((done.old_ca_ids, done.new_ca_id), (vec![1, 2], 3));
        let ids: Vec<u32> = store
            .ca_records()
            .unwrap()
            .iter()
            .map(|c| c.ca_id)
            .collect();
        assert_eq!(ids, vec![3]);
    }

    #[test]
    fn a_sealed_or_uninitialized_store_is_refused_with_the_next_step() {
        let store = ready();
        store.seal();
        for req in [
            Request::CaPlan(CaAction::Replace),
            Request::CaReplace {
                planned_ids: vec![1],
            },
        ] {
            let r = dispatch(&store, kdf(), req);
            assert_eq!(r.status, Status::InvalidState);
            assert_eq!(r.state, WireState::Sealed);
            assert!(r.message.contains("`serafd unseal`"), "{}", r.message);
            assert!(r.message.contains("`serafd ca replace`"), "{}", r.message);
            assert!(r.body.is_empty());
        }
        let bare = Store::open_in_memory().unwrap();
        let r = dispatch(&bare, kdf(), Request::CaPlan(CaAction::Replace));
        assert_eq!(r.status, Status::InvalidState);
        assert!(r.message.contains("`serafd init`"), "{}", r.message);
        // Nothing was written while sealed.
        let unsealed = dispatch(&store, kdf(), Request::Unseal(Zeroizing::new(PW.to_vec())));
        assert_eq!(unsealed.status, Status::Ok);
        assert_eq!(store.ca_records().unwrap()[0].ca_id, 1);
    }

    #[test]
    fn a_store_without_a_ca_says_to_create_one() {
        let store = Store::open_in_memory().unwrap();
        let key = RecoveryKey::generate().unwrap();
        store
            .initialize(
                &seraf_store::Passphrase::from_bytes(PW).unwrap(),
                &key,
                kdf(),
            )
            .unwrap();
        for req in [
            Request::CaPlan(CaAction::Replace),
            Request::CaReplace {
                planned_ids: vec![1],
            },
        ] {
            let r = dispatch(&store, kdf(), req);
            assert_eq!(r.status, Status::NotFound, "{}", r.message);
            assert!(r.message.contains("`serafd ca init`"), "{}", r.message);
        }
    }

    #[test]
    fn status_and_ca_show_list_every_ca_with_its_state() {
        let store = ready();
        let (mut record, key, summary) = ca::generate(2, ca::now()).unwrap();
        record.state = CaState::Next;
        store
            .ca_rotate(
                &record,
                &key,
                &[1],
                &seraf_store::CaReplacePins {
                    old: vec![(1, "sha256:test1".to_owned())],
                    new: "sha256:test2".to_owned(),
                },
            )
            .unwrap();
        let status = dispatch(&store, kdf(), Request::Status);
        let info = StatusInfo::decode(&status.body).unwrap();
        assert_eq!(info.cas.len(), 2);
        assert_eq!(
            info.cas.iter().map(|c| c.state).collect::<Vec<_>>(),
            vec![CaState::Active, CaState::Next]
        );
        let lines = info.lines(ca::now_secs());
        let next = lines.iter().find(|l| l.starts_with("ca: next")).unwrap();
        assert!(next.contains("ca 2") && next.contains(&summary.pin.to_string()));
        // The active CA keeps its own line, and the list never repeats it.
        assert_eq!(lines.iter().filter(|l| l.starts_with("ca: ")).count(), 2);
        let shown = dispatch(&store, kdf(), Request::CaShow);
        assert_eq!(shown.status, Status::Ok);
        assert!(shown.message.lines().any(|l| l.starts_with("ca: next")));
        assert!(shown.message.lines().any(|l| l.starts_with("pin: ")));
        no_key_material(&shown.message);
        // Sealed: no list at all.
        store.seal();
        let sealed = dispatch(&store, kdf(), Request::Status);
        assert_eq!(StatusInfo::decode(&sealed.body).unwrap().cas, []);
    }
}
