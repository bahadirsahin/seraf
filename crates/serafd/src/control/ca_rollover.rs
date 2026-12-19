//! `ca rotate` and `ca activate` on the daemon side (ADR 0023, section 1): the plans, the
//! rotate, and the activation.
//!
//! The daemon makes the next CA (a P-384 key and certificate) before the store takes any
//! lock. The store checks the rules, takes the commit time itself and destroys the old key at
//! activation. Nothing here puts key material in an answer, a message or the log: the answers
//! carry pins, numbers, counts and times.

use seraf_store::{AccessError, CaActivatePins, CaReplacePins, CaState, Store, StoreError};
use tracing::error;

use super::cas::{CaActivateRecord, CaPlanRecord, CaRotateRecord, UNREADABLE, texts};
use super::protocol::{CaAction, MAX_CA_IDS, Response, Status, WireState};
use crate::ca;

/// Which command a refusal belongs to: its name is in the next step.
#[derive(Clone, Copy)]
enum Command {
    Rotate,
    Activate,
}

impl Command {
    const fn word(self) -> &'static str {
        match self {
            Self::Rotate => "rotate",
            Self::Activate => "activate",
        }
    }
}

/// Every refusal says what to do next.
fn refuse(store: &Store, err: &AccessError, command: Command) -> Response {
    let state = WireState::from(store.state());
    let word = command.word();
    match err {
        AccessError::Sealed | AccessError::Store(StoreError::Sealed) => {
            Response::new(Status::InvalidState, state, texts::sealed(word))
        }
        AccessError::Store(StoreError::NotInitialized) => {
            Response::new(Status::InvalidState, state, texts::not_initialized(word))
        }
        AccessError::AccessIntegrity => {
            Response::new(Status::AccessFailed, state, texts::access_failed(word))
        }
        AccessError::NoCa => Response::new(Status::NotFound, state, err.to_string()),
        AccessError::CaPlanChanged => {
            Response::new(Status::Conflict, state, texts::plan_changed(word))
        }
        // Each of these texts ends with the next step.
        AccessError::CaRolloverInProgress
        | AccessError::CaRetiredPresent { .. }
        | AccessError::CaNoNext
        | AccessError::CaNotReady { .. } => Response::new(Status::Conflict, state, err.to_string()),
        AccessError::CaSetDamaged(why) => {
            error!("ca {word} refused: the stored CAs are damaged: {why}");
            Response::new(Status::Error, state, texts::damaged(word))
        }
        other => {
            error!("ca {word} failed: {other}");
            Response::new(Status::Error, state, texts::failed(word))
        }
    }
}

fn pin_of(cert_der: &[u8]) -> String {
    ca::certificate_pin(cert_der).map_or_else(|| UNREADABLE.to_owned(), |(p, _)| p.to_string())
}

/// The numbers that the request names, sorted and without duplicates.
fn same_ids(asked: &[u32], stored: &[u32]) -> bool {
    let mut asked = asked.to_vec();
    asked.sort_unstable();
    asked.dedup();
    asked == stored
}

/// `CA_PLAN` for a rotate or an activation. Reads only; changes nothing.
pub(super) fn plan(store: &Store, action: CaAction) -> Response {
    let state = WireState::from(store.state());
    let (record, message) = match action {
        CaAction::Rotate => match store.ca_rotate_plan() {
            Ok(plan) => (
                CaPlanRecord::from_rotate_plan(&plan),
                "a CA rotate can go ahead",
            ),
            Err(e) => return refuse(store, &e, Command::Rotate),
        },
        CaAction::Activate => match store.ca_activate_plan(ca::now_secs()) {
            Ok(plan) => {
                let message = if plan.ready {
                    "a CA activation can go ahead"
                } else {
                    "a CA activation is not possible yet: see the identities listed in the plan"
                };
                (CaPlanRecord::from_activate_plan(&plan), message)
            }
            Err(e) => return refuse(store, &e, Command::Activate),
        },
        CaAction::Replace => return super::ca_replace::plan(store),
    };
    if record.cas.len() > MAX_CA_IDS {
        return Response::new(Status::Error, state, texts::too_many_rows(record.cas.len()));
    }
    // Each CA with its readiness or its trusted-until and deleted-after times.
    let record = record.with_view(&store.ca_rollover_view(ca::now_secs()).unwrap_or_default());
    match record.encode() {
        Ok(body) => Response::new(Status::Ok, state, message).with_body(body),
        Err(_) => Response::new(Status::Error, state, texts::PLAN_TOO_LARGE),
    }
}

/// When an activation is possible at the latest after a rotate at `rotated_at`: the same
/// time `status` shows (the store's rule), taken at the rotate itself.
fn activate_by(rotated_at: i64, ready_by: Option<i64>) -> i64 {
    seraf_store::next_ca_ready_by(rotated_at, rotated_at, ready_by).unwrap_or(rotated_at)
}

/// `CA_ROTATE`: creates the next CA.
pub(super) fn rotate(store: &Store, planned_ids: &[u32]) -> Response {
    let state = WireState::from(store.state());
    // The plan, to refuse a stale request before a key is made and to name the pins.
    let plan = match store.ca_rotate_plan() {
        Ok(plan) => plan,
        Err(e) => return refuse(store, &e, Command::Rotate),
    };
    let stored: Vec<u32> = plan.cas.iter().map(|c| c.ca_id).collect();
    if !same_ids(planned_ids, &stored) {
        return refuse(store, &AccessError::CaPlanChanged, Command::Rotate);
    }
    let (mut record, key, summary) = match ca::generate(plan.next_ca_id, ca::now()) {
        Ok(made) => made,
        Err(e) => {
            error!("cannot generate the next CA: {e}");
            return Response::new(Status::Error, state, texts::CANNOT_GENERATE_NEXT);
        }
    };
    record.state = CaState::Next;
    let pins = CaReplacePins {
        old: plan
            .cas
            .iter()
            .map(|c| (c.ca_id, pin_of(&c.cert_der)))
            .collect(),
        new: summary.pin.to_string(),
    };
    let outcome = match store.ca_rotate(&record, &key, planned_ids, &pins) {
        Ok(outcome) => outcome,
        Err(e) => return refuse(store, &e, Command::Rotate),
    };
    // The daemon's cached view of the CA, for `status`.
    ca::refresh(store);
    let ready_by = store
        .ca_activate_plan(ca::now_secs())
        .ok()
        .and_then(|p| p.ready_by);
    let record = CaRotateRecord::from_outcome(
        &outcome,
        summary.pin.to_string(),
        summary.not_after,
        activate_by(outcome.rotated_at, ready_by),
        plan.retired_to_delete,
    );
    let message = format!(
        "CA rotated: the next CA is ca {} (pin {}); runners pick it up at their next renewal, and activation is possible once every machine has renewed, by {} UTC at the latest",
        record.ca_id,
        record.pin,
        seraf_core::format_utc(record.activate_by)
    );
    match record.encode() {
        Ok(body) => Response::new(Status::Ok, state, message).with_body(body),
        // The rotate is done whatever the body says.
        Err(_) => Response::new(Status::Ok, state, message),
    }
}

/// `CA_ACTIVATE`: promotes the next CA and destroys the old key.
pub(super) fn activate(store: &Store, planned_ids: &[u32]) -> Response {
    let state = WireState::from(store.state());
    let plan = match store.ca_activate_plan(ca::now_secs()) {
        Ok(plan) => plan,
        Err(e) => return refuse(store, &e, Command::Activate),
    };
    let stored: Vec<u32> = plan.cas.iter().map(|c| c.ca_id).collect();
    if !same_ids(planned_ids, &stored) {
        return refuse(store, &AccessError::CaPlanChanged, Command::Activate);
    }
    let pins = CaActivatePins {
        pins: plan
            .cas
            .iter()
            .map(|c| (c.ca_id, pin_of(&c.cert_der)))
            .collect(),
    };
    // The store checks the readiness again inside its transaction, at commit time.
    let outcome = match store.ca_activate(planned_ids, &pins) {
        Ok(outcome) => outcome,
        Err(e) => return refuse(store, &e, Command::Activate),
    };
    // The new active CA: its pin is the enrollment pin from now on.
    ca::refresh(store);
    let (pin, not_after) = plan
        .cas
        .iter()
        .find(|c| c.ca_id == outcome.activated_ca_id)
        .and_then(|c| ca::certificate_pin(&c.cert_der))
        .map_or_else(|| (UNREADABLE.to_owned(), 0), |(p, n)| (p.to_string(), n));
    let mut token_identities: Vec<String> = plan
        .unused_tokens
        .iter()
        .map(|(name, _)| name.to_string())
        .collect();
    token_identities.sort();
    token_identities.dedup();
    let tokens_kept = u32::try_from(plan.unused_tokens.len()).unwrap_or(u32::MAX);
    let record =
        CaActivateRecord::from_outcome(&outcome, pin, not_after, tokens_kept, token_identities);
    let message = format!(
        "CA activated: ca {} is active and ca {} is retired and its key destroyed; the new enrollment pin is {}",
        record.activated_ca_id, record.retired_ca_id, record.pin
    );
    match record.encode() {
        Ok(body) => Response::new(Status::Ok, state, message).with_body(body),
        // The activation is done whatever the body says.
        Err(_) => Response::new(Status::Ok, state, message),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::too_many_lines)]
mod tests {
    use std::net::SocketAddr;

    use seraf_core::{IdentityKind, IdentityName};
    use seraf_store::{KdfParams, NewCertificate, PresentedCertificate, RecoveryKey};
    use zeroize::Zeroizing;

    use super::*;
    use crate::control::cas::{CaActivateRecord, CaDetail, CaPlanRecord, CaRotateRecord};
    use crate::control::protocol::Request;
    use crate::control::records::{StatusInfo, TokenReply};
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

    /// An enrolled runner whose certificate was issued by CA 1 just now.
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
            not_after: now + 30 * 86_400,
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

    fn plan_of(store: &Store, action: CaAction) -> CaPlanRecord {
        let r = dispatch(store, kdf(), Request::CaPlan(action));
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        CaPlanRecord::decode(&r.body).unwrap()
    }

    fn rotate_ok(store: &Store) -> CaRotateRecord {
        let plan = plan_of(store, CaAction::Rotate);
        let r = dispatch(
            store,
            kdf(),
            Request::CaRotate {
                planned_ids: plan.ca_ids(),
            },
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        CaRotateRecord::decode(&r.body).unwrap()
    }

    fn activate_response(store: &Store) -> Response {
        let plan = plan_of(store, CaAction::Activate);
        dispatch(
            store,
            kdf(),
            Request::CaActivate {
                planned_ids: plan.ca_ids(),
            },
        )
    }

    fn no_key_material(text: &str) {
        for marker in ["BEGIN", "PRIVATE KEY", "PKCS8", "PKCS#8"] {
            assert!(!text.contains(marker), "{text}");
        }
    }

    fn pin_of_id(store: &Store, id: u32) -> String {
        let record = store
            .ca_records()
            .unwrap()
            .into_iter()
            .find(|c| c.ca_id == id)
            .unwrap();
        pin_of(&record.cert_der)
    }

    #[test]
    fn a_rotate_then_a_refused_activation_then_an_activation() {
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
        let pin_a = pin_of_id(&store, 1);

        // The rotate plan changes nothing and lists the CA.
        let plan = plan_of(&store, CaAction::Rotate);
        assert_eq!((plan.ca_ids(), plan.next_ca_id), (vec![1], 2));
        assert_eq!(plan.retired_to_delete, 0);
        assert_eq!(store.ca_records().unwrap().len(), 1);

        let done = rotate_ok(&store);
        assert_eq!(done.ca_id, 2);
        assert_eq!(done.pin, pin_of_id(&store, 2));
        assert_ne!(done.pin, pin_a);
        // A certificate issued in the first hour still counts as old: margin plus a runner
        // certificate lifetime, later than the end of the one certificate that exists.
        assert_eq!(done.activate_by, done.rotated_at + 3600 + 30 * 86_400);
        assert!(done.activate_by > old.not_after);
        assert_eq!(done.retired_deleted, 0);
        let records = store.ca_records().unwrap();
        assert_eq!(
            records
                .iter()
                .map(|c| (c.ca_id, c.state))
                .collect::<Vec<_>>(),
            vec![(1, CaState::Active), (2, CaState::Next)]
        );
        let event = store.audit_events(1).unwrap().remove(0);
        assert_eq!(event.action, "ca.rotate");
        assert!(event.detail.contains(&pin_a) && event.detail.contains(&done.pin));
        no_key_material(&event.detail);

        // `status` and `ca show` list both CAs; the next one says why it is not ready, and
        // `ca show` has both pins.
        let status = dispatch(&store, kdf(), Request::Status);
        let info = StatusInfo::decode(&status.body).unwrap();
        let lines = info.lines(ca::now_secs());
        let next = lines.iter().find(|l| l.starts_with("ca: next")).unwrap();
        // The same time as `rotate` said, during the first hour.
        let by = seraf_core::format_utc(done.activate_by);
        assert!(
            next.contains(&format!(
                "ready once every machine has renewed, by {by} UTC at the latest (1 identity"
            )),
            "{next}"
        );
        assert!(lines.iter().any(|l| l.starts_with("ca: active   ca 1")));
        let shown = dispatch(&store, kdf(), Request::CaShow);
        assert!(shown.message.contains(&pin_a) && shown.message.contains(&done.pin));
        assert!(
            shown
                .message
                .contains(&format!("by {by} UTC at the latest"))
        );
        no_key_material(&shown.message);

        // The activation plan lists the identity that blocks it, and the activation is
        // refused with the next step. Nothing changes: CA 1 still signs and works.
        let plan = plan_of(&store, CaAction::Activate);
        assert!(!plan.ready);
        assert_eq!(plan.blocking_count, 1);
        assert_eq!(plan.blocking[0].identity, "ci-1");
        assert_eq!(plan.blocking[0].not_after, old.not_after);
        assert_eq!(plan.ready_by, Some(done.activate_by));
        assert_eq!((plan.activate_ca_id, plan.retire_ca_id), (2, 1));
        assert_eq!(plan.token_identities, vec!["ci-2".to_owned()]);
        assert!(matches!(
            plan.cas[1].detail,
            CaDetail::Next {
                ready: false,
                blocking: 1,
                ..
            }
        ));
        let refused = activate_response(&store);
        assert_eq!(refused.status, Status::Conflict, "{}", refused.message);
        assert!(refused.message.contains("`serafd identity revoke NAME`"));
        assert!(refused.message.contains("wait until"));
        assert!(refused.message.contains(&by), "{}", refused.message);
        assert_eq!(store.ca_records().unwrap()[0].state, CaState::Active);
        assert!(store.authenticate(&old, ca::now_secs() + 1, peer()).is_ok());

        // Revoking the identity ends the block; the activation goes ahead.
        store.revoke_identity(&name("ci-1")).unwrap();
        let plan = plan_of(&store, CaAction::Activate);
        assert!(plan.ready, "{plan:?}");
        assert_eq!(plan.blocking_count, 0);
        let r = activate_response(&store);
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        no_key_material(&r.message);
        let done = CaActivateRecord::decode(&r.body).unwrap();
        assert_eq!((done.activated_ca_id, done.retired_ca_id), (2, 1));
        assert_eq!(done.pin, pin_of_id(&store, 2));
        assert_eq!(done.tokens_kept, 1);
        assert_eq!(done.token_identities, vec!["ci-2".to_owned()]);
        assert!(r.message.contains(&done.pin));
        let records = store.ca_records().unwrap();
        assert_eq!(
            records
                .iter()
                .map(|c| (c.ca_id, c.state))
                .collect::<Vec<_>>(),
            vec![(1, CaState::Retired), (2, CaState::Active)]
        );
        let event = store.audit_events(1).unwrap().remove(0);
        assert_eq!(event.action, "ca.activate");
        no_key_material(&event.detail);

        // `token create` now prints the new pin, and so does `ca show` for the active CA.
        let token = dispatch(
            &store,
            kdf(),
            Request::TokenCreate {
                identity: name("ci-2"),
                ttl_secs: 900,
            },
        );
        assert_eq!(token.status, Status::Ok, "{}", token.message);
        assert_eq!(TokenReply::decode(&token.body).unwrap().pin, done.pin);
        let shown = dispatch(&store, kdf(), Request::CaShow);
        assert!(shown.message.starts_with(&format!("pin: {}", done.pin)));
        // The retired CA's line says until when it is trusted and when it is deleted.
        let status = dispatch(&store, kdf(), Request::Status);
        let lines = StatusInfo::decode(&status.body)
            .unwrap()
            .lines(ca::now_secs());
        let retired = lines.iter().find(|l| l.starts_with("ca: retired")).unwrap();
        assert!(retired.contains("no longer signs"), "{retired}");
        assert!(retired.contains("deleted"), "{retired}");
        // The order is active, retired is last.
        assert!(
            lines.iter().position(|l| l.starts_with("ca: active"))
                < lines.iter().position(|l| l.starts_with("ca: retired"))
        );
    }

    #[test]
    fn a_stale_plan_is_refused_and_changes_nothing() {
        let store = ready();
        let before = store.ca_records().unwrap();
        for ids in [vec![2], vec![1, 2], vec![7, 7]] {
            let r = dispatch(&store, kdf(), Request::CaRotate { planned_ids: ids });
            assert_eq!(r.status, Status::Conflict, "{}", r.message);
            assert!(r.message.contains("`serafd ca rotate`"), "{}", r.message);
            assert!(r.message.contains("nothing was changed"), "{}", r.message);
        }
        assert_eq!(store.ca_records().unwrap(), before);
        rotate_ok(&store);
        let before = store.ca_records().unwrap();
        for ids in [vec![1], vec![2], vec![1, 2, 3]] {
            let r = dispatch(&store, kdf(), Request::CaActivate { planned_ids: ids });
            assert_eq!(r.status, Status::Conflict, "{}", r.message);
            assert!(r.message.contains("`serafd ca activate`"), "{}", r.message);
        }
        assert_eq!(store.ca_records().unwrap(), before);
        // The ids may come in any order, and a duplicate is harmless.
        let r = dispatch(
            &store,
            kdf(),
            Request::CaActivate {
                planned_ids: vec![2, 1, 2],
            },
        );
        assert_eq!(r.status, Status::Ok, "{}", r.message);
    }

    #[test]
    fn every_refusal_names_the_next_step() {
        let store = ready();
        // Activate without a next CA.
        let r = dispatch(&store, kdf(), Request::CaPlan(CaAction::Activate));
        assert_eq!(r.status, Status::Conflict);
        assert!(r.message.contains("`serafd ca rotate`"), "{}", r.message);
        // Rotate while a rollover is in progress.
        rotate_ok(&store);
        let r = dispatch(&store, kdf(), Request::CaPlan(CaAction::Rotate));
        assert_eq!(r.status, Status::Conflict);
        assert!(r.message.contains("`serafd ca activate`"), "{}", r.message);
        let r = dispatch(
            &store,
            kdf(),
            Request::CaRotate {
                planned_ids: vec![1, 2],
            },
        );
        assert_eq!(r.status, Status::Conflict);
        assert!(r.message.contains("`serafd ca activate`"), "{}", r.message);
        // Sealed.
        store.seal();
        for req in [
            Request::CaPlan(CaAction::Rotate),
            Request::CaPlan(CaAction::Activate),
            Request::CaRotate {
                planned_ids: vec![1],
            },
            Request::CaActivate {
                planned_ids: vec![1],
            },
        ] {
            let command = match req {
                Request::CaPlan(CaAction::Rotate) | Request::CaRotate { .. } => "rotate",
                _ => "activate",
            };
            let r = dispatch(&store, kdf(), req);
            assert_eq!(r.status, Status::InvalidState);
            assert!(r.message.contains("`serafd unseal`"), "{}", r.message);
            assert!(
                r.message.contains(&format!("`serafd ca {command}` again")),
                "{}",
                r.message
            );
            assert!(r.body.is_empty());
        }
        // Not initialized, and no CA.
        let bare = Store::open_in_memory().unwrap();
        let r = dispatch(&bare, kdf(), Request::CaPlan(CaAction::Rotate));
        assert_eq!(r.status, Status::InvalidState);
        assert!(r.message.contains("`serafd init`"), "{}", r.message);
        let nothing = Store::open_in_memory().unwrap();
        nothing
            .initialize(
                &seraf_store::Passphrase::from_bytes(PW).unwrap(),
                &RecoveryKey::generate().unwrap(),
                kdf(),
            )
            .unwrap();
        for req in [
            Request::CaPlan(CaAction::Rotate),
            Request::CaPlan(CaAction::Activate),
            Request::CaRotate {
                planned_ids: vec![1],
            },
            Request::CaActivate {
                planned_ids: vec![1],
            },
        ] {
            let r = dispatch(&nothing, kdf(), req);
            assert_eq!(r.status, Status::NotFound, "{}", r.message);
            assert!(r.message.contains("`serafd ca init`"), "{}", r.message);
        }
    }

    #[test]
    fn a_rotate_is_refused_while_a_record_names_the_retired_ca() {
        let store = ready();
        // A revoked identity's certificate stays as a record until it is pruned, so it
        // still names the retired CA.
        enrolled(&store, "held", 7);
        rotate_ok(&store);
        store.revoke_identity(&name("held")).unwrap();
        assert_eq!(activate_response(&store).status, Status::Ok);
        let r = dispatch(&store, kdf(), Request::CaPlan(CaAction::Rotate));
        assert_eq!(r.status, Status::Conflict, "{}", r.message);
        assert!(r.message.contains("deleted after"), "{}", r.message);
        assert!(
            r.message.contains("`serafd ca rotate` again"),
            "{}",
            r.message
        );
        let r = dispatch(
            &store,
            kdf(),
            Request::CaRotate {
                planned_ids: vec![1, 2],
            },
        );
        assert_eq!(r.status, Status::Conflict, "{}", r.message);
        // `ca show` and `status` say when it is deleted, from the rows alone.
        let shown = dispatch(&store, kdf(), Request::CaShow);
        let line = shown
            .message
            .lines()
            .find(|l| l.starts_with("ca: retired"))
            .unwrap();
        assert!(
            line.contains("no certificate it issued is accepted"),
            "{line}"
        );
        assert!(line.contains("deleted after"), "{line}");
    }

    #[test]
    fn the_retired_ca_is_a_root_while_a_certificate_names_it_and_blocks_a_rotate() {
        let store = ready();
        rotate_ok(&store);
        // A certificate issued by CA 1 an hour after the rotate does not block (it came with
        // the bundle [1, 2]), and it keeps CA 1 in use after the activation.
        let now = ca::now_secs();
        let info = store
            .create_identity(&name("late"), IdentityKind::Runner)
            .unwrap();
        store
            .put_enrollment_token(
                &name("late"),
                [5; 10],
                &[9; 32],
                IdentityKind::Runner,
                now,
                now + 900,
            )
            .unwrap();
        let later = now + 3601;
        store
            .complete_enrollment(
                [5; 10],
                &NewCertificate {
                    serial: [5; 16],
                    ca_id: 1,
                    issued_at: later,
                    not_after: later + 86_400,
                },
                now,
                peer(),
            )
            .unwrap();
        let _ = info;
        // The certificate counts as issued after the margin, so it does not block.
        let r = activate_response(&store);
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        assert_eq!(store.ca_ids_in_use(now).unwrap(), vec![1]);
        let shown = dispatch(&store, kdf(), Request::CaShow);
        let line = shown
            .message
            .lines()
            .find(|l| l.starts_with("ca: retired"))
            .unwrap();
        assert!(
            line.contains("trusted for its certificates until"),
            "{line}"
        );
        // A new rotate is refused while a record still names the retired CA, with its
        // deletion time and the next step.
        let r = dispatch(&store, kdf(), Request::CaPlan(CaAction::Rotate));
        assert_eq!(r.status, Status::Conflict, "{}", r.message);
        assert!(r.message.contains("deleted after"), "{}", r.message);
        assert!(
            r.message.contains("`serafd ca rotate` again"),
            "{}",
            r.message
        );
    }

    #[test]
    fn a_rotate_deletes_a_retired_ca_that_no_record_names_and_says_so_in_the_plan() {
        let store = ready();
        rotate_ok(&store);
        // No certificate exists, so the store is ready at once.
        assert_eq!(activate_response(&store).status, Status::Ok);
        assert_eq!(store.ca_records().unwrap().len(), 2);
        let plan = plan_of(&store, CaAction::Rotate);
        assert_eq!(plan.retired_to_delete, 1);
        assert_eq!(plan.next_ca_id, 3);
        let done = rotate_ok(&store);
        assert_eq!((done.ca_id, done.retired_deleted), (3, 1));
        let ids: Vec<u32> = store
            .ca_records()
            .unwrap()
            .iter()
            .map(|c| c.ca_id)
            .collect();
        assert_eq!(ids, vec![2, 3]);
        let actions: Vec<String> = store
            .audit_events(10)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert!(actions.contains(&"ca.delete".to_owned()), "{actions:?}");
        assert!(actions.contains(&"ca.rotate".to_owned()), "{actions:?}");
    }
}
