//! `serafd ca replace` against a running control server (ADR 0023, section 2): the plan, the
//! confirmation, the replace, and every refusal. The confirmation is given by the test, as
//! a terminal would give it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use seraf_core::{IdentityKind, IdentityName};
use seraf_store::{CaState, KdfParams, RecoveryKey, Store};
use serafd::ca;
use serafd::commands::{EXIT_ERROR, EXIT_OK, ca_replace_with};
use serafd::control::cas::{CaPlanRecord, CaReplaceRecord};
use serafd::control::protocol::CaAction;
use serafd::control::{ControlServer, Request, Response, Status, call};
use tempfile::TempDir;
use zeroize::Zeroizing;

const PW: &[u8] = b"a long enough test passphrase";

struct Rig {
    store: Arc<Store>,
    socket: PathBuf,
    _dir: TempDir,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("s")
            .tempdir_in("/tmp")
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = Arc::new(Store::open(&dir.path().join("seraf.db")).unwrap());
        let socket = dir.path().join("c.sock");
        let server =
            ControlServer::bind(&socket, Arc::clone(&store), KdfParams::insecure_for_tests())
                .unwrap();
        thread::spawn(move || {
            let _ = server.serve();
        });
        Self {
            store,
            socket,
            _dir: dir,
        }
    }

    fn send(&self, req: &Request) -> Response {
        call(&self.socket, req).unwrap()
    }

    fn init(&self) {
        let key = RecoveryKey::generate().unwrap();
        let r = self.send(&Request::Init {
            passphrase: Zeroizing::new(PW.to_vec()),
            recovery_key: Zeroizing::new(key.to_text().expose_secret().as_bytes().to_vec()),
        });
        assert_eq!(r.status, Status::Ok, "{}", r.message);
    }

    fn active_pin(&self) -> String {
        let records = self.store.ca_records().unwrap();
        let active = records.iter().find(|c| c.state == CaState::Active).unwrap();
        ca::certificate_pin(&active.cert_der).unwrap().0.to_string()
    }

    fn ids(&self) -> Vec<u32> {
        self.store
            .ca_records()
            .unwrap()
            .iter()
            .map(|c| c.ca_id)
            .collect()
    }
}

#[test]
fn a_confirmed_replace_makes_a_new_ca_and_the_runners_enroll_again() {
    let rig = Rig::new();
    rig.init();
    let name = IdentityName::new("ci-1").unwrap();
    rig.store
        .create_identity(&name, IdentityKind::Runner)
        .unwrap();
    let old_pin = rig.active_pin();

    // The plan, as the command asks for it.
    let planned = rig.send(&Request::CaPlan(CaAction::Replace));
    assert_eq!(planned.status, Status::Ok, "{}", planned.message);
    assert_eq!(CaPlanRecord::decode(&planned.body).unwrap().ca_ids(), [1]);

    let asked = AtomicBool::new(false);
    let code = ca_replace_with(&rig.socket, || {
        asked.store(true, Ordering::SeqCst);
        Ok(())
    });
    assert_eq!(code, EXIT_OK);
    assert!(asked.load(Ordering::SeqCst), "the plan was not confirmed");
    assert_eq!(rig.ids(), [2]);
    assert_ne!(rig.active_pin(), old_pin);
    // `ca show` prints the new pin, which a second `ca replace` would replace again.
    let shown = rig.send(&Request::CaShow);
    assert!(
        shown.message.contains(&rig.active_pin()),
        "{}",
        shown.message
    );
    assert!(!shown.message.contains(&old_pin));
    assert_eq!(
        rig.send(&Request::CaPlan(CaAction::Replace)).status,
        Status::Ok
    );
}

#[test]
fn declining_or_having_no_terminal_changes_nothing() {
    let rig = Rig::new();
    rig.init();
    let before = rig.active_pin();
    // The confirmation fails the way `confirm_yes` does without a terminal or after "no".
    let code = ca_replace_with(&rig.socket, || Err(EXIT_ERROR));
    assert_eq!(code, EXIT_ERROR);
    assert_eq!(rig.ids(), [1]);
    assert_eq!(rig.active_pin(), before);
}

#[test]
fn a_sealed_store_is_refused_before_anything_is_asked() {
    let rig = Rig::new();
    rig.init();
    assert_eq!(rig.send(&Request::Seal).status, Status::Ok);
    let code = ca_replace_with(&rig.socket, || panic!("asked to confirm while sealed"));
    assert_eq!(code, EXIT_ERROR);
    // An uninitialized store too.
    let fresh = Rig::new();
    let code = ca_replace_with(&fresh.socket, || panic!("asked to confirm"));
    assert_eq!(code, EXIT_ERROR);
}

#[test]
fn a_plan_that_changed_is_refused_with_the_next_step() {
    let rig = Rig::new();
    rig.init();
    // Another operator replaced the CA between the plan and the confirmation: the daemon
    // gets the old numbers.
    let code = ca_replace_with(&rig.socket, || {
        let r = rig.send(&Request::CaReplace {
            planned_ids: vec![1],
        });
        assert_eq!(r.status, Status::Ok, "{}", r.message);
        Ok(())
    });
    assert_eq!(code, EXIT_ERROR, "the stale replace must fail");
    // Only the first replace happened.
    assert_eq!(rig.ids(), [2]);
    let stale = rig.send(&Request::CaReplace {
        planned_ids: vec![1],
    });
    assert_eq!(stale.status, Status::Conflict);
    assert!(stale.message.contains("`serafd ca replace`"));
    assert_eq!(rig.ids(), [2]);
    let done = CaReplaceRecord::decode(
        &rig.send(&Request::CaReplace {
            planned_ids: vec![2],
        })
        .body,
    )
    .unwrap();
    assert_eq!(done.new_ca_id, 3);
}
