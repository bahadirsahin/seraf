//! `serafd rekey` over the control socket: a store with values, a CA and a UI user is rekeyed,
//! then unsealed with the new passphrase and the new recovery key, and its values are read.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use seraf_auth::clock::ManualClock;
use seraf_auth::password::PasswordParams;
use seraf_auth::service::{AuthConfig, Authenticator, LoginForm, RequestContext};
use seraf_auth::session::MemorySessionStore;
use seraf_auth::{Role, Username};
use seraf_core::{EnvironmentName, RepositorySlug, ValueFormat, VariableName};
use seraf_store::{
    AuthStore, KdfParams, RecoveryKey, SealState, SecuredChoice, Store, Target, TargetName,
};
use serafd::ca::{self, CaState};
use serafd::control::records::{RekeyOutcomeRecord, RekeyPlanRecord};
use serafd::control::{
    ControlServer, NoteAction, NoteBody, Request, Response, Selector, Status, TempPasswordReply,
    UserAdmin, WireRecovery, WireState, call,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const PW: &[u8] = b"a long enough test passphrase";
const NEW_PW: &[u8] = b"a brand new rekey passphrase";
const THIRD_PW: &[u8] = b"yet another long passphrase";

fn short_dir() -> TempDir {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn secret(b: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b.to_vec())
}

fn key_text(key: &RecoveryKey) -> Zeroizing<Vec<u8>> {
    secret(key.to_text().expose_secret().as_bytes())
}

struct Rig {
    store: Arc<Store>,
    auth: Arc<Authenticator>,
    socket: PathBuf,
    _dir: TempDir,
}

impl Rig {
    fn new() -> Self {
        Self::with_db(|_| {})
    }

    /// A rig over a database that `prepare` has already worked on.
    fn with_db(prepare: impl FnOnce(&Path)) -> Self {
        let dir = short_dir();
        let db = dir.path().join("seraf.db");
        prepare(&db);
        let store = Arc::new(Store::open(&db).unwrap());
        let accounts = Arc::new(AuthStore::new(Arc::clone(&store)));
        let auth = Arc::new(
            Authenticator::new(
                AuthConfig {
                    password_params: PasswordParams::insecure_for_tests(),
                    issuer: "Seraf".to_owned(),
                },
                accounts.clone(),
                Arc::new(MemorySessionStore::new()),
                accounts.clone(),
                Arc::new(ManualClock::new(1_800_000_000)),
            )
            .unwrap(),
        );
        let socket = dir.path().join("c.sock");
        let server =
            ControlServer::bind(&socket, Arc::clone(&store), KdfParams::insecure_for_tests())
                .unwrap()
                .with_accounts(UserAdmin::new(Arc::clone(&auth), accounts));
        thread::spawn(move || {
            let _ = server.serve();
        });
        Self {
            store,
            auth,
            socket,
            _dir: dir,
        }
    }

    fn send(&self, req: &Request) -> Response {
        call(&self.socket, req).unwrap()
    }

    fn init(&self, key: &RecoveryKey) {
        let r = self.send(&Request::Init {
            passphrase: secret(PW),
            recovery_key: key_text(key),
        });
        assert_eq!(r.status, Status::Ok, "{}", r.message);
    }

    fn set(&self, target: Selector, name: &str, value: &str, secured: SecuredChoice) {
        let create = !matches!(target, Selector::Global);
        let r = self.send(&Request::VarSet {
            target,
            name: VariableName::new(name).unwrap(),
            secured,
            create,
            lifecycle: seraf_store::LifecycleChange::default(),
            format: ValueFormat::Text,
            file_name: None,
            value: secret(value.as_bytes()),
        });
        assert_eq!(r.status, Status::Ok, "{}", r.message);
    }

    fn read(&self, target: &Target, name: &str) -> String {
        self.store
            .get_variable(target, &VariableName::new(name).unwrap(), None)
            .unwrap()
            .unwrap()
            .value
            .expose_secret()
            .to_owned()
    }

    fn sign_in(&self, name: &str, password: &str) -> bool {
        self.auth
            .login(
                &RequestContext {
                    peer_uid: Some(1000),
                    user_agent: None,
                    presented_tokens: vec![],
                },
                &LoginForm {
                    username: name.to_owned(),
                    password: Zeroizing::new(password.to_owned()),
                    code: String::new(),
                },
            )
            .is_ok()
    }

    fn rekey(&self, pw: &[u8], new_pw: &[u8], key: &RecoveryKey) -> Response {
        self.send(&Request::Rekey {
            passphrase: secret(pw),
            new_passphrase: secret(new_pw),
            new_recovery_key: key_text(key),
        })
    }
}

fn recovery_of(key: &RecoveryKey) -> WireRecovery {
    WireRecovery::Present(key.id().to_bytes())
}

#[test]
fn a_rekey_over_the_socket_keeps_every_value_and_replaces_every_credential() {
    let rig = Rig::new();
    let old_key = RecoveryKey::generate().unwrap();
    rig.init(&old_key);
    let slug = RepositorySlug::new("web").unwrap();
    let env = EnvironmentName::new("production").unwrap();
    rig.set(Selector::Global, "G", "global value", SecuredChoice::Keep);
    rig.set(
        Selector::Repository(slug.clone()),
        "R",
        "repository value",
        SecuredChoice::Keep,
    );
    rig.set(
        Selector::Environment(slug.clone(), env.clone()),
        "E",
        "secured environment value",
        SecuredChoice::Secured,
    );
    // A UI user in the setup state, with a temporary password.
    let user = rig.send(&Request::UserAdd {
        name: Username::parse("ayse").unwrap(),
        role: Role::Admin,
        expires_secs: 3600,
    });
    assert_eq!(user.status, Status::Ok, "{}", user.message);
    let temp = TempPasswordReply::decode(&user.body)
        .unwrap()
        .password
        .to_string();

    // The plan comes first and changes nothing.
    let plan = rig.send(&Request::RekeyPlan);
    assert_eq!(plan.status, Status::Ok, "{}", plan.message);
    let plan = RekeyPlanRecord::decode(&plan.body).unwrap();
    assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
    assert_eq!(plan.values, 3);
    assert_eq!(plan.ca_keys, 1);
    assert!(plan.credentials >= 1);
    assert_eq!(rig.send(&Request::Status).recovery, recovery_of(&old_key));
    assert!(matches!(ca::cached(&rig.store), Some(CaState::Ready(_))));

    // The rekey.
    let new_key = RecoveryKey::generate().unwrap();
    let r = rig.rekey(PW, NEW_PW, &new_key);
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    assert_eq!(r.state, WireState::Unsealed);
    assert_eq!(r.recovery, recovery_of(&new_key));
    let done = RekeyOutcomeRecord::decode(&r.body).unwrap();
    assert_eq!(done.master_key_id, done.previous_master_key_id + 1);
    assert_eq!(done.values, 3);
    assert_eq!(done.ca_keys, 1);
    assert_eq!(done.recovery_key, new_key.id().to_bytes());
    assert_eq!(done.previous_recovery_key, Some(old_key.id().to_bytes()));
    assert!(!done.passphrase_kept);
    for text in [PW, NEW_PW] {
        let text = String::from_utf8_lossy(text);
        assert!(!r.message.contains(text.as_ref()), "{}", r.message);
    }
    // The CA was checked again and still works, and values read while unsealed.
    assert!(matches!(ca::cached(&rig.store), Some(CaState::Ready(_))));
    assert_eq!(rig.read(&Target::Global, "G"), "global value");
    // The user's temporary password was re-encrypted: it works for its first sign-in.
    assert!(rig.sign_in("ayse", &temp));

    // Seal; the old passphrase and recovery key are dead, the new passphrase opens.
    assert_eq!(rig.send(&Request::Seal).status, Status::Ok);
    let r = rig.send(&Request::Unseal(secret(PW)));
    assert_eq!(r.status, Status::WrongPassphrase);
    let r = rig.send(&Request::Recover {
        recovery_key: key_text(&old_key),
        new_passphrase: secret(THIRD_PW),
    });
    assert_eq!(r.status, Status::WrongRecoveryKey);
    assert_eq!(rig.store.state(), SealState::Sealed);
    let r = rig.send(&Request::Unseal(secret(NEW_PW)));
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    let repo = rig.store.ensure_repository(&slug).unwrap();
    let environment = rig.store.ensure_environment(&repo, &env).unwrap();
    assert_eq!(rig.read(&Target::Global, "G"), "global value");
    assert_eq!(rig.read(&Target::Repository(repo), "R"), "repository value");
    assert_eq!(
        rig.read(&Target::Environment(environment), "E"),
        "secured environment value"
    );

    // The new recovery key sets a new passphrase and opens the store, values intact.
    assert_eq!(rig.send(&Request::Seal).status, Status::Ok);
    let r = rig.send(&Request::Recover {
        recovery_key: key_text(&new_key),
        new_passphrase: secret(THIRD_PW),
    });
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    assert_eq!(r.state, WireState::Unsealed);
    assert_eq!(rig.read(&Target::Global, "G"), "global value");
    assert_eq!(rig.send(&Request::Seal).status, Status::Ok);
    assert_eq!(
        rig.send(&Request::Unseal(secret(THIRD_PW))).status,
        Status::Ok
    );
}

#[test]
fn a_rekey_can_keep_the_passphrase() {
    let rig = Rig::new();
    let key = RecoveryKey::generate().unwrap();
    rig.init(&key);
    rig.set(Selector::Global, "G", "v", SecuredChoice::Keep);
    let new_key = RecoveryKey::generate().unwrap();
    let r = rig.rekey(PW, PW, &new_key);
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    assert!(RekeyOutcomeRecord::decode(&r.body).unwrap().passphrase_kept);
    rig.send(&Request::Seal);
    assert_eq!(rig.send(&Request::Unseal(secret(PW))).status, Status::Ok);
    assert_eq!(rig.read(&Target::Global, "G"), "v");
}

#[test]
fn refusals_change_nothing_and_say_what_to_do_next() {
    let rig = Rig::new();
    let new_key = RecoveryKey::generate().unwrap();
    // Uninitialized.
    let r = rig.rekey(PW, NEW_PW, &new_key);
    assert_eq!(r.status, Status::InvalidState);
    assert!(r.message.contains("serafd init"), "{}", r.message);
    assert_eq!(rig.send(&Request::RekeyPlan).status, Status::InvalidState);

    let key = RecoveryKey::generate().unwrap();
    rig.init(&key);
    rig.set(Selector::Global, "G", "v", SecuredChoice::Keep);

    // A wrong passphrase, as often as it is tried: nothing changes.
    for _ in 0..3 {
        let r = rig.rekey(b"not the passphrase!!", NEW_PW, &new_key);
        assert_eq!(r.status, Status::WrongPassphrase);
        assert_eq!(r.recovery, recovery_of(&key));
    }

    // Sealed.
    rig.send(&Request::Seal);
    let r = rig.rekey(PW, NEW_PW, &new_key);
    assert_eq!(r.status, Status::InvalidState);
    assert!(r.message.contains("serafd unseal"), "{}", r.message);
    assert_eq!(rig.send(&Request::Unseal(secret(PW))).status, Status::Ok);
    assert_eq!(rig.read(&Target::Global, "G"), "v");
}

#[test]
fn a_blocker_is_planned_refused_with_its_own_text_and_changes_nothing() {
    let key = RecoveryKey::generate().unwrap();
    let rig = Rig::with_db(|db| {
        // A stored value no longer authenticates, as after a write to the volume.
        let store = Store::open(db).unwrap();
        store
            .initialize(
                &seraf_store::Passphrase::from_bytes(PW).unwrap(),
                &key,
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        store
            .set_variable(
                &Target::Global,
                &VariableName::new("G").unwrap(),
                &seraf_core::SecretValue::new("v".to_owned()).unwrap(),
                false,
            )
            .unwrap();
        drop(store);
        corrupt_a_value(db);
    });
    assert_eq!(rig.send(&Request::Unseal(secret(PW))).status, Status::Ok);
    let plan = RekeyPlanRecord::decode(&rig.send(&Request::RekeyPlan).body).unwrap();
    assert_eq!(plan.blockers.len(), 1, "{:?}", plan.blockers);
    assert!(
        plan.blockers[0].contains("serafd var rm"),
        "{}",
        plan.blockers[0]
    );
    let new_key = RecoveryKey::generate().unwrap();
    let r = rig.rekey(PW, NEW_PW, &new_key);
    assert_eq!(r.status, Status::Error);
    assert_eq!(r.message, plan.blockers[0]);
    assert!(
        r.message.contains("then run `serafd rekey` again"),
        "{}",
        r.message
    );
    // The old credentials still work.
    assert_eq!(rig.send(&Request::Status).recovery, recovery_of(&key));
    assert_eq!(rig.send(&Request::Seal).status, Status::Ok);
    assert_eq!(rig.send(&Request::Unseal(secret(PW))).status, Status::Ok);
}

/// Flips a bit of a stored value, like a writer of the volume.
fn corrupt_a_value(db: &Path) {
    let conn = rusqlite::Connection::open(db).unwrap();
    let (id, version, mut blob): (i64, i64, Vec<u8>) = conn
        .query_row(
            "SELECT variable_id, version, value_blob FROM variable_versions LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 1;
    conn.execute(
        "UPDATE variable_versions SET value_blob = ?1 WHERE variable_id = ?2 AND version = ?3",
        rusqlite::params![blob, id, version],
    )
    .unwrap();
}

fn note_request(target: Selector, name: &str, action: NoteAction) -> Request {
    Request::VarNote {
        target,
        name: VariableName::new(name).unwrap(),
        action,
    }
}

#[test]
fn notes_are_counted_reencrypted_and_a_damaged_one_blocks_with_its_command() {
    let key = RecoveryKey::generate().unwrap();
    let web = Selector::Repository(RepositorySlug::new("web").unwrap());
    let rig = Rig::with_db(|db| {
        let store = Store::open(db).unwrap();
        store
            .initialize(
                &seraf_store::Passphrase::from_bytes(PW).unwrap(),
                &key,
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let repo = Target::Repository(
            store
                .ensure_repository(&RepositorySlug::new("web").unwrap())
                .unwrap(),
        );
        for (target, name) in [(&Target::Global, "G"), (&repo, "R"), (&Target::Global, "S")] {
            let name = VariableName::new(name).unwrap();
            store
                .set_variable(
                    target,
                    &name,
                    &seraf_core::SecretValue::new("v".to_owned()).unwrap(),
                    false,
                )
                .unwrap();
        }
        let note = seraf_core::Note::new("where it comes from")
            .unwrap()
            .unwrap();
        for (target, name) in [
            (TargetName::Global, "G"),
            (
                TargetName::Repository(RepositorySlug::new("web").unwrap()),
                "R",
            ),
            (TargetName::Global, "S"),
        ] {
            store
                .set_variable_note_as(
                    &seraf_auth::audit::Actor::Container,
                    &target,
                    &VariableName::new(name).unwrap(),
                    &note,
                    None,
                )
                .unwrap();
        }
        drop(store);
        // The note of R no longer authenticates, as after a write to the volume.
        let conn = rusqlite::Connection::open(db).unwrap();
        let changed = conn
            .execute(
                "UPDATE variable_notes SET note_blob = x'00010203' WHERE variable_id = \
                 (SELECT id FROM variables WHERE name = 'R')",
                [],
            )
            .unwrap();
        assert_eq!(changed, 1);
    });
    assert_eq!(rig.send(&Request::Unseal(secret(PW))).status, Status::Ok);

    // The plan counts the notes it can re-seal and names the command that removes the other.
    let plan = RekeyPlanRecord::decode(&rig.send(&Request::RekeyPlan).body).unwrap();
    assert_eq!((plan.values, plan.notes), (3, 2));
    assert_eq!(
        plan.blockers,
        [
            "the note of R (repository web) does not decrypt, so nothing was changed: remove it with `serafd var note clear --repo web R`, then run `serafd rekey` again"
        ]
    );
    // The rekey is refused with the same words, and nothing changes.
    let new_key = RecoveryKey::generate().unwrap();
    let r = rig.rekey(PW, NEW_PW, &new_key);
    assert_eq!(
        (r.status, r.message.as_str()),
        (Status::Error, plan.blockers[0].as_str())
    );
    assert_eq!(rig.send(&Request::Status).recovery, recovery_of(&key));
    assert_eq!(rig.read(&Target::Global, "G"), "v");

    // After the clear the rekey goes through and counts the notes it re-sealed.
    let r = rig.send(&note_request(web.clone(), "R", NoteAction::Clear));
    assert_eq!(
        (r.status, r.message.as_str()),
        (Status::Ok, "note of R in repository web removed")
    );
    let r = rig.rekey(PW, NEW_PW, &new_key);
    assert_eq!(r.status, Status::Ok, "{}", r.message);
    let done = RekeyOutcomeRecord::decode(&r.body).unwrap();
    assert_eq!((done.values, done.notes), (3, 2));
    // The notes that were re-sealed still read, and the cleared one stays cleared.
    let shown = |target, name| {
        let r = rig.send(&note_request(target, name, NoteAction::Show));
        NoteBody::decode(&r.body).unwrap()
    };
    let text = NoteBody::Text("where it comes from".into());
    assert_eq!(shown(Selector::Global, "G"), text);
    assert_eq!(shown(Selector::Global, "S"), text);
    assert_eq!(shown(web, "R"), NoteBody::None);
}
