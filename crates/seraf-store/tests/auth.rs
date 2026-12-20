//! The operator account store (ADR 0020) over a real SQLite file: the `seraf-auth` service
//! end to end, tampering with the stored columns, concurrent compare-and-set and migration.
//! Passwords, keys and codes are random at run time.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]

mod common;

use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use common::{edit, new_db, params, pass, query_i64, recovery};
use rusqlite::Connection;
use seraf_auth::audit::{Actor, AuditOutcome, AuditRecord, action};
use seraf_auth::clock::{Clock, ManualClock};
use seraf_auth::consts::{TEMP_DEFAULT, TOTP_PERIOD};
use seraf_auth::password::{Hasher, PasswordParams};
use seraf_auth::recovery::{self, RecoveryCodes};
use seraf_auth::service::{
    AuthConfig, Authed, Authenticator, Freshness, Issued, LoginForm, RecoveryLoginForm,
    RequestContext,
};
use seraf_auth::session::{MemorySessionStore, Stage};
use seraf_auth::store::{AuditReader, AuditSink, StorageError, UserStore};
use seraf_auth::temp::TempPassword;
use seraf_auth::totp::{self, TotpSecret};
use seraf_auth::types::{
    CredentialUpdate, NewUser, Role, TempCredential, TotpUpdate, UserId, UserState, Username,
};
use seraf_auth::{AuthError, SessionEnd};
use seraf_store::{AuthStore, SealState, Store, StoreError};
use tempfile::TempDir;
use zeroize::Zeroizing;

const T0: i64 = 1_800_000_000;

fn uname(s: &str) -> Username {
    Username::parse(s).unwrap()
}

fn rand_pw() -> String {
    format!("pw-{}", TempPassword::generate().unwrap().canonical())
}

fn ctx() -> RequestContext {
    RequestContext {
        peer_uid: Some(1000),
        user_agent: Some("test-agent/1.0".to_owned()),
        presented_tokens: vec![],
    }
}

fn form(name: &str, pw: &str, code: &str) -> LoginForm {
    LoginForm {
        username: name.to_owned(),
        password: Zeroizing::new(pw.to_owned()),
        code: code.to_owned(),
    }
}

fn hasher() -> Hasher {
    Hasher::new(PasswordParams::insecure_for_tests()).unwrap()
}

fn temp_cred(expires_at: i64) -> TempCredential {
    TempCredential {
        hash: hasher().hash(&rand_pw()).unwrap(),
        expires_at,
    }
}

fn code_at(codes: &RecoveryCodes, i: usize) -> Zeroizing<String> {
    Zeroizing::new(codes.canonical().nth(i).unwrap().to_owned())
}

fn probe() -> AuditRecord {
    rec(action::LOGIN, "probe")
}

fn rec(action: &'static str, detail: &str) -> AuditRecord {
    AuditRecord {
        at: T0,
        actor: Actor::Container,
        action,
        outcome: AuditOutcome::Success,
        detail: detail.to_owned(),
    }
}

// ---- the service over the SQLite stores ------------------------------------

struct Acct {
    name: Username,
    password: String,
    secret: TotpSecret,
    codes: Vec<String>,
}

struct Env {
    _dir: TempDir,
    path: PathBuf,
    store: Arc<Store>,
    users: Arc<AuthStore>,
    clock: Arc<ManualClock>,
    auth: Authenticator,
}

impl Env {
    fn new() -> Self {
        let (dir, path) = new_db();
        let store = Store::open(&path).unwrap();
        store.initialize(&pass(), &recovery(), params()).unwrap();
        Self::build(dir, path, store, Arc::new(ManualClock::new(T0)))
    }

    fn build(dir: TempDir, path: PathBuf, store: Store, clock: Arc<ManualClock>) -> Self {
        let store = Arc::new(store);
        let users = Arc::new(AuthStore::new(store.clone()));
        let auth = Authenticator::new(
            AuthConfig {
                password_params: PasswordParams::insecure_for_tests(),
                issuer: "Seraf".to_owned(),
            },
            users.clone(),
            Arc::new(MemorySessionStore::new()),
            users.clone(),
            clock.clone(),
        )
        .unwrap();
        Self {
            _dir: dir,
            path,
            store,
            users,
            clock,
            auth,
        }
    }

    /// Closes the database, lets `f` edit the file like an offline attacker, and reopens it
    /// with a new service, as after a restart. Sessions are gone.
    fn restart_with(self, f: impl FnOnce(&Connection)) -> Self {
        let Self {
            _dir: dir,
            path,
            store,
            users,
            clock,
            auth,
        } = self;
        drop(auth);
        drop(users);
        drop(store);
        f(&Connection::open(&path).unwrap());
        let store = common::reopen(&path);
        Self::build(dir, path, store, clock)
    }

    fn restart(self) -> Self {
        self.restart_with(|_| {})
    }

    fn authed(&self, issued: &Issued) -> Authed {
        self.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
            .unwrap()
    }

    /// The whole first sign-in. Ends one TOTP step later.
    fn onboard(&self, name: &str, role: Role) -> Acct {
        let (_, temp) = self
            .auth
            .add_user(&uname(name), role, TEMP_DEFAULT)
            .unwrap();
        let issued = self
            .auth
            .login(&ctx(), &form(name, &temp.to_string(), ""))
            .unwrap();
        assert_eq!(issued.session.stage, Stage::SetupPassword);
        let password = rand_pw();
        let issued = self
            .auth
            .setup_password(&ctx(), &self.authed(&issued), &password, &password)
            .unwrap();
        let a = self.authed(&issued);
        let secret = (**a.session.pending_totp.as_ref().unwrap()).clone();
        let code = totp::current_code(&secret, self.clock.now());
        let (issued, codes) = self.auth.confirm_totp(&ctx(), &a, &code).unwrap();
        self.auth
            .confirm_codes_saved(&ctx(), &self.authed(&issued))
            .unwrap();
        self.clock.advance(TOTP_PERIOD);
        Acct {
            name: uname(name),
            password,
            secret,
            codes: codes.iter().map(|c| c.to_string()).collect(),
        }
    }

    fn signin(&self, acct: &Acct) -> Result<Issued, AuthError> {
        self.clock.advance(TOTP_PERIOD);
        let code = totp::current_code(&acct.secret, self.clock.now());
        self.auth
            .login(&ctx(), &form(acct.name.as_str(), &acct.password, &code))
    }

    fn user(&self, name: &str) -> seraf_auth::User {
        self.users.find(&uname(name)).unwrap().unwrap()
    }
}

#[test]
fn first_sign_in_sign_in_and_step_up_work_over_sqlite() {
    let e = Env::new();
    let acct = e.onboard("alice", Role::Admin);
    assert_eq!(e.user("alice").state, UserState::Active);
    assert_eq!(acct.codes.len(), 10);
    assert_eq!(e.users.recovery_codes_left(e.user("alice").id).unwrap(), 10);

    let issued = e.signin(&acct).unwrap();
    assert_eq!(issued.session.stage, Stage::Full);
    assert_eq!(e.user("alice").last_login_at, Some(e.clock.now()));

    // A wrong password and a replayed code both fail the same way.
    let code = totp::current_code(&acct.secret, e.clock.now());
    assert!(matches!(
        e.auth.login(&ctx(), &form("alice", &acct.password, &code)),
        Err(AuthError::InvalidCredentials)
    ));
    e.clock.advance(TOTP_PERIOD);
    let fresh = totp::current_code(&acct.secret, e.clock.now());
    assert!(matches!(
        e.auth.login(&ctx(), &form("alice", &rand_pw(), &fresh)),
        Err(AuthError::InvalidCredentials)
    ));

    // Step-up.
    let a = e.authed(&issued);
    assert!(!e.auth.recently_reauthenticated(&a));
    e.clock.advance(TOTP_PERIOD);
    let code = totp::current_code(&acct.secret, e.clock.now());
    e.auth
        .reauthenticate(&ctx(), &a, &acct.password, &code)
        .unwrap();
    assert!(e.auth.recently_reauthenticated(&e.authed(&issued)));

    // The audit trail went to the store's own log, newest first.
    let recent = e.users.recent(100).unwrap();
    assert!(recent.iter().any(|r| r.action == action::USER_ADD));
    assert!(recent.iter().any(|r| r.action == action::SETUP_COMPLETE));
    assert!(recent.iter().any(|r| r.action == action::REAUTH));
    assert!(recent.windows(2).all(|w| w[0].id > w[1].id));
}

#[test]
fn recovery_code_sign_in_consumes_the_code_and_a_new_key_takes_over() {
    let e = Env::new();
    let acct = e.onboard("rita", Role::User);
    let id = e.user("rita").id;
    let code = acct.codes[3].clone();
    let issued = e
        .auth
        .login_recovery(
            &ctx(),
            &RecoveryLoginForm {
                username: "rita".to_owned(),
                password: Zeroizing::new(acct.password.clone()),
                recovery_code: Zeroizing::new(code.clone()),
            },
        )
        .unwrap();
    assert_eq!(e.users.recovery_codes_left(id).unwrap(), 9);
    // The same code does not work twice.
    assert!(
        e.auth
            .login_recovery(
                &ctx(),
                &RecoveryLoginForm {
                    username: "rita".to_owned(),
                    password: Zeroizing::new(acct.password.clone()),
                    recovery_code: Zeroizing::new(code),
                },
            )
            .is_err()
    );
    assert_eq!(e.users.recovery_codes_left(id).unwrap(), 9);

    // Set up the new key; the old one stops working, the new one works.
    let a = e.authed(&issued);
    assert!(matches!(
        a.session.stage,
        Stage::SetupTotp | Stage::ReenrollTotp { .. }
    ));
    let new_secret = (**a.session.pending_totp.as_ref().unwrap()).clone();
    e.clock.advance(TOTP_PERIOD);
    let (issued, new_codes) = e
        .auth
        .confirm_totp(&ctx(), &a, &totp::current_code(&new_secret, e.clock.now()))
        .unwrap();
    assert_eq!(new_codes.len(), 10);
    e.auth
        .confirm_codes_saved(&ctx(), &e.authed(&issued))
        .unwrap();
    assert_eq!(e.users.recovery_codes_left(id).unwrap(), 10);

    e.clock.advance(TOTP_PERIOD);
    let old = totp::current_code(&acct.secret, e.clock.now());
    assert!(matches!(
        e.auth.login(&ctx(), &form("rita", &acct.password, &old)),
        Err(AuthError::InvalidCredentials)
    ));
    let renewed = Acct {
        name: acct.name,
        password: acct.password,
        secret: new_secret,
        codes: vec![],
    };
    assert_eq!(e.signin(&renewed).unwrap().session.stage, Stage::Full);
}

#[test]
fn a_role_change_re_encrypts_and_sign_in_still_works() {
    let e = Env::new();
    let acct = e.onboard("rose", Role::User);
    let id = e.user("rose").id;
    let before = e.users.credentials(id).unwrap().unwrap();

    let epoch_before = e.user("rose").auth_epoch;
    e.auth.set_role(&acct.name, Role::Admin).unwrap();
    assert_eq!(e.user("rose").role, Role::Admin);
    assert_eq!(e.user("rose").auth_epoch, epoch_before + 1);
    let after = e.users.credentials(id).unwrap().unwrap();
    assert_eq!(before.password_hash, after.password_hash);
    assert_eq!(
        before.totp.as_ref().unwrap().expose(),
        after.totp.as_ref().unwrap().expose()
    );
    assert_eq!(before.totp_last_step, after.totp_last_step);

    // Across a restart too, and a full sign-in works under the new role.
    let e = e.restart();
    let issued = e.signin(&acct).unwrap();
    assert_eq!(issued.session.stage, Stage::Full);
    assert_eq!(e.authed(&issued).user.role, Role::Admin);

    // The blobs really changed: with the role edited back by hand they no longer open.
    let e = e.restart_with(|c| {
        c.execute("UPDATE operator_users SET role = 'user'", [])
            .unwrap();
    });
    assert!(matches!(
        e.users.credentials(id),
        Err(StorageError::Backend(_))
    ));
}

#[test]
fn a_used_temporary_password_stays_used_after_a_restart() {
    let e = Env::new();
    let (_, temp) = e
        .auth
        .add_user(&uname("tina"), Role::User, TEMP_DEFAULT)
        .unwrap();
    let typed = temp.to_string();
    assert!(e.auth.login(&ctx(), &form("tina", &typed, "")).is_ok());
    assert!(matches!(
        e.auth.login(&ctx(), &form("tina", &typed, "")),
        Err(AuthError::TemporaryPasswordUsed)
    ));
    let e = e.restart();
    assert!(e.user("tina").temp_used_at.is_some());
    assert!(matches!(
        e.auth.login(&ctx(), &form("tina", &typed, "")),
        Err(AuthError::TemporaryPasswordUsed)
    ));
}

#[test]
fn an_expired_temporary_password_is_refused_and_a_reset_issues_a_new_one() {
    let e = Env::new();
    let (_, temp) = e.auth.add_user(&uname("ed"), Role::User, 300).unwrap();
    e.clock.advance(301);
    assert!(matches!(
        e.auth.login(&ctx(), &form("ed", &temp.to_string(), "")),
        Err(AuthError::TemporaryPasswordExpired)
    ));
    let epoch = e.user("ed").auth_epoch;
    let fresh = e.auth.reset_user(&uname("ed"), TEMP_DEFAULT).unwrap();
    assert_eq!(e.user("ed").auth_epoch, epoch + 1);
    assert!(e.user("ed").temp_used_at.is_none());
    let e = e.restart();
    assert!(
        e.auth
            .login(&ctx(), &form("ed", &fresh.to_string(), ""))
            .is_ok()
    );
}

#[test]
fn sessions_do_not_survive_a_restart_but_accounts_do() {
    let e = Env::new();
    let acct = e.onboard("sam", Role::Admin);
    let issued = e.signin(&acct).unwrap();
    let e = e.restart();
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Unknown))
    ));
    assert_eq!(e.signin(&acct).unwrap().session.stage, Stage::Full);
}

// ---- tampering ------------------------------------------------------------

/// Two active users; returns their accounts and ids.
fn two_users() -> (Env, Acct, Acct) {
    let e = Env::new();
    let a = e.onboard("anna", Role::User);
    let b = e.onboard("bert", Role::User);
    (e, a, b)
}

fn sign_in_fails(e: &Env, acct: &Acct) {
    let id = e.user(acct.name.as_str()).id;
    assert!(
        matches!(e.users.credentials(id), Err(StorageError::Backend(_))),
        "credentials must not decrypt"
    );
    assert!(e.signin(acct).is_err());
}

fn column(c: &Connection, col: &str, id: i64) -> Vec<u8> {
    c.query_row(
        &format!("SELECT {col} FROM operator_users WHERE id = ?1"),
        [id],
        |r| r.get(0),
    )
    .unwrap()
}

fn set_column(c: &Connection, col: &str, id: i64, v: &[u8]) {
    c.execute(
        &format!("UPDATE operator_users SET {col} = ?1 WHERE id = ?2"),
        rusqlite::params![v, id],
    )
    .unwrap();
}

#[test]
fn editing_the_role_breaks_decryption() {
    let (e, a, b) = two_users();
    let e = e.restart_with(|c| {
        c.execute(
            "UPDATE operator_users SET role = 'admin' WHERE username = 'anna'",
            [],
        )
        .unwrap();
    });
    sign_in_fails(&e, &a);
    // The other user is untouched.
    assert!(e.signin(&b).is_ok());
}

#[test]
fn editing_the_username_breaks_decryption() {
    let (e, a, b) = two_users();
    let e = e.restart_with(|c| {
        c.execute(
            "UPDATE operator_users SET username = 'mallory' WHERE username = 'anna'",
            [],
        )
        .unwrap();
    });
    let id = e.user("mallory").id;
    assert!(matches!(
        e.users.credentials(id),
        Err(StorageError::Backend(_))
    ));
    // Renaming it back makes it open again: the bytes are intact, only the binding failed.
    let e = e.restart_with(|c| {
        c.execute(
            "UPDATE operator_users SET username = 'anna' WHERE username = 'mallory'",
            [],
        )
        .unwrap();
    });
    assert!(e.signin(&a).is_ok());
    assert!(e.signin(&b).is_ok());
}

#[test]
fn editing_the_user_id_breaks_decryption() {
    let (e, a, b) = two_users();
    let id = e.user("anna").id.0;
    let e = e.restart_with(|c| {
        c.pragma_update(None, "foreign_keys", "OFF").unwrap();
        c.execute("UPDATE operator_users SET id = 900 WHERE id = ?1", [id])
            .unwrap();
        c.execute(
            "UPDATE operator_recovery_codes SET user_id = 900 WHERE user_id = ?1",
            [id],
        )
        .unwrap();
    });
    assert!(matches!(
        e.users.credentials(UserId(900)),
        Err(StorageError::Backend(_))
    ));
    assert!(e.signin(&a).is_err());
    assert!(e.signin(&b).is_ok());
}

#[test]
fn swapping_two_users_credential_blobs_fails() {
    for col in ["password_blob", "totp_blob"] {
        let (e, a, b) = two_users();
        let (ia, ib) = (e.user("anna").id.0, e.user("bert").id.0);
        let e = e.restart_with(|c| {
            let (x, y) = (column(c, col, ia), column(c, col, ib));
            set_column(c, col, ia, &y);
            set_column(c, col, ib, &x);
        });
        sign_in_fails(&e, &a);
        sign_in_fails(&e, &b);
    }
}

#[test]
fn moving_a_blob_between_fields_of_one_user_fails() {
    let (e, a, b) = two_users();
    let ia = e.user("anna").id.0;
    let e = e.restart_with(|c| {
        let (p, t) = (column(c, "password_blob", ia), column(c, "totp_blob", ia));
        set_column(c, "password_blob", ia, &t);
        set_column(c, "totp_blob", ia, &p);
    });
    sign_in_fails(&e, &a);
    assert!(e.signin(&b).is_ok());
}

#[test]
fn a_failed_set_role_on_a_tampered_row_changes_nothing() {
    let (e, a, _) = two_users();
    let (ia, ib) = (e.user("anna").id.0, e.user("bert").id.0);
    let e = e.restart_with(|c| {
        let y = column(c, "totp_blob", ib);
        set_column(c, "totp_blob", ia, &y);
    });
    let before = e.user("anna");
    let audit_before = e.users.recent(1000).unwrap().len();
    assert!(
        e.users
            .set_role(before.id, Role::Admin, &rec(action::USER_ROLE, "user=anna"))
            .is_err()
    );
    assert_eq!(e.user("anna"), before);
    assert_eq!(e.users.recent(1000).unwrap().len(), audit_before);
    sign_in_fails(&e, &a);
}

// ---- direct store behaviour -------------------------------------------------

fn new_store() -> (TempDir, Arc<Store>, Arc<AuthStore>) {
    let (dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store.initialize(&pass(), &recovery(), params()).unwrap();
    let store = Arc::new(store);
    let users = Arc::new(AuthStore::new(store.clone()));
    (dir, store, users)
}

fn create(users: &AuthStore, name: &str) -> UserId {
    users
        .create(
            &NewUser {
                username: uname(name),
                role: Role::User,
                temp: temp_cred(T0 + 3600),
                created_at: T0,
            },
            &rec(action::USER_ADD, "user=x"),
        )
        .unwrap()
}

struct Active {
    id: UserId,
    codes: RecoveryCodes,
    hash: seraf_auth::password::PasswordHash,
}

fn activate(users: &AuthStore, name: &str, step: u64) -> Active {
    let id = create(users, name);
    let codes = recovery::generate().unwrap();
    let secret = TotpSecret::generate().unwrap();
    let hash = hasher().hash(&rand_pw()).unwrap();
    let epoch = users
        .complete_setup(
            id,
            0,
            &CredentialUpdate {
                password_hash: hash.clone(),
                totp_secret: secret.clone(),
                totp_step: step,
                recovery_codes: &codes,
            },
            &rec(action::SETUP_COMPLETE, "user=x"),
        )
        .unwrap();
    assert_eq!(epoch, 1);
    users
        .mark_active(id, 1, &rec(action::RECOVERY_CONFIRM, "user=x"))
        .unwrap();
    Active { id, codes, hash }
}

#[test]
fn create_assigns_ids_that_are_never_reused() {
    let (dir, store, users) = new_store();
    let base = users.recent(100).unwrap().len();
    let a = create(&users, "one");
    let b = create(&users, "two");
    assert!(b.0 > a.0);
    assert!(matches!(
        users.create(
            &NewUser {
                username: uname("one"),
                role: Role::Admin,
                temp: temp_cred(T0 + 60),
                created_at: T0,
            },
            &rec(action::USER_ADD, "user=one"),
        ),
        Err(StorageError::Conflict)
    ));
    // A refused create leaves no audit entry behind.
    assert_eq!(users.recent(100).unwrap().len(), base + 2);
    assert!(
        users
            .remove(b, &rec(action::USER_REMOVE, "user=two"))
            .unwrap()
    );
    assert!(
        !users
            .remove(b, &rec(action::USER_REMOVE, "user=two"))
            .unwrap()
    );
    let c = create(&users, "three");
    assert!(c.0 > b.0);
    drop((users, store));
    let store = Arc::new(common::reopen(&dir.path().join("seraf.db")));
    let users = AuthStore::new(store);
    let d = create(&users, "four");
    assert!(d.0 > c.0);
    assert_eq!(
        users
            .list()
            .unwrap()
            .iter()
            .map(|u| u.id)
            .collect::<Vec<_>>(),
        [a, c, d]
    );
}

#[test]
fn create_and_reads_round_trip_the_temporary_state() {
    let (_dir, _store, users) = new_store();
    let id = create(&users, "pat");
    let u = users.get(id).unwrap().unwrap();
    assert_eq!(u.id, id);
    assert_eq!(u.username, uname("pat"));
    assert_eq!(u.state, UserState::PendingSetup);
    assert_eq!((u.auth_epoch, u.disabled), (0, false));
    assert_eq!(u.temp_expires_at, Some(T0 + 3600));
    assert_eq!((u.temp_used_at, u.last_login_at), (None, None));
    assert_eq!(users.find(&uname("pat")).unwrap().unwrap(), u);
    assert!(users.find(&uname("nope")).unwrap().is_none());
    assert!(users.get(UserId(9999)).unwrap().is_none());
    let creds = users.credentials(id).unwrap().unwrap();
    assert!(creds.totp.is_none() && creds.totp_last_step.is_none());
    assert!(users.credentials(UserId(9999)).unwrap().is_none());
    users.record_login(id, T0 + 5).unwrap();
    assert_eq!(users.get(id).unwrap().unwrap().last_login_at, Some(T0 + 5));
    assert!(matches!(
        users.record_login(UserId(9999), T0),
        Err(StorageError::NotFound)
    ));
}

#[test]
fn state_changes_check_the_epoch_and_roll_back_on_conflict() {
    let (_dir, _store, users) = new_store();
    let id = create(&users, "quin");
    let codes = recovery::generate().unwrap();
    let update = |epoch: u32| {
        let hash = hasher().hash(&rand_pw()).unwrap();
        let secret = TotpSecret::generate().unwrap();
        users.complete_setup(
            id,
            epoch,
            &CredentialUpdate {
                password_hash: hash,
                totp_secret: secret,
                totp_step: 7,
                recovery_codes: &codes,
            },
            &rec(action::SETUP_COMPLETE, "user=quin"),
        )
    };
    let audits = users.recent(100).unwrap().len();
    assert!(matches!(update(5), Err(StorageError::Conflict)));
    // Nothing was written: no codes, no audit entry, still pending.
    assert_eq!(users.recovery_codes_left(id).unwrap(), 0);
    assert_eq!(users.recent(100).unwrap().len(), audits);
    assert_eq!(
        users.get(id).unwrap().unwrap().state,
        UserState::PendingSetup
    );
    assert_eq!(update(0).unwrap(), 1);
    assert_eq!(users.recovery_codes_left(id).unwrap(), 10);
    let u = users.get(id).unwrap().unwrap();
    assert_eq!(u.state, UserState::RecoveryCodesPending);
    assert_eq!((u.temp_expires_at, u.temp_used_at), (None, None));
    // Setup cannot run twice, and mark_active checks the epoch.
    assert!(matches!(update(1), Err(StorageError::Conflict)));
    assert!(matches!(
        users.mark_active(id, 0, &rec(action::RECOVERY_CONFIRM, "user=quin")),
        Err(StorageError::Conflict)
    ));
    users
        .mark_active(id, 1, &rec(action::RECOVERY_CONFIRM, "user=quin"))
        .unwrap();
    assert!(matches!(
        users.mark_active(id, 1, &rec(action::RECOVERY_CONFIRM, "user=quin")),
        Err(StorageError::Conflict)
    ));

    // set_password: epoch checked, epoch raised; rehash: epoch checked, not raised.
    let h = hasher().hash(&rand_pw()).unwrap();
    assert!(matches!(
        users.set_password(id, 0, &h, &rec(action::PASSWORD_CHANGE, "user=quin")),
        Err(StorageError::Conflict)
    ));
    assert_eq!(
        users
            .set_password(id, 1, &h, &rec(action::PASSWORD_CHANGE, "user=quin"))
            .unwrap(),
        2
    );
    assert_eq!(users.credentials(id).unwrap().unwrap().password_hash, h);
    let h2 = hasher().hash(&rand_pw()).unwrap();
    assert!(matches!(
        users.rehash_password(id, 1, &h2),
        Err(StorageError::Conflict)
    ));
    users.rehash_password(id, 2, &h2).unwrap();
    assert_eq!(users.credentials(id).unwrap().unwrap().password_hash, h2);
    assert_eq!(users.get(id).unwrap().unwrap().auth_epoch, 2);

    // replace_recovery_codes needs the epoch too.
    let fresh = recovery::generate().unwrap();
    assert!(matches!(
        users.replace_recovery_codes(id, 1, &fresh, &rec(action::RECOVERY_ISSUE, "user=quin")),
        Err(StorageError::Conflict)
    ));
    users
        .replace_recovery_codes(id, 2, &fresh, &rec(action::RECOVERY_ISSUE, "user=quin"))
        .unwrap();
    assert!(users.has_recovery_code(id, &code_at(&fresh, 0)).unwrap());
    assert!(!users.has_recovery_code(id, &code_at(&codes, 0)).unwrap());
}

#[test]
fn replace_totp_keeps_the_larger_step_and_reset_clears_everything() {
    let (_dir, _store, users) = new_store();
    let a = activate(&users, "rae", 500);
    let new_secret = TotpSecret::generate().unwrap();
    let new_codes = recovery::generate().unwrap();
    // A new key confirmed with an older step keeps the old (larger) step.
    let epoch = users
        .replace_totp(
            a.id,
            1,
            &TotpUpdate {
                totp_secret: new_secret.clone(),
                totp_step: 400,
                recovery_codes: &new_codes,
            },
            &rec(action::TOTP_REENROLL, "user=rae"),
        )
        .unwrap();
    assert_eq!(epoch, 2);
    let c = users.credentials(a.id).unwrap().unwrap();
    assert_eq!(c.totp_last_step, Some(500));
    assert_eq!(c.totp.unwrap().expose(), new_secret.expose());
    assert_eq!(c.password_hash, a.hash);
    assert_eq!(
        users.get(a.id).unwrap().unwrap().state,
        UserState::RecoveryCodesPending
    );
    assert!(
        !users
            .has_recovery_code(a.id, &code_at(&a.codes, 0))
            .unwrap()
    );
    assert!(
        users
            .has_recovery_code(a.id, &code_at(&new_codes, 0))
            .unwrap()
    );
    // Not allowed any more from RecoveryCodesPending.
    assert!(matches!(
        users.replace_totp(
            a.id,
            2,
            &TotpUpdate {
                totp_secret: TotpSecret::generate().unwrap(),
                totp_step: 600,
                recovery_codes: &new_codes,
            },
            &rec(action::TOTP_REENROLL, "user=rae"),
        ),
        Err(StorageError::Conflict)
    ));

    let temp = temp_cred(T0 + 900);
    let epoch = users
        .reset(a.id, &temp, &rec(action::USER_RESET, "user=rae"))
        .unwrap();
    assert_eq!(epoch, 3);
    let u = users.get(a.id).unwrap().unwrap();
    assert_eq!(u.state, UserState::PendingSetup);
    assert_eq!((u.temp_expires_at, u.temp_used_at), (Some(T0 + 900), None));
    let c = users.credentials(a.id).unwrap().unwrap();
    assert_eq!(c.password_hash, temp.hash);
    assert!(c.totp.is_none() && c.totp_last_step.is_none());
    assert_eq!(users.recovery_codes_left(a.id).unwrap(), 0);
}

#[test]
fn set_disabled_remove_and_unknown_users() {
    let (_dir, _store, users) = new_store();
    let a = activate(&users, "sid", 1);
    assert_eq!(
        users
            .set_disabled(a.id, true, &rec(action::USER_DISABLE, "user=sid"))
            .unwrap(),
        2
    );
    assert!(users.get(a.id).unwrap().unwrap().disabled);
    // Disabling does not touch the credentials.
    assert!(users.credentials(a.id).unwrap().is_some());
    users
        .set_disabled(a.id, false, &rec(action::USER_ENABLE, "user=sid"))
        .unwrap();
    assert!(!users.get(a.id).unwrap().unwrap().disabled);

    let ghost = UserId(4242);
    let r = rec(action::USER_ROLE, "user=ghost");
    assert!(matches!(
        users.set_role(ghost, Role::Admin, &r),
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        users.set_disabled(ghost, true, &r),
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        users.reset(ghost, &temp_cred(T0 + 60), &r),
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        users.recovery_codes_left(ghost),
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        users.consume_temp_password(ghost, T0, &probe()),
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        users.accept_totp_step(ghost, 1),
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        users.consume_recovery_code(ghost, &code_at(&a.codes, 0), &probe()),
        Err(StorageError::NotFound)
    ));
    assert!(
        !users
            .has_recovery_code(ghost, &code_at(&a.codes, 0))
            .unwrap()
    );

    // Removing a user removes their codes.
    assert!(
        users
            .remove(a.id, &rec(action::USER_REMOVE, "user=sid"))
            .unwrap()
    );
    assert!(users.get(a.id).unwrap().is_none());
    assert!(
        !users
            .has_recovery_code(a.id, &code_at(&a.codes, 0))
            .unwrap()
    );
}

#[test]
fn temp_password_consumption_respects_expiry_state_and_single_use() {
    let (_dir, _store, users) = new_store();
    let id = create(&users, "tess");
    // At or after the expiry it is refused (and stays unused).
    assert!(
        !users
            .consume_temp_password(id, T0 + 3600, &probe())
            .unwrap()
    );
    assert!(users.get(id).unwrap().unwrap().temp_used_at.is_none());
    assert!(users.consume_temp_password(id, T0 + 10, &probe()).unwrap());
    assert!(!users.consume_temp_password(id, T0 + 11, &probe()).unwrap());
    assert_eq!(users.get(id).unwrap().unwrap().temp_used_at, Some(T0 + 10));
    // An active user has no pending temporary password.
    let a = activate(&users, "ula", 1);
    assert!(!users.consume_temp_password(a.id, T0, &probe()).unwrap());
}

#[test]
fn totp_steps_only_move_forward() {
    let (_dir, _store, users) = new_store();
    let a = activate(&users, "vic", 100);
    assert!(!users.accept_totp_step(a.id, 100).unwrap());
    assert!(!users.accept_totp_step(a.id, 99).unwrap());
    assert!(users.accept_totp_step(a.id, 101).unwrap());
    assert!(!users.accept_totp_step(a.id, 101).unwrap());
    assert_eq!(
        users.credentials(a.id).unwrap().unwrap().totp_last_step,
        Some(101)
    );
}

#[test]
fn recovery_codes_are_matched_consumed_and_counted() {
    let (_dir, _store, users) = new_store();
    let a = activate(&users, "wes", 1);
    let other = activate(&users, "xan", 1);
    assert!(
        users
            .has_recovery_code(a.id, &code_at(&a.codes, 0))
            .unwrap()
    );
    // has is read-only.
    assert_eq!(users.recovery_codes_left(a.id).unwrap(), 10);
    // Codes are bound to their user: another user's id never matches.
    assert!(
        !users
            .has_recovery_code(a.id, &code_at(&other.codes, 0))
            .unwrap()
    );
    assert_eq!(
        users
            .consume_recovery_code(a.id, &code_at(&other.codes, 0), &probe())
            .unwrap(),
        None
    );
    assert_eq!(
        users
            .consume_recovery_code(a.id, &code_at(&a.codes, 0), &probe())
            .unwrap(),
        Some(9)
    );
    assert_eq!(
        users
            .consume_recovery_code(a.id, &code_at(&a.codes, 0), &probe())
            .unwrap(),
        None
    );
    assert!(
        !users
            .has_recovery_code(a.id, &code_at(&a.codes, 0))
            .unwrap()
    );
    assert_eq!(users.recovery_codes_left(a.id).unwrap(), 9);
    assert_eq!(users.recovery_codes_left(other.id).unwrap(), 10);
}

// ---- keyed recovery-code hashes and audit in the same transaction ----------------

/// The unkeyed hash an earlier design stored: `BLAKE2b-256(lp8(label) | 0x01 | user id |
/// code)`. A planted row of this kind must not work.
fn old_unkeyed_hash(id: UserId, canonical: &str) -> [u8; 32] {
    use blake2::Blake2b;
    use blake2::digest::Digest;
    use blake2::digest::typenum::U32;
    let label = b"seraf/ui-recovery-code";
    let mut h = Blake2b::<U32>::new();
    h.update([u8::try_from(label.len()).unwrap()]);
    h.update(label);
    h.update([0x01]);
    h.update(u64::try_from(id.0).unwrap().to_be_bytes());
    h.update(canonical.as_bytes());
    h.finalize().into()
}

fn plant(conn: &Connection, id: UserId, hash: &[u8; 32]) {
    conn.execute(
        "DELETE FROM operator_recovery_codes WHERE user_id = ?1",
        [id.0],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO operator_recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
        rusqlite::params![id.0, hash.as_slice()],
    )
    .unwrap();
}

fn recovery_login(e: &Env, name: &str, acct: &Acct, code: &str) -> Result<Issued, AuthError> {
    e.auth.login_recovery(
        &ctx(),
        &RecoveryLoginForm {
            username: name.to_owned(),
            password: Zeroizing::new(acct.password.clone()),
            recovery_code: Zeroizing::new(code.to_owned()),
        },
    )
}

#[test]
fn planted_recovery_code_rows_are_refused_at_sign_in() {
    for planted_with_old_unkeyed in [true, false] {
        let e = Env::new();
        let acct = e.onboard("pia", Role::User);
        let id = e.user("pia").id;
        let code = acct.codes[0].clone();
        let canonical = code.replace('-', "");
        let hash = if planted_with_old_unkeyed {
            // (a) the old unkeyed hash of a known code
            old_unkeyed_hash(id, &canonical)
        } else {
            // (b) a keyed hash under a different key
            recovery::keyed_hash(&[9_u8; 32], id, &canonical).0
        };
        let e = e.restart_with(|conn| plant(conn, id, &hash));
        assert_eq!(e.users.recovery_codes_left(id).unwrap(), 1);
        assert!(
            !e.users
                .has_recovery_code(id, &Zeroizing::new(canonical.clone()))
                .unwrap()
        );
        assert!(matches!(
            recovery_login(&e, "pia", &acct, &code),
            Err(AuthError::InvalidCredentials)
        ));
        // The planted row is still there, and no recovery sign-in was recorded as a success.
        assert_eq!(e.users.recovery_codes_left(id).unwrap(), 1);
        assert!(
            e.users
                .recent(1000)
                .unwrap()
                .iter()
                .all(|r| !(r.action == action::LOGIN
                    && r.outcome == AuditOutcome::Success
                    && r.detail.contains("method=recovery_code")))
        );
    }
}

#[test]
fn recovery_codes_work_after_a_seal_and_unseal_and_a_reopen() {
    let (_dir, store, users) = new_store();
    let a = activate(&users, "ren", 1);
    let code = code_at(&a.codes, 2);
    assert!(users.has_recovery_code(a.id, &code).unwrap());
    assert_eq!(store.seal(), SealState::Sealed);
    assert!(matches!(
        users.has_recovery_code(a.id, &code),
        Err(StorageError::Sealed)
    ));
    store.unseal(&pass()).unwrap();
    assert!(users.has_recovery_code(a.id, &code).unwrap());

    // A full restart: the subkey derives from the same master key.
    let e = Env::new();
    let acct = e.onboard("rob", Role::User);
    let e = e.restart();
    assert!(recovery_login(&e, "rob", &acct, &acct.codes[1]).is_ok());
}

#[test]
fn the_audit_entry_of_a_spent_credential_is_written_with_it() {
    let (_dir, _store, users) = new_store();
    let count = || users.recent(1000).unwrap().len();
    let a = activate(&users, "ada", 1);
    let other = activate(&users, "ali", 1);

    // Recovery code: refused use writes nothing, a successful use writes its entry.
    let before = count();
    assert_eq!(
        users
            .consume_recovery_code(a.id, &code_at(&other.codes, 0), &probe())
            .unwrap(),
        None
    );
    assert_eq!(count(), before);
    assert_eq!(
        users
            .consume_recovery_code(a.id, &code_at(&a.codes, 0), &probe())
            .unwrap(),
        Some(9)
    );
    assert_eq!(count(), before + 1);
    assert_eq!(users.recent(1).unwrap()[0].detail, "probe");
    // The same code again is refused and writes nothing more.
    assert_eq!(
        users
            .consume_recovery_code(a.id, &code_at(&a.codes, 0), &probe())
            .unwrap(),
        None
    );
    assert_eq!(count(), before + 1);

    // Temporary password: same.
    let id = create(&users, "amy");
    let before = count();
    assert!(
        !users
            .consume_temp_password(id, T0 + 3600, &probe())
            .unwrap()
    );
    assert_eq!(count(), before);
    assert!(users.consume_temp_password(id, T0 + 10, &probe()).unwrap());
    assert_eq!(count(), before + 1);
    assert!(!users.consume_temp_password(id, T0 + 11, &probe()).unwrap());
    assert_eq!(count(), before + 1);
}

// ---- concurrency ------------------------------------------------------------

const THREADS: usize = 8;

/// Runs `op` on many threads at the same moment and counts the successes.
fn race(users: &Arc<AuthStore>, op: impl Fn(&AuthStore) -> bool + Sync) -> usize {
    let barrier = Barrier::new(THREADS);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    op(users)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count()
    })
}

#[test]
fn concurrent_recovery_code_use_succeeds_exactly_once() {
    let (_dir, _store, users) = new_store();
    let a = activate(&users, "yan", 1);
    let wins = race(&users, |u| {
        u.consume_recovery_code(a.id, &code_at(&a.codes, 4), &probe())
            .unwrap()
            .is_some()
    });
    assert_eq!(wins, 1);
    assert_eq!(users.recovery_codes_left(a.id).unwrap(), 9);
}

#[test]
fn concurrent_totp_step_acceptance_succeeds_exactly_once() {
    let (_dir, _store, users) = new_store();
    let a = activate(&users, "zed", 10);
    assert_eq!(race(&users, |u| u.accept_totp_step(a.id, 11).unwrap()), 1);
    assert_eq!(race(&users, |u| u.accept_totp_step(a.id, 11).unwrap()), 0);
    assert_eq!(race(&users, |u| u.accept_totp_step(a.id, 12).unwrap()), 1);
}

#[test]
fn concurrent_temporary_password_use_succeeds_exactly_once() {
    let (_dir, _store, users) = new_store();
    let id = create(&users, "abe");
    assert_eq!(
        race(&users, |u| u
            .consume_temp_password(id, T0 + 1, &probe())
            .unwrap()),
        1
    );
    assert_eq!(users.get(id).unwrap().unwrap().temp_used_at, Some(T0 + 1));
}

#[test]
fn concurrent_changes_with_the_same_epoch_succeed_exactly_once() {
    let (_dir, _store, users) = new_store();
    let a = activate(&users, "ben", 1);
    let wins = race(&users, |u| {
        let h = hasher().hash(&rand_pw()).unwrap();
        u.set_password(a.id, 1, &h, &rec(action::PASSWORD_CHANGE, "user=ben"))
            .is_ok()
    });
    assert_eq!(wins, 1);
    assert_eq!(users.get(a.id).unwrap().unwrap().auth_epoch, 2);
    // The stored hash still decrypts.
    assert!(users.credentials(a.id).unwrap().is_some());
}

// ---- sealed store ---------------------------------------------------------------

#[test]
fn a_sealed_store_refuses_every_user_operation() {
    let (_dir, store, users) = new_store();
    let a = activate(&users, "cal", 1);
    assert_eq!(store.seal(), SealState::Sealed);
    let r = rec(action::USER_ROLE, "user=cal");
    let sealed = |e: StorageError| matches!(e, StorageError::Sealed);
    assert!(sealed(users.get(a.id).unwrap_err()));
    assert!(sealed(users.find(&uname("cal")).unwrap_err()));
    assert!(sealed(users.list().unwrap_err()));
    assert!(sealed(users.credentials(a.id).unwrap_err()));
    assert!(sealed(
        users.consume_temp_password(a.id, T0, &probe()).unwrap_err()
    ));
    assert!(sealed(users.accept_totp_step(a.id, 9).unwrap_err()));
    assert!(sealed(
        users
            .has_recovery_code(a.id, &code_at(&a.codes, 0))
            .unwrap_err()
    ));
    assert!(sealed(
        users
            .consume_recovery_code(a.id, &code_at(&a.codes, 0), &probe())
            .unwrap_err()
    ));
    assert!(sealed(users.recovery_codes_left(a.id).unwrap_err()));
    assert!(sealed(users.record_login(a.id, T0).unwrap_err()));
    assert!(sealed(users.set_role(a.id, Role::Admin, &r).unwrap_err()));
    assert!(sealed(users.set_disabled(a.id, true, &r).unwrap_err()));
    assert!(sealed(users.remove(a.id, &r).unwrap_err()));
    assert!(sealed(
        users.reset(a.id, &temp_cred(T0 + 60), &r).unwrap_err()
    ));
    assert!(sealed(
        users.set_password(a.id, 1, &a.hash, &r).unwrap_err()
    ));
    assert!(sealed(users.rehash_password(a.id, 1, &a.hash).unwrap_err()));
    assert!(sealed(users.mark_active(a.id, 1, &r).unwrap_err()));
    assert!(sealed(
        users
            .create(
                &NewUser {
                    username: uname("dan"),
                    role: Role::User,
                    temp: temp_cred(T0 + 60),
                    created_at: T0,
                },
                &r,
            )
            .unwrap_err()
    ));
    // Audit still works while sealed, and nothing above wrote anything.
    users.record(&rec(action::LOGIN, "method=password_totp"));
    let recent = users.recent(1).unwrap();
    assert_eq!(recent[0].action, action::LOGIN);
    store.unseal(&pass()).unwrap();
    assert!(users.get(a.id).unwrap().is_some());
    assert!(users.credentials(a.id).unwrap().is_some());
}

#[test]
fn an_uninitialized_store_reports_sealed() {
    let store = Arc::new(Store::open_in_memory().unwrap());
    let users = AuthStore::new(store);
    assert!(matches!(users.list(), Err(StorageError::Sealed)));
}

// ---- audit ---------------------------------------------------------------------

#[test]
fn the_audit_sink_and_reader_use_the_store_log() {
    let (_dir, store, users) = new_store();
    let base = users.recent(100).unwrap().len();
    users.record(&AuditRecord {
        at: T0 + 7,
        actor: Actor::User(uname("dee")),
        action: action::LOGIN,
        outcome: AuditOutcome::Denied,
        detail: "method=password_totp reason=bad".to_owned(),
    });
    users.record(&AuditRecord {
        at: T0 + 8,
        actor: Actor::Anonymous,
        action: action::LOGOUT,
        outcome: AuditOutcome::Success,
        detail: "peer=1000".to_owned(),
    });
    let recent = users.recent(2).unwrap();
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].action, action::LOGOUT);
    assert_eq!(recent[0].actor, "anonymous");
    assert_eq!(recent[0].at, T0 + 8);
    assert_eq!(recent[0].outcome, AuditOutcome::Success);
    assert_eq!(recent[1].actor, "user:dee");
    assert_eq!(recent[1].outcome, AuditOutcome::Denied);
    assert_eq!(recent[1].detail, "method=password_totp reason=bad");
    assert_eq!(users.recent(100).unwrap().len(), base + 2);
    // The M1 reader sees the same rows.
    let events = store.audit_events(2).unwrap();
    assert_eq!(events[0].action, action::LOGOUT);
    assert_eq!(events[0].created_at, T0 + 8);
    assert!(users.recent(0).unwrap().is_empty());
}

#[test]
fn a_change_and_its_audit_entry_commit_together_and_hold_no_secrets() {
    let (_dir, _store, users) = new_store();
    let base = users.recent(100).unwrap().len();
    let a = activate(&users, "eli", 1);
    let all = users.recent(100).unwrap();
    // activate wrote: user.add, ui.setup.complete, ui.recovery_codes.confirm
    assert_eq!(all.len(), base + 3);
    for entry in &all {
        assert!(!entry.detail.contains(a.hash.as_str()));
    }
}

// ---- migration and schema ----------------------------------------------------------

const FIXTURE_V3: &str = include_str!("fixtures/v3.sql");
const FIXTURE_PASSPHRASE_V3: &str = "seraf fixture passphrase v3"; // gitleaks:allow

#[test]
fn a_fresh_database_has_the_operator_tables() {
    let (_dir, path) = new_db();
    drop(Store::open(&path).unwrap());
    assert_eq!(query_i64(&path, "PRAGMA user_version"), 8);
    for table in [
        "operator_users",
        "operator_recovery_codes",
        "operator_role_merge",
    ] {
        assert_eq!(
            query_i64(
                &path,
                &format!("SELECT count(*) FROM sqlite_schema WHERE name = '{table}'")
            ),
            1,
            "{table}"
        );
        assert_eq!(
            query_i64(&path, &format!("SELECT count(*) FROM {table}")),
            0
        );
    }
}

#[test]
fn a_version_3_database_upgrades_keeps_its_data_and_takes_accounts() {
    let (_dir, path) = new_db();
    Connection::open(&path)
        .unwrap()
        .execute_batch(FIXTURE_V3)
        .unwrap();
    assert_eq!(query_i64(&path, "PRAGMA user_version"), 3);
    let identities = query_i64(&path, "SELECT count(*) FROM identities");
    assert!(identities > 0);
    let audit_rows = query_i64(&path, "SELECT count(*) FROM audit_log");

    let store = Store::open(&path).unwrap();
    assert_eq!(store.state(), SealState::Sealed);
    store
        .unseal(&seraf_store::Passphrase::from_bytes(FIXTURE_PASSPHRASE_V3.as_bytes()).unwrap())
        .unwrap();
    let store = Arc::new(store);
    let users = AuthStore::new(store.clone());
    assert!(users.list().unwrap().is_empty());
    let id = create(&users, "fay");
    assert_eq!(users.get(id).unwrap().unwrap().username, uname("fay"));
    drop((users, store));

    assert_eq!(query_i64(&path, "PRAGMA user_version"), 8);
    assert_eq!(
        query_i64(&path, "SELECT count(*) FROM identities"),
        identities
    );
    assert_eq!(
        query_i64(&path, "SELECT count(*) FROM audit_log"),
        audit_rows + 1
    );
    // Opening again is a no-op and the exact-schema check still passes.
    drop(Store::open(&path).unwrap());
}

#[test]
fn a_tampered_operator_schema_is_refused() {
    for sql in [
        "DROP TABLE operator_recovery_codes;",
        "DROP TABLE operator_recovery_codes; DROP TABLE operator_users; \
         CREATE TABLE operator_users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, \
         role TEXT NOT NULL, state TEXT NOT NULL, disabled INTEGER NOT NULL, auth_epoch INTEGER NOT NULL, \
         temp_expires_at INTEGER, temp_used_at INTEGER, created_at INTEGER NOT NULL, last_login_at INTEGER, \
         password_blob BLOB NOT NULL, totp_blob BLOB, totp_last_step INTEGER) STRICT; \
         CREATE TABLE operator_recovery_codes (user_id INTEGER NOT NULL, code_hash BLOB NOT NULL) STRICT;",
    ] {
        let (_dir, path) = new_db();
        drop(Store::open(&path).unwrap());
        edit(&path, sql);
        assert!(matches!(
            Store::open(&path),
            Err(StoreError::SchemaMismatch)
        ));
    }
}

#[test]
fn the_schema_rejects_malformed_account_rows() {
    let (_dir, path) = new_db();
    drop(Store::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "foreign_keys", "ON").unwrap();
    let n = std::cell::Cell::new(0_u32);
    let insert = |role: &str, state: &str, temp: &str, totp: &str| {
        n.set(n.get() + 1);
        conn.execute(
            &format!(
                "INSERT INTO operator_users (username, role, state, disabled, auth_epoch, \
                 temp_expires_at, created_at, password_blob, totp_blob) \
                 VALUES ('u{}', '{role}', '{state}', 0, 0, {temp}, 0, x'00', {totp})",
                n.get()
            ),
            [],
        )
    };
    // A bad role, a bad state, a pending account with a TOTP key, a non-pending without.
    assert!(insert("root", "active", "NULL", "x'00'").is_err());
    assert!(insert("admin", "weird", "NULL", "x'00'").is_err());
    assert!(insert("admin", "pending_setup", "5", "x'00'").is_err());
    assert!(insert("admin", "active", "NULL", "NULL").is_err());
    assert!(insert("admin", "active", "5", "x'00'").is_err());
    // A well-formed one is accepted, so the refusals above are about their own columns.
    assert!(insert("admin", "active", "NULL", "x'00'").is_ok());
    assert!(insert("user", "pending_setup", "5", "NULL").is_ok());
    // Recovery codes need a user and a 32-byte hash.
    assert!(
        conn.execute(
            "INSERT INTO operator_recovery_codes (user_id, code_hash) VALUES (77, zeroblob(32))",
            []
        )
        .is_err()
    );
}
