//! Master-key rotation (`Store::rekey`) over real stores: values, CA keys, access data,
//! operator credentials, atomicity, concurrency and an inventory guard that fails when a new
//! encrypted or MAC-protected column appears that rekey does not know about.
//! Passwords, keys and values are random or fixed test data.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::needless_pass_by_value,
    clippy::type_complexity,
    clippy::format_collect,
    clippy::assert_is_empty
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use common::{edit, env, name, new_db, params, pass, query_i64, recovery, slug, val};
use proptest::prelude::*;
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use seraf_auth::AuthError;
use seraf_auth::audit::Actor;
use seraf_auth::clock::{Clock, ManualClock};
use seraf_auth::consts::{TEMP_DEFAULT, TOTP_PERIOD};
use seraf_auth::password::PasswordParams;
use seraf_auth::service::{
    AuthConfig, Authed, Authenticator, Freshness, Issued, LoginForm, RequestContext,
};
use seraf_auth::session::{MemorySessionStore, Stage};
use seraf_auth::store::UserStore;
use seraf_auth::temp::TempPassword;
use seraf_auth::totp::{self, TotpSecret};
use seraf_auth::types::{Role, UserState, Username};
use seraf_core::{Context, IdentityKind, IdentityName, Note, Scope, StoredNote};
use seraf_store::{
    AccessStatus, AuditOutcome, AuthStore, CaKey, CaRecord, CaState, NewCertificate, NoteState,
    Passphrase, Pattern, PresentedCertificate, RecoveryKey, RecoveryStatus, RekeyBlocker,
    RekeyFault, Rule, SealState, Store, StoreError, Target, TargetName,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const T0: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const NEW_PASS: &str = "a brand new rekey passphrase";

fn new_pass() -> Passphrase {
    Passphrase::from_bytes(NEW_PASS.as_bytes()).unwrap()
}

fn peer() -> SocketAddr {
    "127.0.0.1:4000".parse().unwrap()
}

fn iname(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

fn uname(s: &str) -> Username {
    Username::parse(s).unwrap()
}

fn text_of(key: &RecoveryKey) -> String {
    key.to_text().expose_secret().to_owned()
}

fn parse_key(text: &str) -> RecoveryKey {
    RecoveryKey::parse(text.as_bytes()).unwrap()
}

// ---- a populated world ----------------------------------------------------------------

/// What `populate` stored, to compare against after a rekey.
struct Expected {
    /// `(scope, repository, environment, name, version, value, secured)`.
    values: Vec<(
        Scope,
        Option<&'static str>,
        Option<&'static str>,
        &'static str,
        u32,
        String,
        bool,
    )>,
    /// `(target, name, text)` of the notes: one on a plain and one on a secured variable.
    notes: Vec<(TargetName, &'static str, &'static str)>,
    ca_key: Vec<u8>,
    ca_cert: Vec<u8>,
}

const CA_KEY: [u8; 64] = [0xc1; 64];
const CA_CERT: [u8; 3] = [0x30, 0x03, 0x01];

fn target_of(store: &Store, scope: Scope, repo: Option<&str>, env_name: Option<&str>) -> Target {
    match scope {
        Scope::Global => Target::Global,
        Scope::Repository => {
            Target::Repository(store.ensure_repository(&slug(repo.unwrap())).unwrap())
        }
        Scope::Environment => {
            let r = store.ensure_repository(&slug(repo.unwrap())).unwrap();
            Target::Environment(
                store
                    .ensure_environment(&r, &env(env_name.unwrap()))
                    .unwrap(),
            )
        }
    }
}

/// Values in all three scopes (plain and secured, several versions), two CAs, enrolled and
/// pending identities with used and unused tokens, rules and protected environments.
fn populate(store: &Store) -> Expected {
    let mut values = Vec::new();
    let mut put = |scope, repo, env_name, var: &'static str, versions: &[&str], secured: bool| {
        let target = target_of(store, scope, repo, env_name);
        for (i, v) in versions.iter().enumerate() {
            let version = store
                .set_variable(&target, &name(var), &val(v), secured)
                .unwrap();
            assert_eq!(version as usize, i + 1);
            values.push((
                scope,
                repo,
                env_name,
                var,
                version,
                (*v).to_owned(),
                secured,
            ));
        }
    };
    put(
        Scope::Global,
        None,
        None,
        "LOG_LEVEL",
        &["info", "debug"],
        false,
    );
    put(
        Scope::Global,
        None,
        None,
        "GLOBAL_TOKEN",
        &["g-secret-1"],
        true,
    );
    put(
        Scope::Repository,
        Some("web"),
        None,
        "DB_URL",
        &["postgres://one", "postgres://two", "postgres://three"],
        true,
    );
    put(
        Scope::Repository,
        Some("web"),
        None,
        "REGION",
        &["eu"],
        false,
    );
    put(
        Scope::Environment,
        Some("web"),
        Some("prod"),
        "API_KEY",
        &["k1", "k2"],
        true,
    );
    put(
        Scope::Environment,
        Some("web"),
        Some("prod"),
        "MODE",
        &["live ünï"],
        false,
    );
    put(
        Scope::Environment,
        Some("api"),
        Some("stage"),
        "API_KEY",
        &["stage-key"],
        true,
    );

    store
        .put_ca(
            &CaRecord {
                ca_id: 1,
                state: CaState::Active,
                cert_der: CA_CERT.to_vec(),
                created_at: T0,
            },
            &CaKey::new(CA_KEY.to_vec()),
        )
        .unwrap();
    store
        .ca_rotate(
            &CaRecord {
                ca_id: 2,
                state: CaState::Next,
                cert_der: vec![0x30, 0x03, 0x02],
                created_at: T0,
            },
            &CaKey::new(vec![0xc2; 64]),
            &[1],
            &seraf_store::CaReplacePins {
                old: vec![(1, "sha256:1".to_owned())],
                new: "sha256:2".to_owned(),
            },
        )
        .unwrap();
    // Enrolled: one runner and one personal identity (their tokens are used).
    for (n, kind, serial, token) in [
        ("r1", IdentityKind::Runner, 1_u8, 0x01_u8),
        ("p1", IdentityKind::Personal, 2, 0x02),
    ] {
        store.create_identity(&iname(n), kind).unwrap();
        store
            .put_enrollment_token(&iname(n), [token; 10], &[9; 32], kind, T0, T0 + 900)
            .unwrap();
        store
            .complete_enrollment([token; 10], &new_cert(serial), T0 + 1, peer())
            .unwrap();
    }
    // Pending, with unused tokens.
    for (n, token) in [("r2", 0x71_u8), ("r3", 0x72)] {
        store
            .create_identity(&iname(n), IdentityKind::Runner)
            .unwrap();
        store
            .put_enrollment_token(
                &iname(n),
                [token; 10],
                &[8; 32],
                IdentityKind::Runner,
                T0,
                T0 + 900,
            )
            .unwrap();
    }
    store.add_rule(&iname("r1"), &Rule::Global).unwrap();
    store
        .add_rule(
            &iname("r1"),
            &Rule::Environment {
                repository: Pattern::Exact(slug("web")),
                environment: Pattern::Exact(env("prod")),
                allow_protected: true,
            },
        )
        .unwrap();
    store
        .add_rule(&iname("p1"), &Rule::Repository(Pattern::Exact(slug("web"))))
        .unwrap();
    store
        .set_environment_protected(&slug("web"), &env("prod"), true)
        .unwrap();
    assert!(store.verify_access().unwrap().is_ok());
    // Notes: one on a secured and one on a plain variable, one set twice, one cleared again.
    let notes = vec![
        (
            TargetName::Repository(slug("web")),
            "DB_URL",
            "in the vault \u{15f} section",
        ),
        (
            TargetName::Environment(slug("web"), env("prod")),
            "MODE",
            "ask the \u{1F9D1}\u{200D}\u{1F4BB} on call",
        ),
    ];
    for (target, var, text) in &notes {
        store
            .set_variable_note_as(&Actor::Container, target, &name(var), &note(text), None)
            .unwrap();
    }
    let (g, region) = (TargetName::Global, name("LOG_LEVEL"));
    store
        .set_variable_note_as(&Actor::Container, &g, &region, &note("first"), None)
        .unwrap();
    store
        .set_variable_note_as(&Actor::Container, &g, &region, &note("second"), None)
        .unwrap();
    store
        .clear_variable_note_as(&Actor::Container, &g, &region, None)
        .unwrap();
    Expected {
        notes,
        values,
        ca_key: CA_KEY.to_vec(),
        ca_cert: CA_CERT.to_vec(),
    }
}

fn new_cert(serial: u8) -> NewCertificate {
    NewCertificate {
        serial: [serial; 16],
        ca_id: 1,
        issued_at: T0,
        not_after: T0 + 30 * DAY,
    }
}

fn presented(store: &Store, n: &str, serial: u8) -> PresentedCertificate {
    let info = store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name == iname(n))
        .unwrap();
    PresentedCertificate {
        identity: info.id,
        kind: info.kind,
        serial: [serial; 16],
        not_after: T0 + 30 * DAY,
        issuer_fingerprint: seraf_store::ca_certificate_fingerprint(&CA_CERT),
    }
}

/// Checks that every value reads back as stored, in every version.
fn check_values(store: &Store, expected: &Expected) {
    for (scope, repo, env_name, var, version, value, secured) in &expected.values {
        let target = target_of(store, *scope, *repo, *env_name);
        let got = store
            .get_variable(&target, &name(var), Some(*version))
            .unwrap()
            .unwrap_or_else(|| panic!("{var} v{version} missing"));
        assert_eq!(got.value.expose_secret(), value, "{var} v{version}");
        assert_eq!(got.secured, *secured);
        assert_eq!(got.version, *version);
    }
    check_notes(store, expected);
}

/// Every note reads back as set, and the cleared one is still none, with its revision.
fn check_notes(store: &Store, expected: &Expected) {
    for (target, var, text) in &expected.notes {
        let got = store.variable_note(target, &name(var)).unwrap().unwrap();
        assert_eq!(got.revision, 1, "{var}");
        assert_eq!(
            got.state,
            NoteState::Text(StoredNote::new(note(text).as_str().to_owned())),
            "{var}"
        );
    }
    let cleared = store
        .variable_note(&TargetName::Global, &name("LOG_LEVEL"))
        .unwrap()
        .unwrap();
    assert_eq!((cleared.revision, cleared.state), (3, NoteState::None));
}

fn note(text: &str) -> Note {
    Note::new(text).unwrap().unwrap()
}

fn check_ca(store: &Store, expected: &Expected) {
    let cas = store.cas().unwrap();
    assert_eq!(cas.len(), 2);
    let (record, key) = &cas[0];
    assert_eq!(record.ca_id, 1);
    assert_eq!(record.cert_der, expected.ca_cert, "the pin is unchanged");
    assert_eq!(key.as_bytes(), expected.ca_key.as_slice());
    assert_eq!(cas[1].1.as_bytes(), [0xc2; 64].as_slice());
}

fn blob_header(path: &Path, sql: &str) -> Vec<(u8, u32)> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn.prepare(sql).unwrap();
    stmt.query_map([], |r| {
        let b: Vec<u8> = r.get(0)?;
        Ok((b[0], u32::from_be_bytes(b[1..5].try_into().unwrap())))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// A populated database file, closed.
fn file_world() -> (TempDir, PathBuf, Expected, String) {
    let (dir, path) = new_db();
    let store = Arc::new(Store::open(&path).unwrap());
    let key = recovery();
    let text = text_of(&key);
    store.initialize(&pass(), &key, params()).unwrap();
    let expected = populate(&store);
    // Two UI users: one finished setup, one still on the temporary password.
    let ui = Ui::new(&store);
    ui.onboard("alice");
    ui.auth
        .add_user(&uname("carol"), Role::User, TEMP_DEFAULT)
        .unwrap();
    drop(ui);
    drop(store);
    (dir, path, expected, text)
}

fn open_unsealed(path: &Path) -> Store {
    let store = Store::open(path).unwrap();
    store.unseal(&pass()).unwrap();
    store
}

// ---- operator accounts -----------------------------------------------------------------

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

struct Ui {
    users: Arc<AuthStore>,
    clock: Arc<ManualClock>,
    auth: Authenticator,
}

struct Acct {
    name: Username,
    password: String,
    secret: TotpSecret,
}

impl Ui {
    fn new(store: &Arc<Store>) -> Self {
        let users = Arc::new(AuthStore::new(store.clone()));
        let clock = Arc::new(ManualClock::new(T0));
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
        Self { users, clock, auth }
    }

    fn authed(&self, issued: &Issued) -> Authed {
        self.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
            .unwrap()
    }

    /// A user who finished setup, with a live full session.
    fn onboard(&self, name: &str) -> (Acct, Issued) {
        let (_, temp) = self
            .auth
            .add_user(&uname(name), Role::User, TEMP_DEFAULT)
            .unwrap();
        let issued = self
            .auth
            .login(&ctx(), &form(name, &temp.to_string(), ""))
            .unwrap();
        let password = format!("pw-{}", TempPassword::generate().unwrap().canonical());
        let issued = self
            .auth
            .setup_password(&ctx(), &self.authed(&issued), &password, &password)
            .unwrap();
        let a = self.authed(&issued);
        let secret = (**a.session.pending_totp.as_ref().unwrap()).clone();
        let code = totp::current_code(&secret, self.clock.now());
        let (issued, _codes) = self.auth.confirm_totp(&ctx(), &a, &code).unwrap();
        self.auth
            .confirm_codes_saved(&ctx(), &self.authed(&issued))
            .unwrap();
        self.clock.advance(TOTP_PERIOD);
        let acct = Acct {
            name: uname(name),
            password,
            secret,
        };
        let session = self.signin(&acct).unwrap();
        (acct, session)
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

// ---- 1. round trip -------------------------------------------------------------------------

#[test]
fn rekey_re_encrypts_every_value_and_moves_every_blob_to_the_new_key_id() {
    let (_dir, path, expected, _) = file_world();
    let store = open_unsealed(&path);
    let outcome = store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap();
    assert_eq!(outcome.previous_master_key_id, 1);
    assert_eq!(outcome.master_key_id, 2);
    assert_eq!(outcome.values as usize, expected.values.len());
    assert_eq!(outcome.notes as usize, expected.notes.len());
    assert_eq!(outcome.ca_keys, 2);
    check_values(&store, &expected);
    drop(store);

    // Notes moved to the new key; the cleared one has no blob, and no revision changed.
    for (format, id) in blob_header(
        &path,
        "SELECT note_blob FROM variable_notes WHERE note_blob IS NOT NULL",
    ) {
        assert_eq!((format, id), (1, 2));
    }
    assert_eq!(query_i64(&path, "SELECT count(*) FROM variable_notes"), 3);
    assert_eq!(
        query_i64(
            &path,
            "SELECT count(*) FROM variable_notes WHERE note_blob IS NULL AND revision = 3"
        ),
        1
    );

    for (format, id) in blob_header(&path, "SELECT value_blob FROM variable_versions") {
        assert_eq!((format, id), (1, 2));
    }
    for (format, id) in blob_header(&path, "SELECT key_blob FROM certificate_authorities") {
        assert_eq!((format, id), (1, 2));
    }
    assert_eq!(query_i64(&path, "SELECT master_key_id FROM keystore"), 2);
    assert_eq!(
        query_i64(&path, "SELECT master_key_id FROM recovery_key"),
        2
    );
    // Still readable after a restart, with the new passphrase only.
    let again = Store::open(&path).unwrap();
    assert!(matches!(
        again.unseal(&pass()),
        Err(StoreError::WrongPassphrase)
    ));
    again.unseal(&new_pass()).unwrap();
    check_values(&again, &expected);
}

fn arb_variables() -> impl Strategy<Value = Vec<(u8, String, Vec<(String, bool)>)>> {
    prop::collection::vec(
        (
            0_u8..3,
            "[A-Z][A-Z0-9_]{0,8}",
            prop::collection::vec(("[ -~]{1,40}", any::<bool>()), 1..4),
        ),
        1..6,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    #[test]
    fn every_random_set_of_variables_survives_a_rekey(vars in arb_variables()) {
        let store = common::unsealed();
        let mut written: BTreeMap<(u8, String), Vec<(u32, String, bool)>> = BTreeMap::new();
        for (scope, var, versions) in &vars {
            let target = match scope {
                0 => Target::Global,
                1 => Target::Repository(store.ensure_repository(&slug("web")).unwrap()),
                _ => {
                    let r = store.ensure_repository(&slug("web")).unwrap();
                    Target::Environment(store.ensure_environment(&r, &env("prod")).unwrap())
                }
            };
            for (value, secured) in versions {
                // A secured variable stays secured, so keep the flag monotonic per name.
                let already = written.get(&(*scope, var.clone())).is_some_and(|v| v.iter().any(|(_, _, s)| *s));
                let secured = *secured || already;
                let version = store.set_variable(&target, &name(var), &val(value), secured).unwrap();
                written.entry((*scope, var.clone())).or_default().push((version, value.clone(), secured));
            }
        }
        store.rekey(&pass(), &pass(), &recovery(), params()).unwrap();
        for ((scope, var), versions) in &written {
            let target = match scope {
                0 => Target::Global,
                1 => Target::Repository(store.ensure_repository(&slug("web")).unwrap()),
                _ => {
                    let r = store.ensure_repository(&slug("web")).unwrap();
                    Target::Environment(store.ensure_environment(&r, &env("prod")).unwrap())
                }
            };
            for (version, value, _) in versions {
                let got = store.get_variable(&target, &name(var), Some(*version)).unwrap().unwrap();
                prop_assert_eq!(got.value.expose_secret(), value.as_str());
            }
        }
    }
}

// ---- 2. credentials after seal -------------------------------------------------------------

#[test]
fn after_a_rekey_only_the_new_passphrase_and_the_new_recovery_key_work() {
    let store = Store::open_in_memory().unwrap();
    let old_key = recovery();
    let old_text = text_of(&old_key);
    store.initialize(&pass(), &old_key, params()).unwrap();
    let new_key = recovery();
    let new_text = text_of(&new_key);
    let old_id = old_key.id();
    let outcome = store
        .rekey(&pass(), &new_pass(), &new_key, params())
        .unwrap();
    assert!(!outcome.passphrase_kept);
    assert_eq!(outcome.previous_recovery_key, Some(old_id));
    assert_eq!(outcome.recovery_key, new_key.id());
    assert_eq!(
        store.recovery_status().unwrap(),
        RecoveryStatus::Present(new_key.id())
    );

    store.seal();
    assert!(matches!(
        store.unseal(&pass()),
        Err(StoreError::WrongPassphrase)
    ));
    store.unseal(&new_pass()).unwrap();
    store.seal();
    assert!(matches!(
        store.recover(&parse_key(&old_text), &new_pass(), params()),
        Err(StoreError::WrongRecoveryKey)
    ));
    store
        .recover(&parse_key(&new_text), &pass(), params())
        .unwrap();
    assert_eq!(store.state(), SealState::Unsealed);
}

#[test]
fn keeping_the_passphrase_works_and_is_reported() {
    let store = common::unsealed();
    let outcome = store
        .rekey(&pass(), &pass(), &recovery(), params())
        .unwrap();
    assert!(outcome.passphrase_kept);
    store.seal();
    store.unseal(&pass()).unwrap();
}

#[test]
fn rekey_can_run_again_and_the_key_id_keeps_increasing() {
    let store = common::unsealed();
    store
        .rekey(&pass(), &pass(), &recovery(), params())
        .unwrap();
    let second = store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap();
    assert_eq!(
        (second.previous_master_key_id, second.master_key_id),
        (2, 3)
    );
}

// ---- 3. CA and runners ----------------------------------------------------------------------

#[test]
fn the_ca_keeps_its_key_and_pin_and_runners_keep_working() {
    let store = common::unsealed();
    let expected = populate(&store);
    let principal_cert = presented(&store, "r1", 1);
    let before = store
        .authenticate(&principal_cert, T0 + 10, peer())
        .unwrap();
    assert_eq!(before.name(), &iname("r1"));

    store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap();
    check_ca(&store, &expected);

    // An existing principal still authenticates and reads values.
    let principal = store
        .authenticate(&principal_cert, T0 + 20, peer())
        .unwrap();
    let vars = store
        .read_variables(
            &principal,
            &Context {
                repository: slug("web"),
                environment: Some(env("prod")),
            },
            true,
            &[],
            peer(),
        )
        .unwrap();
    let api = vars.iter().find(|v| v.name == name("API_KEY")).unwrap();
    assert_eq!(api.value.expose_secret(), "k2");

    // A new token enrolls a new runner with the new key.
    store
        .create_identity(&iname("r9"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &iname("r9"),
            [0x99; 10],
            &[7; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
        .complete_enrollment([0x99; 10], &new_cert(9), T0 + 30, peer())
        .unwrap();
    store
        .authenticate(&presented(&store, "r9", 9), T0 + 40, peer())
        .unwrap();
}

// ---- 4. access data -------------------------------------------------------------------------

#[test]
fn access_data_gets_a_new_generation_new_macs_and_loses_only_unused_tokens() {
    let (_dir, path, _, _) = file_world();
    let store = open_unsealed(&path);
    let before = match store.access_status() {
        AccessStatus::Verified { generation } => generation,
        other => panic!("{other:?}"),
    };
    let tokens_before = store.verify_access().unwrap().counts[5];
    assert_eq!(tokens_before, 4); // two used, two unused
    let outcome = store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap();
    assert_eq!(outcome.generation, before + 1);
    assert_eq!(outcome.tokens_deleted, vec![iname("r2"), iname("r3")]);

    // Everything verifies under the new key, and the report agrees with memory.
    let report = store.verify_access().unwrap();
    assert!(report.is_ok(), "{report:?}");
    assert_eq!(report.generation, Some(before + 1));
    assert_eq!(report.counts[5], 2, "used tokens are kept");
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified {
            generation: before + 1
        }
    );
    drop(store);
    // A restart verifies it again from the database alone.
    let again = Store::open(&path).unwrap();
    again.unseal(&new_pass()).unwrap();
    assert_eq!(
        again.access_status(),
        AccessStatus::Verified {
            generation: before + 1
        }
    );
    drop(again);
    assert_eq!(
        query_i64(
            &path,
            "SELECT count(*) FROM enrollment_tokens WHERE used_at IS NULL"
        ),
        0
    );
}

#[test]
fn a_store_without_access_data_rekeys_and_stays_empty() {
    let store = common::unsealed();
    let outcome = store
        .rekey(&pass(), &pass(), &recovery(), params())
        .unwrap();
    assert_eq!(outcome.generation, 0);
    assert_eq!(store.access_status(), AccessStatus::Empty);
    // The first CA afterwards is written under the new key.
    store
        .put_ca(
            &CaRecord {
                ca_id: 1,
                state: CaState::Active,
                cert_der: vec![0x30, 0x03, 0x01],
                created_at: T0,
            },
            &CaKey::new(vec![1; 64]),
        )
        .unwrap();
    assert!(store.verify_access().unwrap().is_ok());
}

// ---- 5. operator credentials ---------------------------------------------------------------

#[test]
fn operator_credentials_are_re_encrypted_and_users_are_signed_out() {
    let (_dir, path) = new_db();
    let store = Arc::new(Store::open(&path).unwrap());
    store.initialize(&pass(), &recovery(), params()).unwrap();
    let ui = Ui::new(&store);
    let (alice, session) = ui.onboard("alice");
    let (_bob, _) = ui.onboard("bob");
    let (_, temp) = ui
        .auth
        .add_user(&uname("carol"), Role::User, TEMP_DEFAULT)
        .unwrap();
    assert_eq!(ui.user("alice").state, UserState::Active);
    assert_eq!(ui.user("carol").state, UserState::PendingSetup);
    let (alice_epoch, carol_epoch) = (ui.user("alice").auth_epoch, ui.user("carol").auth_epoch);
    assert_eq!(
        ui.users.recovery_codes_left(ui.user("alice").id).unwrap(),
        10
    );

    let plan = store.rekey_plan().unwrap();
    assert!(plan.can_proceed(), "{:?}", plan.blockers);
    assert_eq!(plan.credentials, 2 * 2 + 1);
    assert_eq!(
        plan.users_signed_out,
        vec!["alice".to_owned(), "bob".to_owned()]
    );

    let outcome = store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap();
    assert_eq!(outcome.credentials, 5);
    assert_eq!(outcome.recovery_codes_deleted, 20);
    assert_eq!(
        outcome.users_signed_out,
        vec!["alice".to_owned(), "bob".to_owned()]
    );

    // Blobs carry the new key id.
    store.seal();
    store.unseal(&new_pass()).unwrap();
    let alice_now = ui.user("alice");
    assert_eq!(alice_now.state, UserState::RecoveryCodesPending);
    assert_eq!(alice_now.auth_epoch, alice_epoch + 1);
    assert_eq!(ui.user("bob").state, UserState::RecoveryCodesPending);
    let carol = ui.user("carol");
    assert_eq!(carol.state, UserState::PendingSetup);
    assert_eq!(
        carol.auth_epoch, carol_epoch,
        "pending_setup users keep their epoch"
    );
    assert_eq!(ui.users.recovery_codes_left(alice_now.id).unwrap(), 0);

    // The old session ended.
    assert!(
        ui.auth
            .authenticate(&ctx(), &[session.token.as_str()], Freshness::Refresh)
            .is_err()
    );
    // Password and TOTP key were re-encrypted: alice signs in again, but not with a full session.
    let again = ui.signin(&alice).unwrap();
    assert_ne!(again.session.stage, Stage::Full);
    // Carol's temporary password was re-encrypted and still verifies.
    let issued = ui
        .auth
        .login(&ctx(), &form("carol", &temp.to_string(), ""))
        .unwrap();
    assert_eq!(issued.session.stage, Stage::SetupPassword);
    drop(ui);
    drop(store);
    assert_eq!(
        query_i64(&path, "SELECT count(*) FROM operator_recovery_codes"),
        0
    );
    for (format, id) in blob_header(
        &path,
        "SELECT password_blob FROM operator_users UNION ALL SELECT totp_blob FROM operator_users WHERE totp_blob IS NOT NULL",
    ) {
        assert_eq!((format, id), (1, 2));
    }
}

// ---- 6. failure leaves nothing changed -------------------------------------------------------

type Dump = BTreeMap<String, Vec<Vec<String>>>;

/// Every table except the audit log, as text.
fn dump(path: &Path) -> Dump {
    let conn = Connection::open(path).unwrap();
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'audit_log' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut out = Dump::new();
    for t in tables {
        let mut stmt = conn.prepare(&format!("SELECT * FROM {t}")).unwrap();
        let cols = stmt.column_count();
        let rows: Vec<Vec<String>> = stmt
            .query_map([], |r| {
                (0..cols)
                    .map(|i| {
                        Ok(match r.get_ref(i)? {
                            ValueRef::Null => "NULL".to_owned(),
                            ValueRef::Integer(n) => n.to_string(),
                            ValueRef::Real(f) => f.to_string(),
                            ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                            ValueRef::Blob(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
                        })
                    })
                    .collect()
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        out.insert(t, rows);
    }
    out
}

fn audit_rows(path: &Path) -> Vec<(String, String)> {
    let conn = Connection::open(path).unwrap();
    conn.prepare("SELECT action, outcome FROM audit_log ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn a_failure_at_any_stage_changes_nothing() {
    let faults = [
        RekeyFault::AfterAccess,
        RekeyFault::AfterValues(0),
        RekeyFault::AfterValues(1),
        RekeyFault::AfterValues(5),
        RekeyFault::AfterValues(11),
        RekeyFault::AfterNotes,
        RekeyFault::AfterCredentials,
        RekeyFault::AfterKeystore,
        RekeyFault::BeforeCommit,
    ];
    for fault in faults {
        let (_dir, path, expected, old_text) = file_world();
        let (before, audit_before) = (dump(&path), audit_rows(&path));
        let generation_before = query_i64(&path, "SELECT generation FROM access_integrity");

        let store = open_unsealed(&path);
        store.set_rekey_fault(Some(fault), false);
        let err = store
            .rekey(&pass(), &new_pass(), &recovery(), params())
            .unwrap_err();
        assert!(matches!(err, StoreError::Io(_)), "{fault:?}: {err:?}");

        // Still unsealed under the old key, with the old data and old credentials.
        assert_eq!(store.state(), SealState::Unsealed);
        check_values(&store, &expected);
        check_ca(&store, &expected);
        assert!(store.verify_access().unwrap().is_ok());
        store.set_rekey_fault(None, false);
        store.seal();
        assert!(matches!(
            store.unseal(&new_pass()),
            Err(StoreError::WrongPassphrase)
        ));
        store.unseal(&pass()).unwrap();
        drop(store);

        assert_eq!(dump(&path), before, "{fault:?}: the database changed");
        assert_eq!(
            query_i64(&path, "SELECT generation FROM access_integrity"),
            generation_before
        );
        let audit_after = audit_rows(&path);
        assert!(
            audit_after
                .iter()
                .all(|(a, o)| a != "keystore.rekey" || o != "success")
        );
        assert!(audit_after.len() >= audit_before.len());
        // The old recovery key still opens the store.
        let again = Store::open(&path).unwrap();
        again
            .recover(&parse_key(&old_text), &pass(), params())
            .unwrap();
    }
}

#[test]
fn a_value_that_does_not_decrypt_stops_the_rekey_and_names_the_value() {
    let (_dir, path, expected, _) = file_world();
    // Corrupt the value written last (the highest key), so everything before it was done.
    {
        let conn = Connection::open(&path).unwrap();
        let (id, version, mut blob): (i64, i64, Vec<u8>) = conn
            .query_row(
                "SELECT variable_id, version, value_blob FROM variable_versions ORDER BY variable_id DESC, version DESC LIMIT 1",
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
    let before = dump(&path);
    let store = open_unsealed(&path);

    let plan = store.rekey_plan().unwrap();
    assert!(!plan.can_proceed());
    assert_eq!(plan.blockers.len(), 1);
    let text = plan.blockers[0].to_string();
    assert!(
        text.contains("API_KEY (environment stage of repository api, version 1)"),
        "{text}"
    );
    assert!(
        text.contains("serafd var rm --repo api --env stage API_KEY"),
        "{text}"
    );
    assert!(text.contains("then run `serafd rekey` again"), "{text}");

    let err = store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap_err();
    assert!(
        matches!(err, StoreError::RekeyRefused(RekeyBlocker::Value { .. })),
        "{err:?}"
    );
    assert_eq!(err.to_string(), text);
    // The other values are untouched and still readable under the old key.
    let ok: Vec<_> = expected
        .values
        .iter()
        .filter(|v| v.3 != "API_KEY" || v.2 != Some("stage"))
        .collect();
    assert!(!ok.is_empty());
    assert_eq!(store.state(), SealState::Unsealed);
    drop(store);
    assert_eq!(dump(&path), before);
    assert!(
        audit_rows(&path)
            .iter()
            .any(|(a, o)| a == "keystore.rekey" && o == "error")
    );
}

#[test]
fn a_note_that_does_not_decrypt_stops_the_rekey_and_names_the_note() {
    for (damage, clear) in [
        // Damaged text: the command to remove it is named.
        (
            "UPDATE variable_notes SET note_blob = randomblob(length(note_blob)) \
             WHERE variable_id = (SELECT id FROM variables WHERE name = 'DB_URL')",
            Some("serafd var note clear --repo web DB_URL"),
        ),
        // Moved to another variable: it does not authenticate there.
        (
            "UPDATE variable_notes SET note_blob = (SELECT note_blob FROM variable_notes \
             WHERE variable_id = (SELECT id FROM variables WHERE name = 'MODE')) \
             WHERE variable_id = (SELECT id FROM variables WHERE name = 'DB_URL')",
            Some("serafd var note clear --repo web DB_URL"),
        ),
    ] {
        let (_dir, path, expected, _) = file_world();
        edit(&path, damage);
        let before = dump(&path);
        let store = open_unsealed(&path);

        let plan = store.rekey_plan().unwrap();
        assert!(!plan.can_proceed());
        assert_eq!(plan.blockers.len(), 1, "{:?}", plan.blockers);
        let text = plan.blockers[0].to_string();
        assert_eq!(
            text,
            format!(
                "the note of DB_URL (repository web) does not decrypt, so nothing was changed: remove it with `{}`, then run `serafd rekey` again",
                clear.unwrap()
            )
        );
        let err = store
            .rekey(&pass(), &new_pass(), &recovery(), params())
            .unwrap_err();
        assert!(
            matches!(err, StoreError::RekeyRefused(RekeyBlocker::Note { .. })),
            "{err:?}"
        );
        assert_eq!(err.to_string(), text);
        assert_eq!(store.state(), SealState::Unsealed);
        // The values are untouched and the other note still reads.
        for (scope, repo, env_name, var, version, value, _) in &expected.values {
            let target = target_of(&store, *scope, *repo, *env_name);
            let got = store
                .get_variable(&target, &name(var), Some(*version))
                .unwrap()
                .unwrap();
            assert_eq!(got.value.expose_secret(), value);
        }
        drop(store);
        assert_eq!(dump(&path), before);
        assert!(
            audit_rows(&path)
                .iter()
                .any(|(a, o)| a == "keystore.rekey" && o == "error")
        );
        // Removing the note, as the text says, lets the rekey go ahead.
        let store = open_unsealed(&path);
        store
            .clear_variable_note_as(
                &Actor::Container,
                &TargetName::Repository(slug("web")),
                &name("DB_URL"),
                None,
            )
            .unwrap();
        store
            .rekey(&pass(), &new_pass(), &recovery(), params())
            .unwrap();
    }
}

#[test]
fn a_note_with_names_that_do_not_parse_is_named_escaped_without_a_command() {
    let (_dir, path, _, _) = file_world();
    edit(
        &path,
        "UPDATE repositories SET slug = 'Bad Slug' WHERE slug = 'web'",
    );
    let store = open_unsealed(&path);
    let plan = store.rekey_plan().unwrap();
    let texts: Vec<String> = plan.blockers.iter().map(ToString::to_string).collect();
    let note = texts
        .iter()
        .find(|t| t.starts_with("the note of"))
        .unwrap_or_else(|| panic!("{texts:?}"));
    assert!(
        note.contains("\"Bad Slug\"") || note.contains("Bad Slug"),
        "{note}"
    );
    assert!(!note.contains("serafd var note clear"), "{note}");
    assert!(
        note.contains("restore the database from a backup"),
        "{note}"
    );
}

#[cfg(unix)]
#[test]
fn killing_the_process_in_the_middle_of_a_rekey_leaves_the_old_state() {
    use std::os::unix::process::ExitStatusExt;

    let (_dir, path, expected, old_text) = file_world();
    let before = dump(&path);
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "rekey_abort_child", "--nocapture"])
        .env("SERAF_REKEY_CHILD_DB", &path)
        .status()
        .unwrap();
    assert!(!status.success());
    assert_eq!(
        status.signal(),
        Some(6),
        "the child must have aborted: {status:?}"
    );

    // Reopen: the old passphrase works, nothing was half-applied, the old recovery key works.
    assert_eq!(query_i64(&path, "SELECT master_key_id FROM keystore"), 1);
    assert_eq!(dump(&path), before);
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.unseal(&new_pass()),
        Err(StoreError::WrongPassphrase)
    ));
    store.unseal(&pass()).unwrap();
    check_values(&store, &expected);
    check_ca(&store, &expected);
    assert!(store.verify_access().unwrap().is_ok());
    store.seal();
    store
        .recover(&parse_key(&old_text), &pass(), params())
        .unwrap();
}

/// The child of the process-kill test. Only runs when the parent starts it.
#[test]
#[ignore = "started by killing_the_process_in_the_middle_of_a_rekey_leaves_the_old_state"]
fn rekey_abort_child() {
    let Some(path) = std::env::var_os("SERAF_REKEY_CHILD_DB") else {
        return;
    };
    let store = open_unsealed(Path::new(&path));
    let small = std::env::var_os("SERAF_REKEY_CHILD_SMALL_CACHE").is_some();
    if small {
        store.shrink_page_cache(5).unwrap();
    }
    let fault = if small {
        RekeyFault::AfterKeystore
    } else {
        RekeyFault::AfterValues(3)
    };
    store.set_rekey_fault(Some(fault), true);
    let _ = store.rekey(&pass(), &new_pass(), &recovery(), params());
    unreachable!("the fault aborts the process");
}

// ---- 7. refusals ------------------------------------------------------------------------------

#[test]
fn refusals_change_nothing_and_say_why() {
    let store = Store::open_in_memory().unwrap();
    assert!(matches!(
        store.rekey(&pass(), &new_pass(), &recovery(), params()),
        Err(StoreError::NotInitialized)
    ));
    assert!(matches!(
        store.rekey_plan(),
        Err(StoreError::NotInitialized)
    ));
    store.initialize(&pass(), &recovery(), params()).unwrap();

    // A wrong current passphrase: denied and audited, nothing changed.
    let wrong = Passphrase::from_bytes(b"not the passphrase at all").unwrap();
    assert!(matches!(
        store.rekey(&wrong, &new_pass(), &recovery(), params()),
        Err(StoreError::WrongPassphrase)
    ));
    let last = &store.audit_events(1).unwrap()[0];
    assert_eq!(
        (last.action.as_str(), last.outcome),
        ("keystore.rekey", AuditOutcome::Denied)
    );

    // A new passphrase that is too short.
    let short = Passphrase::from_bytes(b"too short").unwrap();
    assert!(matches!(
        store.rekey(&pass(), &short, &recovery(), params()),
        Err(StoreError::Passphrase(_))
    ));
    assert_eq!(store.state(), SealState::Unsealed);
    store.seal();
    store.unseal(&pass()).unwrap();

    // Sealed.
    store.seal();
    assert!(matches!(
        store.rekey(&pass(), &new_pass(), &recovery(), params()),
        Err(StoreError::Sealed)
    ));
    assert!(matches!(store.rekey_plan(), Err(StoreError::Sealed)));
    assert_eq!(
        store
            .audit_events(100)
            .unwrap()
            .iter()
            .filter(|e| e.action == "keystore.rekey" && e.outcome == AuditOutcome::Success)
            .count(),
        0
    );
}

#[test]
fn rekey_refuses_while_the_access_data_failed_its_check() {
    let (_dir, path, _, _) = file_world();
    edit(
        &path,
        "UPDATE identities SET name = 'forged' WHERE name = 'r2'",
    );
    let before = dump(&path);
    let store = open_unsealed(&path);
    assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    let plan = store.rekey_plan().unwrap();
    assert_eq!(plan.blockers, vec![RekeyBlocker::AccessNotVerified]);
    let err = store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::RekeyRefused(RekeyBlocker::AccessNotVerified)
    ));
    assert!(err.to_string().contains("run `serafd access verify`"));
    drop(store);
    assert_eq!(dump(&path), before);
}

#[test]
fn a_credential_that_does_not_decrypt_is_a_blocker() {
    let (_dir, path) = new_db();
    let store = Arc::new(Store::open(&path).unwrap());
    store.initialize(&pass(), &recovery(), params()).unwrap();
    let ui = Ui::new(&store);
    ui.onboard("alice");
    drop(ui);
    drop(store);
    edit(
        &path,
        "UPDATE operator_users SET role = 'admin' WHERE username = 'alice'",
    );
    let before = dump(&path);
    let store = open_unsealed(&path);
    let plan = store.rekey_plan().unwrap();
    assert_eq!(
        plan.blockers,
        vec![RekeyBlocker::Credential {
            username: "alice".to_owned(),
            resettable: true,
        }]
    );
    let err = store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap_err();
    assert!(err.to_string().contains("run `serafd user reset alice`"));
    drop(store);
    assert_eq!(dump(&path), before);
}

// ---- 8. the log, the plan and concurrency -------------------------------------------------------

#[test]
fn the_write_ahead_log_is_empty_after_a_rekey() {
    let (_dir, path, _, _) = file_world();
    let store = open_unsealed(&path);
    store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap();
    let wal = PathBuf::from(format!("{}-wal", path.display()));
    let len = std::fs::metadata(&wal).map_or(0, |m| m.len());
    assert_eq!(len, 0, "the old wraps must not stay in the write-ahead log");
}

#[test]
fn the_plan_counts_what_a_rekey_will_do() {
    let (_dir, path, expected, _) = file_world();
    let store = open_unsealed(&path);
    let plan = store.rekey_plan().unwrap();
    assert!(plan.can_proceed(), "{:?}", plan.blockers);
    assert_eq!(plan.master_key_id, 1);
    assert_eq!(plan.values as usize, expected.values.len());
    assert_eq!(plan.notes as usize, expected.notes.len());
    assert_eq!(plan.ca_keys, 2);
    assert_eq!(plan.unused_tokens, 2);
    assert_eq!(plan.token_identities, vec![iname("r2"), iname("r3")]);
    assert!(plan.generation >= 1);
    assert!(plan.database_bytes > 0);
    assert!(plan.free_bytes.is_some());
    // The plan changes nothing.
    drop(store);
    let before = dump(&path);
    drop(open_unsealed(&path).rekey_plan().unwrap());
    assert_eq!(dump(&path), before);
}

#[test]
fn readers_wait_for_a_rekey_and_always_see_correct_values() {
    let store = Arc::new(Store::open_in_memory().unwrap());
    store.initialize(&pass(), &recovery(), params()).unwrap();
    let expected = populate(&store);
    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicU32::new(0));
    let readers: Vec<_> = (0..3)
        .map(|_| {
            let (store, stop, reads) = (store.clone(), stop.clone(), reads.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let all = store
                        .resolve_all(&slug("web"), Some(&env("prod")), true)
                        .unwrap();
                    let api = all.iter().find(|v| v.name == name("API_KEY")).unwrap();
                    assert_eq!(api.value.expose_secret(), "k2");
                    reads.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    while reads.load(Ordering::Relaxed) < 20 {
        std::thread::yield_now();
    }
    for _ in 0..3 {
        store
            .rekey(&pass(), &pass(), &recovery(), params())
            .unwrap();
    }
    let seen = reads.load(Ordering::Relaxed);
    while reads.load(Ordering::Relaxed) < seen + 20 {
        std::thread::yield_now();
    }
    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.join().unwrap();
    }
    check_values(&store, &expected);
}

#[test]
fn exactly_one_audit_entry_and_no_secret_in_any_entry() {
    let (_dir, path) = new_db();
    let store = Arc::new(Store::open(&path).unwrap());
    let old_key = recovery();
    let old_text = text_of(&old_key);
    store.initialize(&pass(), &old_key, params()).unwrap();
    let expected = populate(&store);
    let ui = Ui::new(&store);
    let (alice, _) = ui.onboard("alice");
    let new_key = recovery();
    let new_text = text_of(&new_key);
    store
        .rekey(&pass(), &new_pass(), &new_key, params())
        .unwrap();

    let events = store.audit_events(1000).unwrap();
    let rekeys: Vec<_> = events
        .iter()
        .filter(|e| e.action == "keystore.rekey")
        .collect();
    assert_eq!(rekeys.len(), 1);
    assert_eq!(rekeys[0].outcome, AuditOutcome::Success);
    let detail = &rekeys[0].detail;
    assert!(detail.contains("master key 1 replaced by 2"), "{detail}");
    assert!(detail.contains("passphrase replaced"), "{detail}");
    assert!(
        detail.contains(&format!(
            "{} values, {} notes, ",
            expected.values.len(),
            expected.notes.len()
        )),
        "{detail}"
    );
    assert!(detail.contains("generation"), "{detail}");

    let mut secrets: Vec<String> = vec![
        pass_text(),
        NEW_PASS.to_owned(),
        old_text.replace('-', ""),
        new_text.replace('-', ""),
        old_text,
        new_text,
        alice.password.clone(),
    ];
    secrets.extend(
        expected
            .values
            .iter()
            .map(|v| v.5.clone())
            .filter(|v| v.len() > 4),
    );
    secrets.extend(expected.notes.iter().map(|n| n.2.to_owned()));
    for e in &events {
        let line = format!("{} {} {}", e.actor, e.action, e.detail);
        for s in secrets.iter().filter(|s| s.len() > 4) {
            assert!(
                !line.contains(s.as_str()),
                "audit entry leaks a secret: {}",
                e.action
            );
        }
    }
}

fn pass_text() -> String {
    common::PASS.to_owned()
}

// ---- 9. the inventory guards ----------------------------------------------------------------------

/// Every column that is not a plain number, and what a rekey does with it. A new encrypted,
/// keyed, MAC-protected, text or untyped column fails the test below until `Store::rekey`
/// handles it (or someone decides it is not bound to the master key) and it is listed here.
const COLUMNS: &[(&str, &str, &str)] = &[
    (
        "keystore",
        "wrapped_master_key",
        "rewrapped: the new master key",
    ),
    ("keystore", "kdf_salt", "replaced with the keystore row"),
    ("keystore", "kek_check", "replaced with the keystore row"),
    (
        "recovery_key",
        "wrapped_master_key",
        "rewrapped: the new master key, new recovery key",
    ),
    (
        "recovery_key",
        "check_value",
        "replaced with the recovery row",
    ),
    (
        "variable_versions",
        "value_blob",
        "re-encrypted: rekey::reencrypt_values",
    ),
    (
        "variable_notes",
        "note_blob",
        "re-encrypted: notes::reencrypt_notes (ADR 0028)",
    ),
    (
        "variable_versions",
        "file_name",
        "plain; bound into the context of a File value, which is rebuilt per version",
    ),
    (
        "variables",
        "name",
        "plain; bound into every value's context, which is rebuilt",
    ),
    (
        "repositories",
        "slug",
        "plain; bound into every value's context, which is rebuilt",
    ),
    (
        "environments",
        "name",
        "plain; bound into every value's context, which is rebuilt",
    ),
    (
        "certificate_authorities",
        "cert_der",
        "public: not bound to the master key",
    ),
    (
        "certificate_authorities",
        "key_blob",
        "re-encrypted: access::rekey::rekey_access",
    ),
    (
        "certificate_authorities",
        "mac",
        "re-MACed: rewrite_all_macs",
    ),
    (
        "identities",
        "id",
        "identifier: not bound to the master key",
    ),
    (
        "identities",
        "name",
        "plain; covered by the row MAC, which is recomputed",
    ),
    ("identities", "mac", "re-MACed: rewrite_all_macs"),
    (
        "access_rules",
        "identity_id",
        "identifier: not bound to the master key",
    ),
    (
        "access_rules",
        "repository",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "access_rules",
        "environment",
        "plain; covered by the row MAC, which is recomputed",
    ),
    ("access_rules", "mac", "re-MACed: rewrite_all_macs"),
    (
        "protected_environments",
        "repository",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "protected_environments",
        "environment",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "protected_environments",
        "mac",
        "re-MACed: rewrite_all_macs",
    ),
    (
        "certificates",
        "serial",
        "identifier: not bound to the master key",
    ),
    (
        "certificates",
        "identity_id",
        "identifier: not bound to the master key",
    ),
    ("certificates", "mac", "re-MACed: rewrite_all_macs"),
    (
        "enrollment_tokens",
        "id",
        "identifier: not bound to the master key",
    ),
    (
        "enrollment_tokens",
        "identity_id",
        "identifier: not bound to the master key",
    ),
    (
        "enrollment_tokens",
        "verifier",
        "unused rows deleted; used rows never checked again",
    ),
    (
        "enrollment_tokens",
        "created_by",
        "plain; covered by the row MAC, which is recomputed",
    ),
    ("enrollment_tokens", "mac", "re-MACed: rewrite_all_macs"),
    (
        "access_integrity",
        "set_mac",
        "recomputed: write_integrity, generation + 1",
    ),
    (
        "access_integrity",
        "restored_set_mac",
        "evidence of a restore; cleared by every write (write_integrity), never a live set MAC",
    ),
    (
        "oidc_issuers",
        "id",
        "identifier: not bound to the master key",
    ),
    (
        "oidc_issuers",
        "name",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "url",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "preset",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "audience",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "claim_repository",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "claim_owner",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "claim_ref",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "claim_environment",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "claim_pipeline",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "claim_step",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "claim_trigger",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "claim_display_name",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "triggers",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_issuers",
        "pinned_keys",
        "public key set; covered by the row MAC, which is recomputed",
    ),
    ("oidc_issuers", "mac", "re-MACed: rewrite_all_macs"),
    (
        "oidc_repositories",
        "issuer_id",
        "identifier: not bound to the master key",
    ),
    (
        "oidc_repositories",
        "external_id",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_repositories",
        "owner_id",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_repositories",
        "repository",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_repositories",
        "seen_name",
        "plain; outside the row MAC (last name seen in a token)",
    ),
    ("oidc_repositories", "mac", "re-MACed: rewrite_all_macs"),
    (
        "oidc_trust",
        "id",
        "identifier: not bound to the master key",
    ),
    (
        "oidc_trust",
        "issuer_id",
        "identifier: not bound to the master key",
    ),
    (
        "oidc_trust",
        "identity_id",
        "identifier: not bound to the master key",
    ),
    (
        "oidc_trust",
        "external_id",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_trust",
        "ref_value",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_trust",
        "environment_claim",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_trust",
        "environment",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_trust",
        "step_value",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "oidc_trust",
        "triggers",
        "plain; covered by the row MAC, which is recomputed",
    ),
    ("oidc_trust", "mac", "re-MACed: rewrite_all_macs"),
    (
        "operator_users",
        "username",
        "plain; bound into the credential context, which is rebuilt",
    ),
    (
        "operator_users",
        "role",
        "plain; bound into the credential context, which is rebuilt",
    ),
    (
        "operator_users",
        "state",
        "rewritten: active becomes recovery_codes_pending",
    ),
    (
        "operator_users",
        "password_blob",
        "re-encrypted: auth_rekey::rekey_credentials",
    ),
    (
        "operator_users",
        "totp_blob",
        "re-encrypted: auth_rekey::rekey_credentials",
    ),
    (
        "operator_role_merge",
        "old_role",
        "plain: a role name that selects the old context; the conversion runs at unseal",
    ),
    (
        "operator_recovery_codes",
        "code_hash",
        "deleted: keyed with a subkey that changes",
    ),
    (
        "audit_log",
        "actor",
        "plain: the audit log is not key-protected (ADR 0016)",
    ),
    (
        "audit_log",
        "action",
        "plain: the audit log is not key-protected (ADR 0016)",
    ),
    (
        "audit_log",
        "outcome",
        "plain: the audit log is not key-protected (ADR 0016)",
    ),
    (
        "audit_log",
        "detail",
        "plain: the audit log is not key-protected (ADR 0016)",
    ),
    (
        "audit_log",
        "subject",
        "plain: the audit log is not key-protected (ADR 0016)",
    ),
    (
        "variable_lifecycle",
        "repository",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "variable_lifecycle",
        "environment",
        "plain; covered by the row MAC, which is recomputed",
    ),
    (
        "variable_lifecycle",
        "name",
        "plain; covered by the row MAC, which is recomputed",
    ),
    ("variable_lifecycle", "mac", "re-MACed: rewrite_all_macs"),
    (
        "variable_notices",
        "repository",
        "plain: reminder bookkeeping, bound to no key",
    ),
    (
        "variable_notices",
        "environment",
        "plain: reminder bookkeeping, bound to no key",
    ),
    (
        "variable_notices",
        "name",
        "plain: reminder bookkeeping, bound to no key",
    ),
    (
        "variable_notices",
        "state",
        "plain: reminder bookkeeping, bound to no key",
    ),
    (
        "variable_notices",
        "reason",
        "plain: reminder bookkeeping, bound to no key",
    ),
    (
        "variable_notices",
        "delivery",
        "plain: reminder bookkeeping, bound to no key",
    ),
    (
        "variable_notices",
        "last_error",
        "plain: reminder bookkeeping, bound to no key",
    ),
    (
        "webhook",
        "config_blob",
        "re-sealed under the new master key by rekey_webhook (ADR 0024)",
    ),
    (
        "webhook_deliveries",
        "event",
        "plain: delivery history, bound to no key",
    ),
    (
        "webhook_deliveries",
        "event_id",
        "plain: delivery history, bound to no key",
    ),
    (
        "webhook_deliveries",
        "subject",
        "plain: delivery history, bound to no key",
    ),
    (
        "webhook_deliveries",
        "outcome",
        "plain: delivery history, bound to no key",
    ),
    (
        "webhook_deliveries",
        "error",
        "plain: delivery history, bound to no key",
    ),
];

#[test]
fn every_blob_text_and_untyped_column_is_known_to_rekey() {
    let (_dir, path) = new_db();
    drop(Store::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT m.name, p.name FROM sqlite_schema m, pragma_table_info(m.name) p \
             WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' \
               AND upper(p.type) NOT IN ('INTEGER', 'INT', 'REAL') ORDER BY 1, 2",
        )
        .unwrap();
    let found: BTreeSet<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let known: BTreeSet<(String, String)> = COLUMNS
        .iter()
        .map(|(t, c, _)| ((*t).to_owned(), (*c).to_owned()))
        .collect();
    let new: Vec<_> = found.difference(&known).collect();
    let gone: Vec<_> = known.difference(&found).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "a column appeared or disappeared; teach `Store::rekey` about it (or decide it is not key-bound) and update COLUMNS. new: {new:?}; gone: {gone:?}"
    );
}

/// Every table that holds a MAC column is re-MACed by `rewrite_all_macs`: the ten access
/// tables. An eleventh needs `rewrite_all_macs` and this list.
#[test]
fn every_table_with_a_mac_is_one_of_the_ten_access_tables() {
    let (_dir, path) = new_db();
    drop(Store::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT m.name FROM sqlite_schema m, pragma_table_info(m.name) p \
             WHERE m.type = 'table' AND p.name = 'mac' ORDER BY 1",
        )
        .unwrap();
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        tables,
        [
            "access_rules",
            "certificate_authorities",
            "certificates",
            "enrollment_tokens",
            "identities",
            "oidc_issuers",
            "oidc_repositories",
            "oidc_trust",
            "protected_environments",
            "variable_lifecycle"
        ]
    );
}

/// The production part of every source file (before the inline unit tests), by relative path.
fn production_sources() -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let code = text
                    .split("#[cfg(test)]\n#[allow")
                    .next()
                    .unwrap()
                    .split("#[cfg(test)]\nmod tests {")
                    .next()
                    .unwrap();
                let rel = path.display().to_string();
                let rel = rel.split("/src/").nth(1).unwrap().to_owned();
                if !rel.ends_with("tests.rs") {
                    out.push((rel, code.to_owned()));
                }
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    files
}

/// `(name, signature)` of every `fn` in `code`, the signature running to the first `{` or `;`.
fn signatures(code: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = code;
    while let Some(i) = rest.find("fn ") {
        let before_ok = rest[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let after = &rest[i + 3..];
        if before_ok {
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let end = after.find(['{', ';']).unwrap_or(after.len());
            if !name.is_empty() {
                out.push((
                    name,
                    after[..end]
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" "),
                ));
            }
        }
        rest = after;
    }
    out
}

/// Where the master key is used. A new call site of `derive_key` (a new subkey), a new file
/// that seals values, or a new function in `crypto.rs` that takes the master key needs a
/// decision in `Store::rekey`; this test names them.
#[test]
fn every_use_of_the_master_key_is_known_to_rekey() {
    let files = production_sources();
    let mut derive_calls = BTreeSet::new();
    let mut sealers = BTreeSet::new();
    for (path, code) in &files {
        for line in code.lines().filter(|l| !l.trim_start().starts_with("//")) {
            if let Some(i) = line.find("derive_key(")
                && !line.contains("fn derive_key")
            {
                let arg = line[i + "derive_key(".len()..].split(')').next().unwrap();
                derive_calls.insert(format!("{path}: {arg}"));
            }
            if line.contains("seal_value(")
                && !line.contains("fn seal_value")
                && !line.contains("reseal_value(")
                && path != "crypto.rs"
            {
                sealers.insert(path.clone());
            }
        }
    }
    // Subkeys of the master key: each one is replaced by the rekey (new key) or deleted.
    assert_eq!(
        derive_calls.into_iter().collect::<Vec<_>>(),
        [
            "access/integrity.rs: ACCESS_KEY_LABEL", // MACs: rewrite_all_macs
            "access/mod.rs: integrity::TOKEN_KEY_LABEL", // token verifiers: unused deleted
            "auth.rs: LABEL_RECOVERY",               // recovery codes: deleted
        ]
    );
    // Files that encrypt under the master key: values, CA keys, operator credentials, the webhook.
    assert_eq!(
        sealers.into_iter().collect::<Vec<_>>(),
        [
            "access/ops.rs",             // CA keys: access::rekey::rekey_access
            "access/ops/ca_replace.rs",  // the new CA key of a replace: the same
            "access/ops/ca_rollover.rs", // the next CA key of a rotate: the same
            "auth.rs",                   // credentials: auth_rekey::rekey_credentials
            "fuzzing.rs",    // only under cfg(fuzzing): a fixed test key, nothing stored
            "notes.rs",      // notes: notes::reencrypt_notes (ADR 0028)
            "role_merge.rs", // ADR 0025: same key, new role in the context, at unseal
            "variables.rs",  // values: rekey::reencrypt_values
            "webhook.rs",    // the webhook's URL and secret: webhook::rekey_webhook (ADR 0024)
        ]
    );
    // Functions of `crypto.rs` that take a master key: each is a way to use it.
    let crypto = &files.iter().find(|(p, _)| p == "crypto.rs").unwrap().1;
    let takes_key: BTreeSet<String> = signatures(crypto)
        .into_iter()
        .filter(|(_, sig)| sig.contains("MasterKey") && !sig.contains("-> Result<Self"))
        .map(|(n, _)| n)
        .collect();
    assert_eq!(
        takes_key.into_iter().collect::<Vec<_>>(),
        [
            "open_value",                        // values, CA keys, credentials: re-encrypted
            "reseal_value",                      // the re-encryption itself
            "seal_value",                        // values, CA keys, credentials: re-encrypted
            "seal_value_with",                   // the same, with fixed randomness for tests
            "unwrap_master_key",                 // keystore row: opened by unseal and rekey
            "unwrap_master_key_for_recovery",    // recovery row: opened by recover
            "wrap_master_key",                   // keystore row: replaced
            "wrap_master_key_for_recovery",      // recovery row: replaced
            "wrap_master_key_for_recovery_with", // the same, with fixed randomness for tests
            "wrap_master_key_with",              // the same, with fixed randomness for tests
        ]
    );
}

/// Public store APIs that hand out key-derived material or key-protected plaintext. A new
/// one must be checked against a rekey: does a caller's copy go stale, and is it documented?
#[test]
fn public_apis_that_return_key_derived_material_are_known() {
    let mut found = BTreeSet::new();
    for (path, code) in production_sources() {
        for (name, sig) in signatures(&code) {
            if !code.contains(&format!("pub fn {name}")) {
                continue;
            }
            let Some((_, ret)) = sig.split_once("->") else {
                continue;
            };
            if ["TokenKey", "CaKey", "AccessKey", "MasterKey", "Kek"]
                .iter()
                .any(|t| ret.contains(t))
            {
                found.insert(format!("{path}: {name}"));
            }
        }
    }
    assert_eq!(
        found.into_iter().collect::<Vec<_>>(),
        [
            // The CA keys: re-sealed, the plaintext does not change; the daemon refreshes its copy.
            "access/ops.rs: cas",
            // Derived from the master key: changes with a rekey; callers must fetch it again.
            "access/ops.rs: enrollment_token_key",
        ]
    );
}

// ---- 10. the write-ahead log after a failure --------------------------------------------------------

fn wal_len(path: &Path) -> u64 {
    std::fs::metadata(format!("{}-wal", path.display())).map_or(0, |m| m.len())
}

/// Enough rows that a rekey's transaction is far larger than a tiny page cache.
fn bulk(store: &Store) {
    let target = Target::Global;
    for i in 0..150 {
        store
            .set_variable(
                &target,
                &name(&format!("BULK_{i}")),
                &val(&"x".repeat(900)),
                true,
            )
            .unwrap();
    }
}

#[test]
fn a_failed_rekey_leaves_no_new_key_pages_in_the_log() {
    let (_dir, path, expected, _) = file_world();
    {
        let store = open_unsealed(&path);
        bulk(&store);
    }
    let store = open_unsealed(&path);
    store.shrink_page_cache(5).unwrap();
    for fault in [RekeyFault::AfterKeystore, RekeyFault::AfterValues(100)] {
        store.set_rekey_fault(Some(fault), false);
        let err = store
            .rekey(&pass(), &new_pass(), &recovery(), params())
            .unwrap_err();
        assert!(matches!(err, StoreError::Io(_)), "{err:?}");
        assert_eq!(
            wal_len(&path),
            0,
            "{fault:?}: the log still holds the rolled-back pages"
        );
    }
    check_values(&store, &expected);
}

#[cfg(unix)]
#[test]
fn after_a_killed_rekey_the_log_is_empty_once_the_database_is_opened() {
    use std::os::unix::process::ExitStatusExt;

    let (_dir, path, _, _) = file_world();
    {
        let store = open_unsealed(&path);
        bulk(&store);
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "rekey_abort_child", "--nocapture"])
        .env("SERAF_REKEY_CHILD_DB", &path)
        .env("SERAF_REKEY_CHILD_SMALL_CACHE", "1")
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(6), "{status:?}");
    assert!(
        wal_len(&path) > 0,
        "the child must have left spilled pages behind"
    );
    let store = Store::open(&path).unwrap();
    assert_eq!(wal_len(&path), 0, "opening must truncate the log");
    store.unseal(&pass()).unwrap();
}

// ---- 11. a reused recovery key and untrusted names ---------------------------------------------------

#[test]
fn the_current_recovery_key_cannot_be_the_new_one() {
    let store = Store::open_in_memory().unwrap();
    let key = recovery();
    let text = text_of(&key);
    store.initialize(&pass(), &key, params()).unwrap();
    let err = store
        .rekey(&pass(), &new_pass(), &parse_key(&text), params())
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::RekeyRefused(RekeyBlocker::RecoveryKeyReused)
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("generate a new recovery key"));
    // Nothing changed: the old passphrase and key still work.
    store.seal();
    store.unseal(&pass()).unwrap();
    assert_eq!(
        store.recovery_status().unwrap(),
        RecoveryStatus::Present(key.id())
    );
    // A fresh one is accepted.
    store
        .rekey(&pass(), &new_pass(), &recovery(), params())
        .unwrap();
}

#[test]
fn untrusted_names_are_never_put_in_a_command_or_printed_raw() {
    let (_dir, path, _, _) = file_world();
    edit(
        &path,
        "UPDATE variables SET name = 'BAD' || char(10) || 'NAME; rm' WHERE name = 'MODE'; \
         UPDATE operator_users SET username = 'al' || char(27) || 'ice' WHERE username = 'alice'",
    );
    let store = open_unsealed(&path);
    let plan = store.rekey_plan().unwrap();
    let texts: Vec<String> = plan.blockers.iter().map(ToString::to_string).collect();
    // The value, its note, and the account.
    assert_eq!(texts.len(), 3, "{texts:?}");
    for t in &texts {
        assert!(
            !t.contains('\n') && !t.contains('\u{1b}'),
            "raw control character: {t:?}"
        );
    }
    assert!(
        texts
            .iter()
            .any(|t| t.contains("restore the database from a backup"))
    );
    assert!(texts.iter().all(|t| !t.contains("var rm")));
    assert!(texts.iter().all(|t| !t.contains("var note clear")));
    assert!(texts.iter().all(|t| !t.contains("user reset")));
    assert!(plan.blockers.iter().any(|b| matches!(
        b,
        RekeyBlocker::Credential {
            resettable: false,
            ..
        }
    )));
    assert!(
        plan.blockers
            .iter()
            .any(|b| matches!(b, RekeyBlocker::Note { clear: None, .. }))
    );
}
