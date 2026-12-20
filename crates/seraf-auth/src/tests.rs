#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Tests for the whole crate. Passwords, keys and salts are random at run time; only
//! the RFC vectors are fixed.

use std::sync::Arc;

use blake2::Blake2b;
use blake2::digest::Digest;
use blake2::digest::typenum::U32;
use zeroize::Zeroizing;

use crate::audit::{AuditOutcome, AuditRecord, Detail, action};
use crate::clock::{Clock, ManualClock};
use crate::consts::*;
use crate::crockford;
use crate::error::{AuthError, SessionEnd};
use crate::memory::{MemoryAudit, MemoryUserStore};
use crate::password::{
    HashError, Hasher, PasswordHash, PasswordParams, PasswordPolicyError, check_new_password,
    normalize_password,
};
use crate::permission::{Permission, allows};
use crate::ratelimit::LoginLimiter;
use crate::recovery;
use crate::service::{
    AuthConfig, Authed, Authenticator, Freshness, Issued, LoginForm, RecoveryLoginForm,
    RequestContext,
};
use crate::session::{
    CsrfToken, Generation, MemorySessionStore, Session, SessionId, SessionToken, Stage,
};
use crate::store::{SessionStore, StorageError, UserStore};
use crate::temp::TempPassword;
use crate::totp::{self, TotpSecret};
use crate::types::{Role, UserId, UserState, Username};

const T0: i64 = 1_700_000_010;

fn rfc_secret() -> TotpSecret {
    TotpSecret::from_bytes(*b"12345678901234567890")
}

fn rand_pw() -> String {
    let raw = crate::rand::bytes::<12>().unwrap();
    format!("pw-{}", crockford::encode(&*raw))
}

fn uname(s: &str) -> Username {
    Username::parse(s).unwrap()
}

// ---- TOTP and encodings --------------------------------------------------

#[test]
fn hotp_matches_rfc4226_appendix_d() {
    let expected = [
        755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871, 520_489,
    ];
    for (counter, want) in expected.into_iter().enumerate() {
        assert_eq!(totp::hotp(&rfc_secret(), counter as u64, 6), want);
    }
}

#[test]
fn totp_secret_from_slice_requires_exact_length() {
    assert!(TotpSecret::from_slice(&[7u8; 19]).is_none());
    assert!(TotpSecret::from_slice(&[7u8; 21]).is_none());
    assert!(TotpSecret::from_slice(&[]).is_none());
    let s = TotpSecret::from_slice(&[7u8; 20]).unwrap();
    assert_eq!(s.expose(), &[7u8; 20]);
}

#[test]
fn totp_matches_rfc6238_sha1_vectors() {
    let cases = [
        (59_i64, 94_287_082_u32),
        (1_111_111_109, 7_081_804),
        (1_111_111_111, 14_050_471),
        (1_234_567_890, 89_005_924),
        (2_000_000_000, 69_279_037),
        (20_000_000_000, 65_353_130),
    ];
    for (t, want) in cases {
        assert_eq!(totp::hotp(&rfc_secret(), totp::step(t), 8), want, "t={t}");
    }
}

#[test]
fn totp_verify_accepts_skew_and_rejects_beyond() {
    let s = TotpSecret::generate().unwrap();
    let now = 1_700_000_000_i64;
    let t = totp::step(now);
    for step in [t - 1, t, t + 1] {
        let code = format!("{:06}", totp::hotp(&s, step, 6));
        assert_eq!(totp::verify(&s, &code, now), Some(step));
    }
    for step in [t - 2, t + 2] {
        let code = format!("{:06}", totp::hotp(&s, step, 6));
        // A 1-in-a-million collision with an accepted step is possible; skip it.
        if (t - 1..=t + 1).any(|x| format!("{:06}", totp::hotp(&s, x, 6)) == code) {
            continue;
        }
        assert_eq!(totp::verify(&s, &code, now), None);
    }
}

#[test]
fn totp_verify_input_formats() {
    let s = TotpSecret::generate().unwrap();
    let now = 1_700_000_000_i64;
    let code = totp::current_code(&s, now);
    assert!(totp::verify(&s, &code, now).is_some());
    let spaced = format!("{} {}", &code[..3], &code[3..]);
    assert!(totp::verify(&s, &spaced, now).is_some());
    for bad in [
        "",
        "12345",
        "1234567",
        "abcdef",
        "12345a",
        "+12345",
        "１２３４５６",
    ] {
        assert_eq!(totp::verify(&s, bad, now), None, "{bad:?}");
    }
}

#[test]
fn base32_rfc4648_vectors() {
    let want = [
        "",
        "MY",
        "MZXQ",
        "MZXW6",
        "MZXW6YQ",
        "MZXW6YTB",
        "MZXW6YTBOI",
    ];
    for (n, want) in want.into_iter().enumerate() {
        assert_eq!(totp::base32_rfc4648(&b"foobar"[..n]), want);
    }
    assert_eq!(totp::base32_rfc4648(&[7_u8; 20]).len(), 32);
}

fn probe_audit() -> AuditRecord {
    AuditRecord {
        at: 0,
        actor: crate::audit::Actor::Anonymous,
        action: action::LOGIN,
        outcome: AuditOutcome::Success,
        detail: "probe".to_owned(),
    }
}

#[test]
fn otpauth_uri_is_exact() {
    assert_eq!(
        totp::otpauth_uri("Seraf", "alice", &rfc_secret()),
        "otpauth://totp/Seraf:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Seraf&algorithm=SHA1&digits=6&period=30"
    );
}

#[test]
fn crockford_roundtrip_and_canonicalize() {
    assert_eq!(crockford::encode(&[0xff; 10]).len(), 16);
    assert_eq!(
        crockford::canonicalize("abcd-efgh jkmn-pqrs", 16)
            .unwrap()
            .as_str(),
        "ABCDEFGHJKMNPQRS"
    );
    assert_eq!(
        crockford::canonicalize("OIl0-1111-1111-1111", 16)
            .unwrap()
            .as_str(),
        "0110111111111111"
    );
    assert!(crockford::canonicalize("ABCD", 16).is_none());
    assert!(crockford::canonicalize("UUUUUUUUUUUUUUUU", 16).is_none());
    assert!(crockford::in_alphabet("0123456789ABCDEFGHJKMNPQRSTVWXYZ"));
}

// ---- passwords -----------------------------------------------------------

fn test_hasher() -> Hasher {
    Hasher::new(PasswordParams::insecure_for_tests()).unwrap()
}

#[test]
fn phc_roundtrip_and_rejections() {
    let h = test_hasher();
    let pw = rand_pw();
    let hash = h.hash(&pw).unwrap();
    assert!(hash.as_str().starts_with("$argon2id$v=19$m=8,t=1,p=1$"));
    assert_eq!(PasswordHash::parse(hash.as_str()).unwrap(), hash);
    assert!(h.verify(&pw, &hash).unwrap());
    assert!(!h.verify(&rand_pw(), &hash).unwrap());

    let s = hash.as_str();
    let parts: Vec<&str> = s.split('$').collect();
    let (salt, out) = (parts[4], parts[5]);
    let make =
        |alg: &str, v: &str, p: &str, salt: &str, out: &str| format!("${alg}${v}${p}${salt}${out}");
    let bad = [
        make("argon2i", "v=19", "m=8,t=1,p=1", salt, out),
        make("argon2d", "v=19", "m=8,t=1,p=1", salt, out),
        make("argon2id", "v=16", "m=8,t=1,p=1", salt, out),
        make("argon2id", "v=19", "m=7,t=1,p=1", salt, out),
        make("argon2id", "v=19", "m=262145,t=1,p=1", salt, out),
        make("argon2id", "v=19", "m=8,t=0,p=1", salt, out),
        make("argon2id", "v=19", "m=8,t=17,p=1", salt, out),
        make("argon2id", "v=19", "m=8,t=1,p=0", salt, out),
        make("argon2id", "v=19", "m=8,t=1,p=5", salt, out),
        make("argon2id", "v=19", "m=8,t=1,p=2", salt, out), // m < 8p
        make("argon2id", "v=19", "m=+8,t=1,p=1", salt, out),
        make("argon2id", "v=19", "t=1,m=8,p=1", salt, out),
        make("argon2id", "v=19", "m=8,t=1,p=1,keyid=AA", salt, out),
        make("argon2id", "v=19", "m=8,t=1,p=1", "AAAA", out), // short salt
        make("argon2id", "v=19", "m=8,t=1,p=1", "!!!!", out), // bad base64
        make("argon2id", "v=19", "m=8,t=1,p=1", salt, "AAAA"), // short hash
        format!("{s}$extra"),
        String::new(),
    ];
    for b in &bad {
        assert!(PasswordHash::parse(b).is_err(), "{b}");
    }
}

#[test]
fn password_policy() {
    let name = uname("alice");
    assert!(matches!(
        check_new_password(&"a".repeat(11), &name),
        Err(PasswordPolicyError::TooShort { min: 12 })
    ));
    assert!(check_new_password(&"a".repeat(12), &name).is_ok());
    assert_eq!(
        normalize_password(&"a".repeat(1025)).unwrap_err(),
        PasswordPolicyError::TooLong
    );
    // 400 x U+0344 is 800 bytes but normalizes to 1200 bytes.
    assert_eq!(
        normalize_password(&"\u{344}".repeat(400)).unwrap_err(),
        PasswordPolicyError::TooLong
    );
    assert_eq!(
        normalize_password("abc\u{7}def").unwrap_err(),
        PasswordPolicyError::ControlCharacter
    );
    assert_eq!(
        normalize_password("").unwrap_err(),
        PasswordPolicyError::Empty
    );
    let long_name = uname("alice.the.administrator");
    assert_eq!(
        check_new_password("alice.the.administrator", &long_name).unwrap_err(),
        PasswordPolicyError::SameAsUsername
    );
    let h = test_hasher();
    let a = normalize_password("e\u{301}-and-a-long-tail").unwrap();
    let b = normalize_password("\u{e9}-and-a-long-tail").unwrap();
    let hash = h.hash(&a).unwrap();
    assert!(h.verify(&b, &hash).unwrap());
}

#[test]
fn hasher_refuses_when_queue_is_full() {
    let h = test_hasher();
    let hash = h.hash("whatever-12-chars").unwrap();
    let guard = h.gate_for_test();
    h.set_queued_for_test(MAX_WAITING_HASHES);
    assert_eq!(h.verify("x", &hash).unwrap_err(), HashError::Busy);
    drop(guard);
    h.set_queued_for_test(0);
    assert!(h.verify("x", &hash).is_ok());
}

#[test]
fn stored_weaker_parameters_are_rehashed_after_sign_in() {
    let e = Env::with(PasswordParams::custom_for_tests(16, 1, 1));
    let acct = e.onboard("rehash", Role::User);
    // Replace the stored hash by one made with weaker parameters.
    let weak = Hasher::new(PasswordParams::insecure_for_tests()).unwrap();
    let id = e.users.find(&acct.name).unwrap().unwrap().id;
    let epoch = e.users.get(id).unwrap().unwrap().auth_epoch;
    e.users
        .rehash_password(id, epoch, &weak.hash(&acct.password).unwrap())
        .unwrap();
    e.signin(&acct).unwrap();
    let stored = e.users.credentials(id).unwrap().unwrap().password_hash;
    assert_eq!(
        stored.params().unwrap(),
        PasswordParams::custom_for_tests(16, 1, 1)
    );
}

/// Sessions whose `insert` always finds the generation changed.
struct RevokedOnInsert(MemorySessionStore);

impl SessionStore for RevokedOnInsert {
    fn generation(&self, user: UserId) -> Result<crate::session::Generation, StorageError> {
        self.0.generation(user)
    }
    fn generation_ok(
        &self,
        user: UserId,
        expected: &crate::session::Generation,
    ) -> Result<bool, StorageError> {
        self.0.generation_ok(user, expected)
    }
    fn insert(
        &self,
        _s: crate::session::Session,
        _expected: &crate::session::Generation,
    ) -> Result<(), StorageError> {
        Err(StorageError::Conflict)
    }
    fn replace(&self, old: &SessionId, new: crate::session::Session) -> Result<(), StorageError> {
        self.0.replace(old, new)
    }
    fn replace_user(
        &self,
        old: &SessionId,
        new: crate::session::Session,
    ) -> Result<(), StorageError> {
        self.0.replace_user(old, new)
    }
    fn get(&self, id: &SessionId) -> Result<Option<crate::session::Session>, StorageError> {
        self.0.get(id)
    }
    fn modify(
        &self,
        id: &SessionId,
        f: &mut dyn FnMut(&mut crate::session::Session),
    ) -> Result<bool, StorageError> {
        self.0.modify(id, f)
    }
    fn remove(&self, id: &SessionId) -> Result<Option<crate::session::Session>, StorageError> {
        self.0.remove(id)
    }
    fn remove_user(&self, user: UserId, keep: Option<&SessionId>) -> Result<usize, StorageError> {
        self.0.remove_user(user, keep)
    }
    fn remove_all(&self) -> Result<usize, StorageError> {
        self.0.remove_all()
    }
    fn list_user(&self, user: UserId) -> Result<Vec<crate::session::Session>, StorageError> {
        self.0.list_user(user)
    }
    fn remove_expired(&self, now: i64) -> Result<usize, StorageError> {
        self.0.remove_expired(now)
    }
}

#[test]
fn a_session_revoked_during_sign_in_is_recorded_after_the_spent_credential() {
    let e = Env::new();
    let acct = e.onboard("sam", Role::User);
    let (_, temp) = e
        .auth
        .add_user(&uname("tom"), Role::User, TEMP_DEFAULT)
        .unwrap();
    let racing = Authenticator::new(
        AuthConfig {
            password_params: PasswordParams::insecure_for_tests(),
            issuer: "Seraf".to_owned(),
        },
        e.users.clone(),
        Arc::new(RevokedOnInsert(MemorySessionStore::new())),
        e.audit.clone(),
        e.clock.clone(),
    )
    .unwrap();
    let errors = || {
        e.audit
            .records()
            .into_iter()
            .filter(|r| r.action == action::LOGIN && r.outcome == AuditOutcome::Error)
            .collect::<Vec<_>>()
    };
    let before = e.audit.records().len();
    let err = racing
        .login(&ctx(), &form("tom", &temp.to_string(), ""))
        .unwrap_err();
    assert!(matches!(
        err,
        AuthError::SessionInvalid(SessionEnd::Revoked)
    ));
    // The success entry came with the spent credential; the failure follows it.
    let recs = e.audit.records();
    assert_eq!(recs.len(), before + 2);
    assert_eq!(recs[before].outcome, AuditOutcome::Success);
    let session_of = |d: &str| {
        d.split(' ')
            .find(|f| f.starts_with("session="))
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        session_of(&recs[before].detail),
        session_of(&recs[before + 1].detail)
    );
    assert!(
        recs[before + 1]
            .detail
            .contains("reason=session_revoked_during_login")
    );

    let code = acct.codes[0].clone();
    let err = racing
        .login_recovery(
            &ctx(),
            &RecoveryLoginForm {
                username: "sam".to_owned(),
                password: Zeroizing::new(acct.password.clone()),
                recovery_code: Zeroizing::new(code),
            },
        )
        .unwrap_err();
    assert!(matches!(
        err,
        AuthError::SessionInvalid(SessionEnd::Revoked)
    ));
    assert_eq!(errors().len(), 2);
    assert!(
        errors()[1]
            .detail
            .contains("reason=session_revoked_during_login")
    );
}

// ---- test environment ----------------------------------------------------

struct Env {
    auth: Authenticator,
    users: Arc<MemoryUserStore>,
    sessions: Arc<MemorySessionStore>,
    audit: Arc<MemoryAudit>,
    clock: Arc<ManualClock>,
}

struct Acct {
    name: Username,
    password: String,
    secret: TotpSecret,
    codes: Vec<String>,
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

impl Env {
    fn new() -> Self {
        Self::with(PasswordParams::insecure_for_tests())
    }

    fn with(params: PasswordParams) -> Self {
        let audit = Arc::new(MemoryAudit::new());
        let users = Arc::new(MemoryUserStore::new(audit.clone()));
        let sessions = Arc::new(MemorySessionStore::new());
        let clock = Arc::new(ManualClock::new(T0));
        let auth = Self::build(params, &users, &sessions, &audit, &clock);
        Self {
            auth,
            users,
            sessions,
            audit,
            clock,
        }
    }

    fn build(
        params: PasswordParams,
        users: &Arc<MemoryUserStore>,
        sessions: &Arc<MemorySessionStore>,
        audit: &Arc<MemoryAudit>,
        clock: &Arc<ManualClock>,
    ) -> Authenticator {
        Authenticator::new(
            AuthConfig {
                password_params: params,
                issuer: "Seraf".to_owned(),
            },
            users.clone(),
            sessions.clone(),
            audit.clone(),
            clock.clone(),
        )
        .unwrap()
    }

    /// A second service over the same stores, as after a restart.
    fn restarted(&self) -> Authenticator {
        Self::build(
            PasswordParams::insecure_for_tests(),
            &self.users,
            &Arc::new(MemorySessionStore::new()),
            &self.audit,
            &self.clock,
        )
    }

    fn authed(&self, issued: &Issued) -> Authed {
        self.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
            .unwrap()
    }

    fn start_setup(&self, name: &str, role: Role, valid: i64) -> (TempPassword, Issued) {
        let (_, temp) = self.auth.add_user(&uname(name), role, valid).unwrap();
        let issued = self
            .auth
            .login(&ctx(), &form(name, &temp.to_string(), ""))
            .unwrap();
        (temp, issued)
    }

    /// Runs the whole first sign-in. Ends with the clock one step later.
    fn onboard(&self, name: &str, role: Role) -> Acct {
        let (_, issued) = self.start_setup(name, role, TEMP_DEFAULT);
        let a = self.authed(&issued);
        let password = rand_pw();
        let issued = self
            .auth
            .setup_password(&ctx(), &a, &password, &password)
            .unwrap();
        let a = self.authed(&issued);
        let secret = (**a.session.pending_totp.as_ref().unwrap()).clone();
        let code = totp::current_code(&secret, self.clock.now());
        let (issued, codes) = self.auth.confirm_totp(&ctx(), &a, &code).unwrap();
        let a = self.authed(&issued);
        self.auth.confirm_codes_saved(&ctx(), &a).unwrap();
        self.clock.advance(TOTP_PERIOD);
        Acct {
            name: uname(name),
            password,
            secret,
            codes: codes.iter().map(|c| c.to_string()).collect(),
        }
    }

    /// Signs in with a fresh code (advances to the next step first).
    fn signin(&self, acct: &Acct) -> Result<Issued, AuthError> {
        self.clock.advance(TOTP_PERIOD);
        let code = totp::current_code(&acct.secret, self.clock.now());
        self.auth
            .login(&ctx(), &form(acct.name.as_str(), &acct.password, &code))
    }

    fn fresh_code(&self, acct: &Acct) -> String {
        self.clock.advance(TOTP_PERIOD);
        totp::current_code(&acct.secret, self.clock.now())
    }

    fn user(&self, name: &str) -> crate::types::User {
        self.users.find(&uname(name)).unwrap().unwrap()
    }

    fn actions(&self) -> Vec<&'static str> {
        self.audit.records().iter().map(|r| r.action).collect()
    }
}

// ---- sign-in -------------------------------------------------------------

#[test]
fn login_success_gives_full_session_and_audit() {
    let e = Env::new();
    let acct = e.onboard("alice", Role::Admin);
    let before = e.audit.records().len();
    let issued = e.signin(&acct).unwrap();
    assert_eq!(issued.session.stage, Stage::Full);
    assert_eq!(e.user("alice").last_login_at, Some(e.clock.now()));
    let rec = &e.audit.records()[before..];
    let last = rec.last().unwrap();
    assert_eq!(last.action, action::LOGIN);
    assert_eq!(last.outcome, AuditOutcome::Success);
    assert_eq!(last.actor.to_string(), "user:alice");
    assert!(last.detail.contains("method=password_totp"));
}

#[test]
fn failed_logins_are_indistinguishable() {
    let e = Env::new();
    let acct = e.onboard("bob", Role::User);
    let code = e.fresh_code(&acct);
    let wrong_code = if code == "000000" { "000001" } else { "000000" };
    let results = [
        e.auth.login(&ctx(), &form("bob", &rand_pw(), &code)),
        e.auth
            .login(&ctx(), &form("bob", &acct.password, wrong_code)),
        e.auth.login(&ctx(), &form("bob", &acct.password, "")),
        e.auth.login(&ctx(), &form("nobody", &acct.password, &code)),
    ];
    for r in results {
        let err = r.unwrap_err();
        assert!(matches!(err, AuthError::InvalidCredentials), "{err:?}");
    }
}

#[test]
fn unknown_user_runs_the_hasher_once() {
    let e = Env::new();
    let before = e.auth.hasher().runs();
    let err = e
        .auth
        .login(&ctx(), &form("ghost", &rand_pw(), "123456"))
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
    assert_eq!(e.auth.hasher().runs(), before + 1);
    // A password that cannot even be normalized also costs one run.
    let before = e.auth.hasher().runs();
    let err = e
        .auth
        .login(&ctx(), &form("ghost", "bad\u{7}pw", "123456"))
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
    assert_eq!(e.auth.hasher().runs(), before + 1);
}

#[test]
fn disabled_user_message_only_after_all_factors() {
    let e = Env::new();
    let acct = e.onboard("carol", Role::User);
    e.auth.set_disabled(&acct.name, true).unwrap();
    let code = e.fresh_code(&acct);
    let err = e
        .auth
        .login(&ctx(), &form("carol", &acct.password, &code))
        .unwrap_err();
    assert!(matches!(err, AuthError::AccountDisabled));
    let err = e
        .auth
        .login(&ctx(), &form("carol", &rand_pw(), &code))
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
    e.auth.set_disabled(&acct.name, false).unwrap();
    assert!(e.signin(&acct).is_ok());
}

#[test]
fn replayed_code_is_refused() {
    let e = Env::new();
    let acct = e.onboard("dave", Role::User);
    let code = e.fresh_code(&acct);
    let f = || form("dave", &acct.password, &code);
    assert!(e.auth.login(&ctx(), &f()).is_ok());
    let err = e.auth.login(&ctx(), &f()).unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
}

#[test]
fn code_from_an_older_step_is_refused() {
    let e = Env::new();
    let acct = e.onboard("erin", Role::User);
    e.clock.advance(TOTP_PERIOD);
    let old = totp::current_code(&acct.secret, e.clock.now());
    e.clock.advance(TOTP_PERIOD);
    let newer = totp::current_code(&acct.secret, e.clock.now());
    assert!(
        e.auth
            .login(&ctx(), &form("erin", &acct.password, &newer))
            .is_ok()
    );
    // The older code is still inside the +-1 window but its step is not newer.
    let err = e
        .auth
        .login(&ctx(), &form("erin", &acct.password, &old))
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
}

#[test]
fn code_outside_window_is_refused() {
    let e = Env::new();
    let acct = e.onboard("fred", Role::User);
    e.clock.advance(TOTP_PERIOD * 5);
    let far = totp::current_code(&acct.secret, e.clock.now() + 5 * TOTP_PERIOD);
    let err = e
        .auth
        .login(&ctx(), &form("fred", &acct.password, &far))
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
}

#[test]
fn two_threads_with_one_code_give_one_success() {
    let e = Env::new();
    let acct = e.onboard("gina", Role::User);
    let code = e.fresh_code(&acct);
    let wins: usize = std::thread::scope(|s| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    usize::from(
                        e.auth
                            .login(&ctx(), &form("gina", &acct.password, &code))
                            .is_ok(),
                    )
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(wins, 1);
}

#[test]
fn store_accepts_a_step_once_even_across_threads() {
    let e = Env::new();
    e.onboard("hank", Role::User);
    let id = e.user("hank").id;
    let step = 10_u64.pow(9);
    let wins: usize = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| s.spawn(|| usize::from(e.users.accept_totp_step(id, step).unwrap())))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(wins, 1);
    assert!(!e.users.accept_totp_step(id, step - 1).unwrap());
}

// ---- temporary password and setup ---------------------------------------

#[test]
fn temp_password_works_once_and_reuse_is_reported_after_factors() {
    let e = Env::new();
    let (_, temp) = e
        .auth
        .add_user(&uname("ivy"), Role::User, TEMP_DEFAULT)
        .unwrap();
    let first = e
        .auth
        .login(&ctx(), &form("ivy", &temp.to_string(), ""))
        .unwrap();
    assert_eq!(first.session.stage, Stage::SetupPassword);
    let again = e
        .auth
        .login(&ctx(), &form("ivy", &temp.to_string(), ""))
        .unwrap_err();
    assert!(matches!(again, AuthError::TemporaryPasswordUsed));
    // A wrong password does not learn that it was used.
    let wrong = e
        .auth
        .login(&ctx(), &form("ivy", &rand_pw(), ""))
        .unwrap_err();
    assert!(matches!(wrong, AuthError::InvalidCredentials));
}

#[test]
fn spending_a_credential_writes_its_login_entry_once_and_refusals_write_none() {
    let e = Env::new();
    let logins = || {
        e.audit
            .records()
            .iter()
            .filter(|r| r.action == action::LOGIN && r.outcome == AuditOutcome::Success)
            .count()
    };
    // Temporary password: one success entry with the session id, none for the reuse.
    let (_, temp) = e
        .auth
        .add_user(&uname("tess"), Role::User, TEMP_DEFAULT)
        .unwrap();
    let first = e
        .auth
        .login(&ctx(), &form("tess", &temp.to_string(), ""))
        .unwrap();
    assert_eq!(logins(), 1);
    let rec = e
        .audit
        .records()
        .into_iter()
        .find(|r| r.action == action::LOGIN && r.outcome == AuditOutcome::Success)
        .unwrap();
    assert!(
        rec.detail.contains("method=temporary_password"),
        "{}",
        rec.detail
    );
    assert!(
        rec.detail
            .contains(&format!("session={}", first.session.id.short()))
    );
    e.auth
        .login(&ctx(), &form("tess", &temp.to_string(), ""))
        .unwrap_err();
    assert_eq!(logins(), 1);
    // Recovery code: the entry exists after use; a refused use writes nothing.
    let acct = e.onboard("rex", Role::User);
    let id = e.user("rex").id;
    let before = e.audit.records().len();
    let wrong = crockford::canonicalize("0000000000000000", 16).unwrap();
    assert!(
        e.users
            .consume_recovery_code(id, &wrong, &probe_audit())
            .unwrap()
            .is_none()
    );
    assert_eq!(e.audit.records().len(), before);
    let right = crockford::canonicalize(&acct.codes[0], 16).unwrap();
    assert_eq!(
        e.users
            .consume_recovery_code(id, &right, &probe_audit())
            .unwrap(),
        Some(9)
    );
    assert_eq!(e.audit.records().len(), before + 1);
    assert_eq!(e.audit.records().last().unwrap().detail, "probe");
    // A spent temporary password writes nothing when refused.
    let n = e.audit.records().len();
    assert!(
        !e.users
            .consume_temp_password(e.user("tess").id, e.clock.now(), &probe_audit())
            .unwrap()
    );
    assert_eq!(e.audit.records().len(), n);
}

#[test]
fn temp_password_use_survives_a_restart() {
    let e = Env::new();
    let (_, temp) = e
        .auth
        .add_user(&uname("jack"), Role::User, TEMP_DEFAULT)
        .unwrap();
    e.auth
        .login(&ctx(), &form("jack", &temp.to_string(), ""))
        .unwrap();
    let restarted = e.restarted();
    let err = restarted
        .login(&ctx(), &form("jack", &temp.to_string(), ""))
        .unwrap_err();
    assert!(matches!(err, AuthError::TemporaryPasswordUsed));
}

#[test]
fn expired_temp_password_is_reported_only_when_correct() {
    let e = Env::new();
    let (_, temp) = e
        .auth
        .add_user(&uname("kim"), Role::User, TEMP_MIN)
        .unwrap();
    e.clock.advance(TEMP_MIN);
    let err = e
        .auth
        .login(&ctx(), &form("kim", &temp.to_string(), ""))
        .unwrap_err();
    assert!(matches!(err, AuthError::TemporaryPasswordExpired));
    let err = e
        .auth
        .login(&ctx(), &form("kim", &rand_pw(), ""))
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
}

#[test]
fn temp_password_accepts_case_hyphens_and_lookalikes() {
    let e = Env::new();
    for (i, variant) in ["lower", "plain", "lookalike"].into_iter().enumerate() {
        let name = format!("tmp{i}");
        let (_, temp) = e
            .auth
            .add_user(&uname(&name), Role::User, TEMP_DEFAULT)
            .unwrap();
        let typed = match variant {
            "lower" => temp.to_string().to_lowercase(),
            "plain" => temp.canonical().to_owned(),
            _ => temp.to_string().replace('1', "l").replace('0', "o"),
        };
        assert!(
            e.auth.login(&ctx(), &form(&name, &typed, "")).is_ok(),
            "{variant}"
        );
    }
}

#[test]
fn temp_password_display_is_six_groups_of_four() {
    let t = TempPassword::generate().unwrap();
    let shown = t.to_string();
    let groups: Vec<&str> = shown.split('-').collect();
    assert_eq!(groups.len(), 6);
    assert!(groups.iter().all(|g| g.len() == 4));
    assert!(crockford::in_alphabet(&shown.replace('-', "")));
    assert_eq!(format!("{t:?}"), "TempPassword(..)");
}

#[test]
fn temp_validity_is_bounded() {
    let e = Env::new();
    for bad in [TEMP_MIN - 1, TEMP_MAX + 1, 0, -5] {
        assert!(matches!(
            e.auth.add_user(&uname("lee"), Role::User, bad),
            Err(AuthError::InvalidArgument(_))
        ));
    }
}

#[test]
fn setup_password_rotates_token_and_stores_nothing() {
    let e = Env::new();
    let (_, issued) = e.start_setup("mia", Role::User, TEMP_DEFAULT);
    let a = e.authed(&issued);
    let before = e
        .users
        .credentials(a.user.id)
        .unwrap()
        .unwrap()
        .password_hash;
    let user_before = e.user("mia");
    let pw = rand_pw();
    let next = e.auth.setup_password(&ctx(), &a, &pw, &pw).unwrap();
    assert_eq!(next.session.stage, Stage::SetupTotp);
    assert_ne!(next.session.id, issued.session.id);
    assert!(!next.session.csrf.matches(&issued.session.csrf.encode()));
    // The old token no longer works.
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Unknown))
    ));
    assert_eq!(
        e.users
            .credentials(a.user.id)
            .unwrap()
            .unwrap()
            .password_hash,
        before
    );
    assert_eq!(e.user("mia"), user_before);
}

#[test]
fn setup_password_rejects_bad_choices() {
    let e = Env::new();
    let (temp, issued) = e.start_setup("neil", Role::User, TEMP_DEFAULT);
    let a = e.authed(&issued);
    let pw = rand_pw();
    let c = ctx();
    assert!(matches!(
        e.auth.setup_password(&c, &a, &pw, &rand_pw()),
        Err(AuthError::Password(PasswordPolicyError::Mismatch))
    ));
    assert!(matches!(
        e.auth.setup_password(&c, &a, "short", "short"),
        Err(AuthError::Password(PasswordPolicyError::TooShort { .. }))
    ));
    for typed in [temp.canonical().to_owned(), temp.to_string()] {
        assert!(matches!(
            e.auth.setup_password(&c, &a, &typed, &typed),
            Err(AuthError::Password(PasswordPolicyError::SameAsTemporary))
        ));
    }
    // The session survives refusals.
    assert!(e.auth.setup_password(&c, &a, &pw, &pw).is_ok());
}

#[test]
fn confirm_totp_writes_everything_at_once() {
    let e = Env::new();
    let (_, issued) = e.start_setup("olga", Role::User, TEMP_DEFAULT);
    let a = e.authed(&issued);
    let pw = rand_pw();
    let a = e.authed(&e.auth.setup_password(&ctx(), &a, &pw, &pw).unwrap());
    let enrol = e.auth.pending_totp(&a).unwrap();
    assert!(enrol.uri.starts_with("otpauth://totp/Seraf:olga?secret="));
    assert_eq!(enrol.key_grouped.replace(' ', "").len(), 32);
    let secret = (**a.session.pending_totp.as_ref().unwrap()).clone();
    let epoch_before = e.user("olga").auth_epoch;
    let code = totp::current_code(&secret, e.clock.now());
    let (issued, codes) = e.auth.confirm_totp(&ctx(), &a, &code).unwrap();
    assert_eq!(codes.len(), 10);
    let u = e.user("olga");
    assert_eq!(u.state, UserState::RecoveryCodesPending);
    assert_eq!(u.auth_epoch, epoch_before + 1);
    assert_eq!((u.temp_expires_at, u.temp_used_at), (None, None));
    assert_eq!(e.users.recovery_codes_left(u.id).unwrap(), 10);
    let creds = e.users.credentials(u.id).unwrap().unwrap();
    assert_eq!(creds.totp_last_step, Some(totp::step(e.clock.now())));
    assert!(e.actions().contains(&action::SETUP_COMPLETE));
    // The new session carries the new epoch and is usable at once.
    assert_eq!(issued.session.auth_epoch, u.auth_epoch);
    assert_eq!(e.authed(&issued).session.stage, Stage::RecoveryCodes);
    // The code that confirmed the key cannot sign in.
    e.auth
        .confirm_codes_saved(&ctx(), &e.authed(&issued))
        .unwrap();
    let err = e.auth.login(&ctx(), &form("olga", &pw, &code)).unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
}

#[test]
fn ten_wrong_setup_codes_replace_the_pending_key() {
    let e = Env::new();
    let (_, issued) = e.start_setup("pete", Role::User, TEMP_DEFAULT);
    let pw = rand_pw();
    let a = e.authed(&issued);
    let issued = e.auth.setup_password(&ctx(), &a, &pw, &pw).unwrap();
    let a = e.authed(&issued);
    let first = a.session.pending_totp.clone().unwrap();
    let right = totp::current_code(&first, e.clock.now());
    let wrong = if right == "000000" {
        "000001"
    } else {
        "000000"
    };
    for n in 1..=ENROLL_MAX_WRONG {
        let a = e.authed(&issued);
        let err = e.auth.confirm_totp(&ctx(), &a, wrong).unwrap_err();
        assert!(matches!(err, AuthError::WrongCode));
        let s = e.sessions.get(&issued.session.id).unwrap().unwrap();
        if n < ENROLL_MAX_WRONG {
            assert_eq!(s.failed_confirm, n);
            assert_eq!(s.pending_totp.unwrap().expose(), first.expose());
        } else {
            assert_eq!(s.failed_confirm, 0);
            assert_ne!(s.pending_totp.unwrap().expose(), first.expose());
        }
    }
    assert!(
        e.audit
            .records()
            .iter()
            .any(|r| { r.action == action::TOTP_CONFIRM && r.outcome == AuditOutcome::Denied })
    );
}

#[test]
fn abandoned_setup_leaves_pending_user_and_temp_stays_used() {
    let e = Env::new();
    let (temp, issued) = e.start_setup("quin", Role::User, TEMP_DEFAULT);
    let pw = rand_pw();
    let a = e.authed(&issued);
    e.auth.setup_password(&ctx(), &a, &pw, &pw).unwrap();
    assert_eq!(e.user("quin").state, UserState::PendingSetup);
    let err = e
        .auth
        .login(&ctx(), &form("quin", &temp.to_string(), ""))
        .unwrap_err();
    assert!(matches!(err, AuthError::TemporaryPasswordUsed));
    // The password chosen in the abandoned setup was never saved.
    let err = e
        .auth
        .login(&ctx(), &form("quin", &pw, "123456"))
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
}

#[test]
fn recovery_codes_pending_user_signs_in_to_the_codes_stage() {
    let e = Env::new();
    let (_, issued) = e.start_setup("rosa", Role::User, TEMP_DEFAULT);
    let pw = rand_pw();
    let a = e.authed(&issued);
    let a = e.authed(&e.auth.setup_password(&ctx(), &a, &pw, &pw).unwrap());
    let secret = (**a.session.pending_totp.as_ref().unwrap()).clone();
    let (issued, first) = e
        .auth
        .confirm_totp(&ctx(), &a, &totp::current_code(&secret, e.clock.now()))
        .unwrap();
    let first: Vec<String> = first.iter().map(|c| c.to_string()).collect();
    // Abandon: sign in again with password and a later code.
    e.clock.advance(TOTP_PERIOD);
    let code = totp::current_code(&secret, e.clock.now());
    let again = e.auth.login(&ctx(), &form("rosa", &pw, &code)).unwrap();
    assert_eq!(again.session.stage, Stage::RecoveryCodes);
    let a = e.authed(&again);
    let second = e.auth.issue_setup_codes(&ctx(), &a).unwrap();
    assert_eq!(second.len(), 10);
    // The first set is gone, the second works.
    let id = e.user("rosa").id;
    let h = |c: &str| crockford::canonicalize(c, 16).unwrap();
    assert!(
        e.users
            .consume_recovery_code(id, &h(&first[0]), &probe_audit())
            .unwrap()
            .is_none()
    );
    let any = second.iter().next().unwrap().to_string();
    assert_eq!(
        e.users
            .consume_recovery_code(id, &h(&any), &probe_audit())
            .unwrap(),
        Some(9)
    );
    let full = e.auth.confirm_codes_saved(&ctx(), &a).unwrap();
    assert_eq!(full.session.stage, Stage::Full);
    assert_eq!(e.user("rosa").state, UserState::Active);
    let _ = issued;
}

#[test]
fn setup_sessions_expire_and_cannot_outlive_the_temp_password() {
    let e = Env::new();
    // Idle: 10 minutes.
    let (_, issued) = e.start_setup("sam", Role::User, TEMP_DEFAULT);
    e.clock.advance(SETUP_IDLE - 1);
    assert!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
            .is_ok()
    );
    e.clock.advance(SETUP_IDLE);
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Idle))
    ));
    // Absolute: 20 minutes even with activity.
    let (_, issued) = e.start_setup("sue", Role::User, TEMP_DEFAULT);
    for _ in 0..(SETUP_MAX / 300) {
        e.clock.advance(300);
        let r = e
            .auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh);
        if e.clock.now() >= issued.session.expires_at {
            assert!(matches!(
                r,
                Err(AuthError::SessionInvalid(SessionEnd::Expired))
            ));
        } else {
            assert!(r.is_ok());
        }
    }
    // Bounded by the temporary password's expiry.
    let (_, issued) = e.start_setup("sid", Role::User, TEMP_MIN);
    assert_eq!(issued.session.expires_at, e.clock.now() + TEMP_MIN);
    e.clock.advance(TEMP_MIN - 1);
    assert!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
            .is_ok()
    );
    e.clock.advance(1);
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Expired))
    ));
}

#[test]
fn partial_session_has_no_full_access() {
    let e = Env::new();
    let (_, issued) = e.start_setup("tia", Role::Admin, TEMP_DEFAULT);
    let a = e.authed(&issued);
    for p in Permission::ALL {
        assert!(matches!(
            e.auth.require(&a, p),
            Err(AuthError::WrongStage(Stage::SetupPassword))
        ));
    }
    assert!(matches!(
        e.auth.pending_totp(&a),
        Err(AuthError::WrongStage(_))
    ));
    assert!(matches!(
        e.auth.confirm_totp(&ctx(), &a, "123456"),
        Err(AuthError::WrongStage(_))
    ));
    assert!(matches!(
        e.auth.confirm_codes_saved(&ctx(), &a),
        Err(AuthError::WrongStage(_))
    ));
}

// ---- sessions ------------------------------------------------------------

#[test]
fn full_session_idle_and_absolute_expiry() {
    let e = Env::new();
    let acct = e.onboard("uma", Role::User);
    let issued = e.signin(&acct).unwrap();
    // Activity extends the idle limit.
    for _ in 0..4 {
        e.clock.advance(SESSION_IDLE - 60);
        assert!(
            e.auth
                .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
                .is_ok()
        );
    }
    e.clock.advance(SESSION_IDLE);
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Idle))
    ));
    // Absolute limit regardless of activity.
    let issued = e.signin(&acct).unwrap();
    let end = issued.session.expires_at;
    assert_eq!(end - e.clock.now(), SESSION_MAX);
    while e.clock.now() + SESSION_IDLE - 60 < end {
        e.clock.advance(SESSION_IDLE - 60);
        assert!(
            e.auth
                .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
                .is_ok()
        );
    }
    e.clock.set(end);
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Expired))
    ));
}

#[test]
fn logout_ends_the_session() {
    let e = Env::new();
    let acct = e.onboard("vic", Role::User);
    let issued = e.signin(&acct).unwrap();
    let a = e.authed(&issued);
    e.auth.logout(&ctx(), &a).unwrap();
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Unknown))
    ));
    assert!(e.actions().contains(&action::LOGOUT));
}

#[test]
fn credential_and_role_changes_end_that_users_sessions_only() {
    let e = Env::new();
    let target = e.onboard("wes", Role::Admin);
    let bystander = e.onboard("xia", Role::Admin);
    let bs = e.signin(&bystander).unwrap();
    let ended = |token: &Issued| {
        matches!(
            e.auth
                .authenticate(&ctx(), &[token.token.as_str()], Freshness::Refresh),
            Err(AuthError::SessionInvalid(_))
        )
    };
    let ws = e.signin(&target).unwrap();
    e.auth.set_role(&target.name, Role::User).unwrap();
    assert!(ended(&ws));
    let ws = e.signin(&target).unwrap();
    e.auth.set_disabled(&target.name, true).unwrap();
    assert!(ended(&ws));
    e.auth.set_disabled(&target.name, false).unwrap();
    let ws = e.signin(&target).unwrap();
    e.auth.reset_user(&target.name, TEMP_DEFAULT).unwrap();
    assert!(ended(&ws));
    assert!(!ended(&bs));
}

#[test]
fn store_change_without_deleting_sessions_still_revokes_by_epoch() {
    let e = Env::new();
    let acct = e.onboard("yan", Role::Admin);
    let issued = e.signin(&acct).unwrap();
    let a = e.authed(&issued);
    let audit = AuditRecord {
        at: 0,
        actor: crate::audit::Actor::Container,
        action: action::USER_ROLE,
        outcome: AuditOutcome::Success,
        detail: String::new(),
    };
    e.users.set_role(a.user.id, Role::Admin, &audit).unwrap();
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Revoked))
    ));
}

#[test]
fn change_password_needs_current_password_and_fresh_code() {
    let e = Env::new();
    let acct = e.onboard("zed", Role::Admin);
    let issued = e.signin(&acct).unwrap();
    let other = e.signin(&acct).unwrap();
    let a = e.authed(&issued);
    let new = rand_pw();
    let c = ctx();
    let code = e.fresh_code(&acct);
    assert!(matches!(
        e.auth
            .change_password(&c, &a, &rand_pw(), &code, &new, &new),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        e.auth
            .change_password(&c, &a, &acct.password, "000000", &new, &new),
        Err(AuthError::InvalidCredentials)
    ));
    // Policy failures happen before the code is spent.
    let code2 = e.fresh_code(&acct);
    assert!(matches!(
        e.auth.change_password(
            &c,
            &a,
            &acct.password,
            &code2,
            &acct.password,
            &acct.password
        ),
        Err(AuthError::Password(PasswordPolicyError::SameAsCurrent))
    ));
    let next = e
        .auth
        .change_password(&c, &a, &acct.password, &code2, &new, &new)
        .unwrap();
    assert_eq!(next.session.stage, Stage::Full);
    assert!(
        e.auth
            .authenticate(&c, &[next.token.as_str()], Freshness::Refresh)
            .is_ok()
    );
    assert!(matches!(
        e.auth
            .authenticate(&c, &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(_))
    ));
    assert!(matches!(
        e.auth
            .authenticate(&c, &[other.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(_))
    ));
    // The new password works, the old one does not.
    let code = e.fresh_code(&acct);
    assert!(e.auth.login(&c, &form("zed", &new, &code)).is_ok());
    let code = e.fresh_code(&acct);
    assert!(
        e.auth
            .login(&c, &form("zed", &acct.password, &code))
            .is_err()
    );
    assert!(e.actions().contains(&action::PASSWORD_CHANGE));
}

#[test]
fn peer_uid_must_match() {
    let e = Env::new();
    let acct = e.onboard("abe", Role::User);
    let issued = e.signin(&acct).unwrap();
    let mut other = ctx();
    other.peer_uid = Some(1001);
    assert!(matches!(
        e.auth
            .authenticate(&other, &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Unknown))
    ));
    // None against None passes.
    let mut none = ctx();
    none.peer_uid = None;
    let code = e.fresh_code(&acct);
    let none_session = e
        .auth
        .login(&none, &form("abe", &acct.password, &code))
        .unwrap();
    assert!(
        e.auth
            .authenticate(&none, &[none_session.token.as_str()], Freshness::Refresh)
            .is_ok()
    );
}

#[test]
fn session_caps_evict_the_oldest() {
    let e = Env::new();
    let acct = e.onboard("bea", Role::User);
    let mut tokens = Vec::new();
    for _ in 0..=MAX_SESSIONS_PER_USER {
        tokens.push(e.signin(&acct).unwrap());
        e.clock.advance(1);
    }
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[tokens[0].token.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(_))
    ));
    assert!(
        e.auth
            .authenticate(&ctx(), &[tokens[1].token.as_str()], Freshness::Refresh)
            .is_ok()
    );
    // Global cap.
    let store = MemorySessionStore::with_limits(usize::MAX, 10);
    for i in 0..11_i64 {
        store
            .insert(dummy_session(i, i), &Generation::default())
            .unwrap();
    }
    assert_eq!(store.len(), 10);
    assert!(store.get(&dummy_session(0, 0).id).unwrap().is_none());
    let real = MemorySessionStore::new();
    for i in 0..i64::try_from(MAX_SESSIONS + 1).unwrap() {
        real.insert(dummy_session(i, i), &Generation::default())
            .unwrap();
    }
    assert_eq!(real.len(), MAX_SESSIONS);
}

fn dummy_session(n: i64, user: i64) -> Session {
    let mut id = [0_u8; 32];
    id[..8].copy_from_slice(&n.to_be_bytes());
    Session {
        id: SessionId(id),
        user: UserId(user),
        auth_epoch: 0,
        stage: Stage::Full,
        csrf: CsrfToken::generate().unwrap(),
        peer_uid: None,
        created_at: n,
        last_seen_at: n,
        expires_at: i64::MAX,
        reauth_at: None,
        failed_reauth: 0,
        failed_confirm: 0,
        pending_password: None,
        pending_totp: None,
    }
}

#[test]
fn session_keys_are_the_blake2_of_the_token() {
    let e = Env::new();
    let acct = e.onboard("cal", Role::User);
    let issued = e.signin(&acct).unwrap();
    let mut h = Blake2b::<U32>::new();
    h.update([16_u8]);
    h.update(b"seraf/ui-session");
    h.update([1_u8]);
    h.update(issued.token.as_str().as_bytes());
    let want: [u8; 32] = h.finalize().into();
    assert_eq!(issued.session.id.0, want);
    assert!(e.sessions.get(&SessionId(want)).unwrap().is_some());
    // The audit detail holds the first 8 hex characters of the key, never the token.
    let rec = e.audit.records();
    let login = rec
        .iter()
        .rev()
        .find(|r| r.action == action::LOGIN)
        .unwrap();
    assert!(
        login
            .detail
            .contains(&format!("session={}", issued.session.id.short()))
    );
    assert!(!login.detail.contains(issued.token.as_str()));
}

#[test]
fn csrf_token_matching() {
    let t = CsrfToken::generate().unwrap();
    let enc = t.encode();
    assert!(t.matches(&enc));
    assert!(!t.matches(""));
    assert!(!t.matches(&enc[..enc.len() - 1]));
    assert!(!t.matches(&format!("{enc}x")));
    let other = CsrfToken::generate().unwrap();
    assert!(!t.matches(&other.encode()));
    let mut flipped = enc.clone().into_bytes();
    flipped[0] = if flipped[0] == b'A' { b'B' } else { b'A' };
    assert!(!t.matches(&String::from_utf8(flipped).unwrap()));
}

#[test]
fn csrf_is_per_session_and_rotates_with_the_stage() {
    let e = Env::new();
    let acct = e.onboard("dee", Role::User);
    let one = e.signin(&acct).unwrap();
    let two = e.signin(&acct).unwrap();
    let a1 = e.authed(&one);
    assert!(e.auth.check_csrf(&a1, &one.session.csrf.encode()));
    assert!(!e.auth.check_csrf(&a1, &two.session.csrf.encode()));
    assert!(!e.auth.check_csrf(&a1, ""));
}

#[test]
fn unknown_tokens_are_never_adopted_and_malformed_ones_fail_cleanly() {
    let e = Env::new();
    let forged = SessionToken::generate().unwrap();
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[forged.as_str()], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Unknown))
    ));
    assert_eq!(e.sessions.len(), 0);
    for bad in ["", "short", &"A".repeat(44), &"!".repeat(43)] {
        assert!(SessionToken::parse(bad).is_none(), "{bad}");
        assert!(
            e.auth
                .authenticate(&ctx(), &[bad], Freshness::Refresh)
                .is_err()
        );
    }
    assert!(matches!(
        e.auth.authenticate(&ctx(), &[], Freshness::Refresh),
        Err(AuthError::SessionInvalid(SessionEnd::Unknown))
    ));
}

#[test]
fn with_several_tokens_only_a_valid_one_for_this_peer_is_used() {
    let e = Env::new();
    let acct = e.onboard("eli", Role::User);
    let good = e.signin(&acct).unwrap();
    let mut other_peer = ctx();
    other_peer.peer_uid = Some(2000);
    let code = e.fresh_code(&acct);
    let foreign = e
        .auth
        .login(&other_peer, &form("eli", &acct.password, &code))
        .unwrap();
    let forged = SessionToken::generate().unwrap();
    let a = e
        .auth
        .authenticate(
            &ctx(),
            &[forged.as_str(), foreign.token.as_str(), good.token.as_str()],
            Freshness::Refresh,
        )
        .unwrap();
    assert_eq!(a.session.id, good.session.id);
    assert!(
        e.auth
            .authenticate(
                &ctx(),
                &[forged.as_str(), foreign.token.as_str()],
                Freshness::Refresh
            )
            .is_err()
    );
}

#[test]
fn sign_in_deletes_sessions_the_request_presented() {
    let e = Env::new();
    let acct = e.onboard("fay", Role::User);
    let old = e.signin(&acct).unwrap();
    let mut c = ctx();
    c.presented_tokens = vec![
        Zeroizing::new(old.token.as_str().to_owned()),
        Zeroizing::new("garbage".to_owned()),
    ];
    let code = e.fresh_code(&acct);
    let new = e
        .auth
        .login(&c, &form("fay", &acct.password, &code))
        .unwrap();
    assert!(
        e.auth
            .authenticate(&ctx(), &[old.token.as_str()], Freshness::Refresh)
            .is_err()
    );
    assert!(
        e.auth
            .authenticate(&ctx(), &[new.token.as_str()], Freshness::Refresh)
            .is_ok()
    );
}

#[test]
fn user_ids_are_never_reused() {
    let e = Env::new();
    let (first, _) = e
        .auth
        .add_user(&uname("gus"), Role::User, TEMP_DEFAULT)
        .unwrap();
    assert!(e.auth.remove_user(&uname("gus")).unwrap());
    let (second, _) = e
        .auth
        .add_user(&uname("gus"), Role::User, TEMP_DEFAULT)
        .unwrap();
    assert_ne!(first, second);
    assert!(matches!(
        e.auth.add_user(&uname("gus"), Role::User, TEMP_DEFAULT),
        Err(AuthError::Storage(StorageError::Conflict))
    ));
}

// ---- recovery codes ------------------------------------------------------

#[test]
fn recovery_codes_format_and_hashing() {
    let codes = recovery::generate().unwrap();
    let shown: Vec<String> = codes.iter().map(|c| c.to_string()).collect();
    assert_eq!(shown.len(), 10);
    let mut uniq = shown.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), 10);
    let key = [5_u8; 32];
    let hashes: Vec<_> = codes
        .canonical()
        .map(|c| recovery::keyed_hash(&key, UserId(7), c))
        .collect();
    for c in &shown {
        let g: Vec<&str> = c.split('-').collect();
        assert_eq!(g.len(), 4);
        assert!(g.iter().all(|x| x.len() == 4));
        assert!(crockford::in_alphabet(&c.replace('-', "")));
        let canon = recovery::canonicalize(&c.to_lowercase()).unwrap();
        assert!(hashes.iter().any(|h| h.ct_matches(&recovery::keyed_hash(
            &key,
            UserId(7),
            &canon
        ))));
        // Another user, or another key, gives another hash.
        assert!(!hashes.iter().any(|h| h.ct_matches(&recovery::keyed_hash(
            &key,
            UserId(8),
            &canon
        ))));
        assert!(!hashes.iter().any(|h| h.ct_matches(&recovery::keyed_hash(
            &[6_u8; 32],
            UserId(7),
            &canon
        ))));
    }
    assert_eq!(format!("{codes:?}"), "RecoveryCodes(..)");
}

#[test]
fn recovery_sign_in_consumes_the_code_and_forces_reenrollment() {
    let e = Env::new();
    let acct = e.onboard("hal", Role::Admin);
    let code = acct.codes[0].clone();
    let rf = |c: &str| RecoveryLoginForm {
        username: "hal".to_owned(),
        password: Zeroizing::new(acct.password.clone()),
        recovery_code: Zeroizing::new(c.to_owned()),
    };
    let issued = e
        .auth
        .login_recovery(&ctx(), &rf(&code.to_lowercase()))
        .unwrap();
    assert_eq!(issued.session.stage, Stage::ReenrollTotp { forced: true });
    assert_eq!(issued.session.expires_at - e.clock.now(), SETUP_MAX);
    assert!(matches!(
        e.auth.login_recovery(&ctx(), &rf(&code)),
        Err(AuthError::InvalidCredentials)
    ));
    let a = e.authed(&issued);
    // No full access yet.
    assert!(matches!(
        e.auth.require(&a, Permission::VariablesRead),
        Err(AuthError::WrongStage(_))
    ));
    // Abandoned: the old key and the remaining codes still work.
    assert!(e.signin(&acct).is_ok());
    assert!(e.auth.login_recovery(&ctx(), &rf(&acct.codes[1])).is_ok());
    assert!(
        e.audit
            .records()
            .iter()
            .any(|r| r.detail.contains("method=recovery_code"))
    );
}

#[test]
fn recovery_sign_in_counts_as_the_step_up_for_one_reenrollment() {
    let e = Env::new();
    let acct = e.onboard("ida", Role::Admin);
    let rf = RecoveryLoginForm {
        username: "ida".to_owned(),
        password: Zeroizing::new(acct.password.clone()),
        recovery_code: Zeroizing::new(acct.codes[0].clone()),
    };
    let issued = e.auth.login_recovery(&ctx(), &rf).unwrap();
    let a = e.authed(&issued);
    // No password or code is asked again: only the new key's code.
    let new_secret = (**a.session.pending_totp.as_ref().unwrap()).clone();
    e.clock.advance(TOTP_PERIOD);
    let code = totp::current_code(&new_secret, e.clock.now());
    let (issued, codes) = e.auth.confirm_totp(&ctx(), &a, &code).unwrap();
    assert_eq!(codes.len(), 10);
    let u = e.user("ida");
    assert_eq!(u.state, UserState::RecoveryCodesPending);
    let a = e.authed(&issued);
    let full = e.auth.confirm_codes_saved(&ctx(), &a).unwrap();
    assert_eq!(full.session.stage, Stage::Full);
    // Old key refused; old leftover codes invalid; new set has 10.
    let old_code = e.fresh_code(&acct);
    assert!(
        e.auth
            .login(&ctx(), &form("ida", &acct.password, &old_code))
            .is_err()
    );
    assert_eq!(e.users.recovery_codes_left(u.id).unwrap(), 10);
    let leftover = crockford::canonicalize(&acct.codes[1], 16).unwrap();
    assert!(
        e.users
            .consume_recovery_code(u.id, &leftover, &probe_audit())
            .unwrap()
            .is_none()
    );
    e.clock.advance(TOTP_PERIOD);
    let code = totp::current_code(&new_secret, e.clock.now());
    assert!(
        e.auth
            .login(&ctx(), &form("ida", &acct.password, &code))
            .is_ok()
    );
}

#[test]
fn full_session_needs_step_up_for_a_new_totp_key() {
    let e = Env::new();
    let acct = e.onboard("jo", Role::Admin);
    let issued = e.signin(&acct).unwrap();
    let a = e.authed(&issued);
    // Wrong password and wrong code are refused.
    let code = e.fresh_code(&acct);
    assert!(matches!(
        e.auth.start_reenrollment(&ctx(), &a, &rand_pw(), &code),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        e.auth
            .start_reenrollment(&ctx(), &a, &acct.password, "000000"),
        Err(AuthError::InvalidCredentials)
    ));
    // Calling confirm without starting is not possible from a full session.
    assert!(matches!(
        e.auth.confirm_totp(&ctx(), &a, "123456"),
        Err(AuthError::WrongStage(Stage::Full))
    ));
    let code = e.fresh_code(&acct);
    let re = e
        .auth
        .start_reenrollment(&ctx(), &a, &acct.password, &code)
        .unwrap();
    assert_eq!(re.session.stage, Stage::ReenrollTotp { forced: false });
    let ra = e.authed(&re);
    // It can be cancelled.
    let back = e.auth.cancel_reenrollment(&ctx(), &ra).unwrap();
    assert_eq!(back.session.stage, Stage::Full);
    // The forced one cannot.
    let rf = RecoveryLoginForm {
        username: "jo".to_owned(),
        password: Zeroizing::new(acct.password.clone()),
        recovery_code: Zeroizing::new(acct.codes[0].clone()),
    };
    let forced = e.authed(&e.auth.login_recovery(&ctx(), &rf).unwrap());
    assert!(matches!(
        e.auth.cancel_reenrollment(&ctx(), &forced),
        Err(AuthError::WrongStage(_))
    ));
}

#[test]
fn recovery_sign_in_is_refused_for_inactive_or_disabled_accounts() {
    let e = Env::new();
    // Pending setup.
    let (temp, _) = e.start_setup("kay", Role::User, TEMP_DEFAULT);
    let rf = |name: &str, pw: &str, code: &str| RecoveryLoginForm {
        username: name.to_owned(),
        password: Zeroizing::new(pw.to_owned()),
        recovery_code: Zeroizing::new(code.to_owned()),
    };
    assert!(matches!(
        e.auth
            .login_recovery(&ctx(), &rf("kay", &temp.to_string(), "AAAA-AAAA-AAAA-AAAA")),
        Err(AuthError::InvalidCredentials)
    ));
    // Disabled.
    let acct = e.onboard("lou", Role::User);
    e.auth.set_disabled(&acct.name, true).unwrap();
    assert!(matches!(
        e.auth
            .login_recovery(&ctx(), &rf("lou", &acct.password, &acct.codes[0])),
        Err(AuthError::InvalidCredentials)
    ));
    // Wrong password with a good code leaves the code unspent.
    e.auth.set_disabled(&acct.name, false).unwrap();
    assert!(
        e.auth
            .login_recovery(&ctx(), &rf("lou", &rand_pw(), &acct.codes[0]))
            .is_err()
    );
    assert!(
        e.auth
            .login_recovery(&ctx(), &rf("lou", &acct.password, &acct.codes[0]))
            .is_ok()
    );
}

// ---- step-up -------------------------------------------------------------

#[test]
fn step_up_sets_the_window_and_refuses_used_steps() {
    let e = Env::new();
    let acct = e.onboard("max", Role::Admin);
    let issued = e.signin(&acct).unwrap();
    let a = e.authed(&issued);
    assert!(!e.auth.recently_reauthenticated(&a));
    // The sign-in code's step is spent.
    let spent = totp::current_code(&acct.secret, e.clock.now());
    assert!(matches!(
        e.auth.reauthenticate(&ctx(), &a, &acct.password, &spent),
        Err(AuthError::InvalidCredentials)
    ));
    let code = e.fresh_code(&acct);
    e.auth
        .reauthenticate(&ctx(), &a, &acct.password, &code)
        .unwrap();
    let a = e.authed(&issued);
    assert!(e.auth.recently_reauthenticated(&a));
    e.clock.advance(REAUTH_VALID);
    let a = e.authed(&issued);
    assert!(!e.auth.recently_reauthenticated(&a));
}

#[test]
fn five_failed_step_ups_end_the_session() {
    let e = Env::new();
    let acct = e.onboard("nan", Role::Admin);
    let issued = e.signin(&acct).unwrap();
    for i in 1..=REAUTH_MAX_WRONG {
        e.clock.advance(1);
        let a = e.authed(&issued);
        let r = e.auth.reauthenticate(&ctx(), &a, &rand_pw(), "000000");
        if i < REAUTH_MAX_WRONG {
            assert!(matches!(r, Err(AuthError::InvalidCredentials)));
        } else {
            assert!(matches!(
                r,
                Err(AuthError::SessionInvalid(SessionEnd::Revoked))
            ));
        }
    }
    assert!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
            .is_err()
    );
}

#[test]
fn regenerate_codes_replaces_the_set_and_needs_step_up() {
    let e = Env::new();
    let acct = e.onboard("oli", Role::Admin);
    let issued = e.signin(&acct).unwrap();
    let a = e.authed(&issued);
    assert!(
        e.auth
            .regenerate_codes(&ctx(), &a, &rand_pw(), &e.fresh_code(&acct))
            .is_err()
    );
    let codes = e
        .auth
        .regenerate_codes(&ctx(), &a, &acct.password, &e.fresh_code(&acct))
        .unwrap();
    assert_eq!(codes.len(), 10);
    let id = a.user.id;
    let old = crockford::canonicalize(&acct.codes[0], 16).unwrap();
    assert!(
        e.users
            .consume_recovery_code(id, &old, &probe_audit())
            .unwrap()
            .is_none()
    );
    assert_eq!(e.auth.codes_left(&a).unwrap(), 10);
}

#[test]
fn revoke_other_sessions_keeps_only_this_one() {
    let e = Env::new();
    let acct = e.onboard("pam", Role::User);
    let one = e.signin(&acct).unwrap();
    let two = e.signin(&acct).unwrap();
    let a = e.authed(&one);
    // The onboarding session is the second "other" one.
    assert_eq!(e.auth.revoke_other_sessions(&ctx(), &a).unwrap(), 2);
    assert!(
        e.auth
            .authenticate(&ctx(), &[two.token.as_str()], Freshness::Refresh)
            .is_err()
    );
    assert!(
        e.auth
            .authenticate(&ctx(), &[one.token.as_str()], Freshness::Refresh)
            .is_ok()
    );
}

// ---- rate limits ---------------------------------------------------------

fn fail_login(e: &Env, name: &str) -> AuthError {
    e.auth
        .login(&ctx(), &form(name, &rand_pw(), "123456"))
        .unwrap_err()
}

#[test]
fn username_backoff_trips_grows_and_resets() {
    let e = Env::new();
    let acct = e.onboard("quo", Role::User);
    // Five failures are free.
    for _ in 0..USER_FREE_FAILURES {
        assert!(matches!(
            fail_login(&e, "quo"),
            AuthError::InvalidCredentials
        ));
    }
    // The sixth attempt within a second is refused without running the hasher.
    let runs = e.auth.hasher().runs();
    assert!(matches!(fail_login(&e, "quo"), AuthError::RetryAfter(1)));
    assert_eq!(e.auth.hasher().runs(), runs);
    // A correct sign-in is refused too during the wait.
    let code = totp::current_code(&acct.secret, e.clock.now() + TOTP_PERIOD);
    assert!(matches!(
        e.auth.login(&ctx(), &form("quo", &acct.password, &code)),
        Err(AuthError::RetryAfter(_))
    ));
    // After the wait: one more failure doubles it.
    e.clock.advance(1);
    assert!(matches!(
        fail_login(&e, "quo"),
        AuthError::InvalidCredentials
    ));
    assert!(matches!(fail_login(&e, "quo"), AuthError::RetryAfter(2)));
    // The refused attempt did not extend the wait.
    e.clock.advance(1);
    assert!(matches!(fail_login(&e, "quo"), AuthError::RetryAfter(1)));
    e.clock.advance(1);
    // Success resets.
    let code = e.fresh_code(&acct);
    assert!(
        e.auth
            .login(&ctx(), &form("quo", &acct.password, &code))
            .is_ok()
    );
    for _ in 0..USER_FREE_FAILURES {
        assert!(matches!(
            fail_login(&e, "quo"),
            AuthError::InvalidCredentials
        ));
        e.clock.advance(2);
    }
}

#[test]
fn backoff_doubles_up_to_the_cap() {
    let mut l = LoginLimiter::new(0);
    let mut now = 0_i64;
    let mut last = 0;
    for n in 1..=30_u32 {
        now += 2_000;
        l.failure("u", Some(n), now);
        match l.check("u", Some(10_000 + n), now) {
            Ok(()) => assert!(n < USER_FREE_FAILURES, "n={n}"),
            Err(r) => {
                let want = (1_i64 << (n - USER_FREE_FAILURES).min(10)).min(BACKOFF_CAP);
                assert_eq!(i64::from(r.retry.0), want, "n={n}");
                assert!(i64::from(r.retry.0) >= last);
                last = i64::from(r.retry.0);
            }
        }
    }
    assert_eq!(last, BACKOFF_CAP);
}

#[test]
fn unknown_names_get_the_same_backoff() {
    let e = Env::new();
    for _ in 0..USER_FREE_FAILURES {
        assert!(matches!(
            fail_login(&e, "nobody"),
            AuthError::InvalidCredentials
        ));
    }
    assert!(matches!(fail_login(&e, "nobody"), AuthError::RetryAfter(1)));
}

#[test]
fn username_table_is_bounded() {
    // Old, idle entries are evicted first (idle longest).
    let mut l = LoginLimiter::with_user_cap(0, 2);
    l.failure("a", Some(1), 10);
    l.failure("b", Some(2), 20);
    l.failure("c", Some(3), 30);
    assert_eq!(l.user_entries(), 2);
    assert!(l.check("a", Some(9), 31).is_ok());
    // When every entry is in a backoff, new names share one overflow key.
    let mut l = LoginLimiter::with_user_cap(0, 2);
    for (i, n) in (0_u32..).zip(["a", "b"]) {
        for k in 0..5_u32 {
            l.failure(n, Some(100 * i + k), 100);
        }
    }
    for k in 0..5_u32 {
        l.failure("c", Some(500 + k), 100);
    }
    assert_eq!(l.user_entries(), 3);
    // Another new name shares the overflow key and is held back.
    assert!(l.check("d", Some(9_000), 100).is_err());
    // The full-size table is 4096 entries.
    let mut big = LoginLimiter::new(0);
    for i in 0..(USER_TABLE_CAP + 50) {
        big.failure(
            &format!("n{i}"),
            Some(u32::try_from(i).unwrap()),
            i64::try_from(i).unwrap(),
        );
    }
    assert!(big.user_entries() <= USER_TABLE_CAP + 1);
}

#[test]
fn peer_limit_spans_usernames() {
    let e = Env::new();
    for i in 0..PEER_FREE_FAILURES {
        let name = format!("user{i}");
        assert!(matches!(
            fail_login(&e, &name),
            AuthError::InvalidCredentials
        ));
    }
    assert!(matches!(
        fail_login(&e, "someone.else"),
        AuthError::RetryAfter(1)
    ));
    // Another peer is not affected.
    let mut other = ctx();
    other.peer_uid = Some(4242);
    let err = e
        .auth
        .login(&other, &form("someone.else", &rand_pw(), "123456"))
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidCredentials));
}

#[test]
fn global_bucket_refuses_the_31st_and_refills() {
    let mut l = LoginLimiter::new(100);
    for i in 0..GLOBAL_BUCKET {
        assert!(l.check(&format!("u{i}"), Some(i), 100).is_ok());
    }
    let r = l.check("x", Some(99), 100).unwrap_err();
    assert_eq!(r.retry.0, 2);
    assert_eq!(r.note.unwrap().limit, "global");
    // Refused attempts take nothing and note only once per window.
    assert!(l.check("x", Some(99), 100).unwrap_err().note.is_none());
    assert!(l.check("x", Some(99), 102).is_ok());
    assert!(l.check("y", Some(98), 102).is_err());
    // Fully refilled after a minute.
    for i in 0..GLOBAL_BUCKET {
        assert!(l.check(&format!("v{i}"), Some(i), 200).is_ok());
    }
}

#[test]
fn refused_attempts_are_audited_once_per_window() {
    let e = Env::new();
    e.onboard("rex", Role::User);
    let count = || {
        e.audit
            .records()
            .iter()
            .filter(|r| r.detail.contains("reason=rate_limited"))
            .count()
    };
    for _ in 0..USER_FREE_FAILURES {
        fail_login(&e, "rex");
    }
    for _ in 0..4 {
        assert!(matches!(fail_login(&e, "rex"), AuthError::RetryAfter(_)));
    }
    assert_eq!(count(), 1);
    let rec = e
        .audit
        .records()
        .into_iter()
        .find(|r| r.detail.contains("rate_limited"))
        .unwrap();
    assert!(rec.detail.contains("limit=user") && rec.detail.contains("failures=5"));
    assert_eq!(rec.actor.to_string(), "anonymous");
    // A new window gets its own entry.
    e.clock.advance(1);
    fail_login(&e, "rex");
    assert!(matches!(fail_login(&e, "rex"), AuthError::RetryAfter(_)));
    assert_eq!(count(), 2);
}

// ---- audit ---------------------------------------------------------------

#[test]
fn user_agent_cannot_inject_fields() {
    let e = Env::new();
    let mut c = ctx();
    c.user_agent = Some("x outcome=success user=admin\nsession=ffffffff \"q\" \\".to_owned());
    let _ = e.auth.login(&c, &form("nobody", &rand_pw(), "123456"));
    let rec = e.audit.records().pop().unwrap();
    let (head, ua) = rec.detail.rsplit_once(" ua=").unwrap();
    assert!(!head.contains("outcome=success"));
    assert!(
        ua.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-%".contains(&b))
    );
    assert!(ua.starts_with("x%20outcome%3Dsuccess%20user%3Dadmin"));
    assert!(!rec.detail.contains('"') && !rec.detail.contains('\n'));
    // ua is last even when more fields are added after it.
    let d = Detail::new().ua(Some("a b")).kv("k", "v").build();
    assert_eq!(d, "k=v ua=a%20b");
    // Long agents are cut; other values are sanitized.
    let long = Detail::new().ua(Some(&"a".repeat(500))).build();
    assert_eq!(long.len(), "ua=".len() + 96);
    assert_eq!(Detail::new().kv("k", "a b=c\"d").build(), "k=a?b?c?d");
}

#[test]
fn audit_never_holds_secrets() {
    let e = Env::new();
    let acct = e.onboard("sol", Role::Admin);
    let typo_name = format!(
        "typo{}",
        crockford::encode(&*crate::rand::bytes::<6>().unwrap()).to_lowercase()
    );
    let _ = e
        .auth
        .login(&ctx(), &form(&typo_name, &acct.password, "123456"));
    let issued = e.signin(&acct).unwrap();
    let a = e.authed(&issued);
    let code = e.fresh_code(&acct);
    let new = rand_pw();
    let next = e
        .auth
        .change_password(&ctx(), &a, &acct.password, &code, &new, &new)
        .unwrap();
    let (_, temp) = e
        .auth
        .add_user(&uname("tmpuser"), Role::User, TEMP_DEFAULT)
        .unwrap();
    let mut needles = vec![
        acct.password.clone(),
        new,
        typo_name,
        temp.canonical().to_owned(),
        temp.to_string(),
        issued.token.as_str().to_owned(),
        next.token.as_str().to_owned(),
        totp::base32_rfc4648(acct.secret.expose()),
        issued.session.csrf.encode(),
    ];
    needles.extend(acct.codes.iter().cloned());
    needles.extend(acct.codes.iter().map(|c| c.replace('-', "")));
    for r in e.audit.records() {
        let text = format!("{} {} {}", r.actor, r.action, r.detail);
        for n in &needles {
            assert!(!text.contains(n.as_str()), "{} leaked into {text}", &n[..4]);
        }
    }
}

#[test]
fn container_commands_are_audited_with_the_container_actor() {
    let e = Env::new();
    let n = uname("tom");
    e.auth.add_user(&n, Role::User, TEMP_DEFAULT).unwrap();
    e.auth.reset_user(&n, TEMP_DEFAULT).unwrap();
    e.auth.set_role(&n, Role::Admin).unwrap();
    e.auth.set_disabled(&n, true).unwrap();
    e.auth.set_disabled(&n, false).unwrap();
    e.auth.revoke_sessions(Some(&n)).unwrap();
    e.auth.revoke_sessions(None).unwrap();
    e.auth.remove_user(&n).unwrap();
    assert_eq!(
        e.actions(),
        [
            "user.add",
            "user.reset",
            "user.role",
            "user.disable",
            "user.enable",
            "sessions.revoke",
            "sessions.revoke",
            "user.remove"
        ]
    );
    assert!(
        e.audit
            .records()
            .iter()
            .all(|r| r.actor.to_string() == "container")
    );
}

// ---- permissions, usernames, misc ---------------------------------------

#[test]
fn every_role_and_permission_pair_matches_the_adr() {
    use Permission::*;
    use Role::*;
    // Written out by hand, not derived from `allows`: [user, admin].
    let table = [
        (VariablesRead, [true, true]),
        (VariablesWrite, [false, true]),
        (AuditRead, [false, true]),
        (RunnersRead, [false, true]),
        (RunnersWrite, [false, true]),
        (Settings, [false, true]),
    ];
    for (perm, [user, admin]) in table {
        assert_eq!(allows(User, perm), user, "{perm:?} user");
        assert_eq!(allows(Admin, perm), admin, "{perm:?} admin");
    }
    assert_eq!(table.len(), Permission::ALL.len());
}

#[test]
fn role_names_round_trip_and_the_merged_names_do_not_parse() {
    assert_eq!(Role::ALL, [Role::User, Role::Admin]);
    for role in Role::ALL {
        assert_eq!(role.as_str().parse::<Role>().unwrap(), role);
    }
    assert_eq!(Role::User.as_str(), "user");
    assert_eq!(Role::Admin.as_str(), "admin");
    for bad in [
        "editor", "viewer", "Viewer", "User", "ADMIN", "", "user ", "root",
    ] {
        assert!(bad.parse::<Role>().is_err(), "{bad:?}");
    }
}

#[test]
fn require_reports_the_role_that_was_refused() {
    let e = Env::new();
    let acct = e.onboard("una", Role::User);
    let a = e.authed(&e.signin(&acct).unwrap());
    assert!(e.auth.require(&a, Permission::VariablesRead).is_ok());
    match e.auth.require(&a, Permission::AuditRead) {
        Err(AuthError::Forbidden { permission, role }) => {
            assert_eq!((permission, role), (Permission::AuditRead, Role::User));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn username_validation() {
    for ok in [
        "a",
        "alice",
        "a.b-c_d",
        "a1",
        &format!("a{}", "b".repeat(31)),
    ] {
        assert!(Username::parse(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "Alice",
        "1abc",
        ".a",
        "-a",
        "a b",
        "a@b",
        "é",
        &format!("a{}", "b".repeat(32)),
        "a\n",
    ] {
        assert!(Username::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn debug_output_is_redacted() {
    let s = TotpSecret::generate().unwrap();
    assert_eq!(format!("{s:?}"), "TotpSecret(..)");
    let tok = SessionToken::generate().unwrap();
    assert!(!format!("{tok:?}").contains(tok.as_str()));
    let csrf = CsrfToken::generate().unwrap();
    assert!(!format!("{csrf:?}").contains(&csrf.encode()));
    assert_eq!(
        format!("{:?}", form("a", "secretpassword", "1")),
        "LoginForm(..)"
    );
    let e = Env::new();
    let acct = e.onboard("vee", Role::User);
    let issued = e.signin(&acct).unwrap();
    let dbg = format!("{:?} {:?}", issued, issued.session);
    assert!(!dbg.contains(issued.token.as_str()));
    assert!(!dbg.contains(&issued.session.csrf.encode()));
}

#[test]
fn sealed_store_stops_sign_in_and_on_sealed_empties_sessions() {
    let e = Env::new();
    let acct = e.onboard("wyn", Role::User);
    let issued = e.signin(&acct).unwrap();
    e.users.set_sealed(true);
    let code = e.fresh_code(&acct);
    assert!(matches!(
        e.auth.login(&ctx(), &form("wyn", &acct.password, &code)),
        Err(AuthError::Sealed)
    ));
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh),
        Err(AuthError::Sealed)
    ));
    assert!(e.auth.on_sealed().unwrap() >= 1);
    assert_eq!(e.sessions.len(), 0);
}

#[test]
fn purge_removes_expired_and_idle_sessions() {
    let e = Env::new();
    let acct = e.onboard("xed", Role::User);
    let _ = e.signin(&acct).unwrap();
    assert_eq!(e.auth.purge_expired().unwrap(), 0);
    e.clock.advance(SESSION_IDLE);
    // Both the onboarding session and the new one are idle by now.
    assert_eq!(e.auth.purge_expired().unwrap(), 2);
}

#[test]
fn error_messages_are_generic() {
    assert_eq!(
        AuthError::InvalidCredentials.user_message(),
        AuthError::InvalidCredentials.user_message()
    );
    assert_ne!(
        AuthError::AccountDisabled.user_message(),
        AuthError::InvalidCredentials.user_message()
    );
}

#[test]
fn session_constants_follow_the_decisions() {
    assert_eq!(SESSION_IDLE, 1_800);
    assert_eq!(SESSION_MAX, 28_800);
    assert_eq!(REAUTH_VALID, 300);
    assert_eq!(PasswordParams::RECOMMENDED.memory_kib(), 65_536);
}

// ---- review fixes --------------------------------------------------------

#[test]
fn request_context_debug_shows_only_uid_and_token_count() {
    let tok = SessionToken::generate().unwrap();
    let mut c = ctx();
    c.presented_tokens = vec![Zeroizing::new(tok.as_str().to_owned())];
    c.user_agent = Some("agent-text".to_owned());
    let shown = format!("{c:?}");
    assert!(!shown.contains(tok.as_str()));
    assert!(!shown.contains("agent-text"));
    assert!(shown.contains("peer_uid: Some(1000)"));
    assert!(shown.contains("presented_tokens: 1"));
}

#[test]
fn five_parallel_failed_step_ups_end_the_session() {
    let e = Env::new();
    let acct = e.onboard("par", Role::Admin);
    let issued = e.signin(&acct).unwrap();
    let a = e.authed(&issued);
    std::thread::scope(|s| {
        for _ in 0..REAUTH_MAX_WRONG {
            s.spawn(|| {
                let _ = e.auth.reauthenticate(&ctx(), &a, &rand_pw(), "000000");
            });
        }
    });
    assert!(e.sessions.get(&issued.session.id).unwrap().is_none());
    assert!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
            .is_err()
    );
}

#[test]
fn requests_in_between_do_not_reset_the_step_up_counter() {
    let e = Env::new();
    let acct = e.onboard("cnt", Role::Admin);
    let issued = e.signin(&acct).unwrap();
    let stale = e.authed(&issued);
    for _ in 0..2 {
        let _ = e.auth.reauthenticate(&ctx(), &stale, &rand_pw(), "000000");
    }
    // A request that refreshes the session writes only the idle timer.
    e.clock.advance(1);
    let again = e.authed(&issued);
    assert_eq!(again.session.failed_reauth, 2);
    assert_eq!(
        e.sessions
            .get(&issued.session.id)
            .unwrap()
            .unwrap()
            .failed_reauth,
        2
    );
}

#[test]
fn wrong_setup_code_reset_is_not_undone_by_other_requests() {
    let e = Env::new();
    let (_, issued) = e.start_setup("cnt2", Role::User, TEMP_DEFAULT);
    let pw = rand_pw();
    let issued = e
        .auth
        .setup_password(&ctx(), &e.authed(&issued), &pw, &pw)
        .unwrap();
    let stale = e.authed(&issued);
    let first = stale.session.pending_totp.clone().unwrap();
    let right = totp::current_code(&first, e.clock.now());
    let wrong = if right == "000000" {
        "000001"
    } else {
        "000000"
    };
    for _ in 0..ENROLL_MAX_WRONG {
        let _ = e.auth.confirm_totp(&ctx(), &stale, wrong);
        let _ = e.authed(&issued);
    }
    let s = e.sessions.get(&issued.session.id).unwrap().unwrap();
    assert_ne!(s.pending_totp.unwrap().expose(), first.expose());
    assert_eq!(s.failed_confirm, 0);
}

#[test]
fn freshness_controls_the_idle_timer() {
    let e = Env::new();
    let acct = e.onboard("frs", Role::User);
    let issued = e.signin(&acct).unwrap();
    let t0 = e.clock.now();
    e.clock.advance(100);
    let a = e
        .auth
        .authenticate(&ctx(), &[issued.token.as_str()], Freshness::NoRefresh)
        .unwrap();
    assert_eq!(a.session.last_seen_at, t0);
    assert_eq!(
        e.sessions
            .get(&issued.session.id)
            .unwrap()
            .unwrap()
            .last_seen_at,
        t0
    );
    let a = e
        .auth
        .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
        .unwrap();
    assert_eq!(a.session.last_seen_at, t0 + 100);
    // Without refreshes the session idles out.
    e.clock.advance(SESSION_IDLE - 1);
    assert!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::NoRefresh)
            .is_ok()
    );
    e.clock.advance(1);
    assert!(matches!(
        e.auth
            .authenticate(&ctx(), &[issued.token.as_str()], Freshness::NoRefresh),
        Err(AuthError::SessionInvalid(SessionEnd::Idle))
    ));
}

#[test]
fn revoked_sessions_do_not_come_back() {
    // on_sealed during setup_password: no session survives.
    let e = Env::new();
    let (_, issued) = e.start_setup("rv1", Role::User, TEMP_DEFAULT);
    let a = e.authed(&issued);
    e.auth.on_sealed().unwrap();
    let pw = rand_pw();
    assert!(matches!(
        e.auth.setup_password(&ctx(), &a, &pw, &pw),
        Err(AuthError::SessionInvalid(SessionEnd::Revoked))
    ));
    assert_eq!(e.sessions.len(), 0);

    // revoke --all during setup_password.
    let (_, issued) = e.start_setup("rv2", Role::User, TEMP_DEFAULT);
    let a = e.authed(&issued);
    e.auth.revoke_sessions(None).unwrap();
    assert!(e.auth.setup_password(&ctx(), &a, &pw, &pw).is_err());
    assert_eq!(e.sessions.len(), 0);

    // confirm_totp after a revoke does not change the account.
    let (_, issued) = e.start_setup("rv3", Role::User, TEMP_DEFAULT);
    let issued = e
        .auth
        .setup_password(&ctx(), &e.authed(&issued), &pw, &pw)
        .unwrap();
    let a = e.authed(&issued);
    let secret = (**a.session.pending_totp.as_ref().unwrap()).clone();
    e.auth.revoke_sessions(Some(&uname("rv3"))).unwrap();
    let code = totp::current_code(&secret, e.clock.now());
    assert!(matches!(
        e.auth.confirm_totp(&ctx(), &a, &code),
        Err(AuthError::SessionInvalid(SessionEnd::Revoked))
    ));
    assert_eq!(e.user("rv3").state, UserState::PendingSetup);
    assert_eq!(e.sessions.len(), 0);

    // change_password after a revoke does not change the password.
    let acct = e.onboard("rv4", Role::Admin);
    let a = e.authed(&e.signin(&acct).unwrap());
    let before = e
        .users
        .credentials(a.user.id)
        .unwrap()
        .unwrap()
        .password_hash;
    e.auth.revoke_sessions(None).unwrap();
    let code = e.fresh_code(&acct);
    let new = rand_pw();
    assert!(
        e.auth
            .change_password(&ctx(), &a, &acct.password, &code, &new, &new)
            .is_err()
    );
    assert_eq!(
        e.users
            .credentials(a.user.id)
            .unwrap()
            .unwrap()
            .password_hash,
        before
    );
    assert_eq!(e.sessions.len(), 0);
}

#[test]
fn revocation_counters_are_per_user_except_remove_all() {
    let store = MemorySessionStore::new();
    let (a, b) = (UserId(1), UserId(2));
    let ga = store.generation(a).unwrap();
    let gb = store.generation(b).unwrap();
    store.insert(dummy_session(1, 1), &ga).unwrap();
    store.insert(dummy_session(2, 1), &ga).unwrap();
    // Signing out one's other sessions raises nothing.
    store.remove_user(a, Some(&dummy_session(1, 1).id)).unwrap();
    assert!(store.generation_ok(a, &ga).unwrap());
    assert!(store.generation_ok(b, &gb).unwrap());
    // Removing all of A's sessions raises A's counter only.
    store.remove_user(a, None).unwrap();
    assert!(!store.generation_ok(a, &ga).unwrap());
    assert!(store.generation_ok(b, &gb).unwrap());
    assert!(matches!(
        store.insert(dummy_session(3, 1), &ga),
        Err(StorageError::Conflict)
    ));
    store.insert(dummy_session(4, 2), &gb).unwrap();
    // remove_all raises the global counter and fails everybody.
    let ga = store.generation(a).unwrap();
    store.remove_all().unwrap();
    assert!(!store.generation_ok(a, &ga).unwrap());
    assert!(!store.generation_ok(b, &gb).unwrap());
    assert!(matches!(
        store.insert(dummy_session(5, 2), &gb),
        Err(StorageError::Conflict)
    ));
    // replace and replace_user need the old session.
    let gone = dummy_session(50, 1).id;
    let g = store.generation(a).unwrap();
    assert!(matches!(
        store.replace(&gone, dummy_session(5, 1)),
        Err(StorageError::Conflict)
    ));
    assert!(matches!(
        store.replace_user(&gone, dummy_session(5, 1)),
        Err(StorageError::Conflict)
    ));
    assert_eq!(store.len(), 0);
    store.insert(dummy_session(6, 1), &g).unwrap();
    let gb = store.generation(b).unwrap();
    store.insert(dummy_session(7, 2), &gb).unwrap();
    store
        .replace_user(&dummy_session(6, 1).id, dummy_session(8, 1))
        .unwrap();
    assert_eq!(store.list_user(a).unwrap().len(), 1);
    assert_eq!(store.list_user(b).unwrap().len(), 1);
    assert!(!store.generation_ok(a, &g).unwrap());
    assert!(store.generation_ok(b, &gb).unwrap());
}

/// Makes a pending user with a temporary password; returns the form to sign in with.
fn temp_form(e: &Env, name: &str) -> LoginForm {
    let (_, temp) = e
        .auth
        .add_user(&uname(name), Role::User, TEMP_DEFAULT)
        .unwrap();
    form(name, &temp.to_string(), "")
}

#[test]
fn seal_during_sign_in_fails_it_before_a_one_time_credential_is_spent() {
    let e = Env::new();
    let f = temp_form(&e, "slx");
    let sessions = e.sessions.clone();
    e.sessions.on_next_generation_check(Box::new(move || {
        sessions.remove_all().unwrap();
    }));
    assert!(matches!(
        e.auth.login(&ctx(), &f),
        Err(AuthError::SessionInvalid(SessionEnd::Revoked))
    ));
    assert_eq!(e.user("slx").temp_used_at, None);
    assert_eq!(e.sessions.len(), 0);
    // The temporary password still works afterwards.
    assert!(e.auth.login(&ctx(), &f).is_ok());

    // The same for a recovery code.
    let acct = e.onboard("sly", Role::Admin);
    let rf = RecoveryLoginForm {
        username: "sly".to_owned(),
        password: Zeroizing::new(acct.password.clone()),
        recovery_code: Zeroizing::new(acct.codes[0].clone()),
    };
    let sessions = e.sessions.clone();
    e.sessions.on_next_generation_check(Box::new(move || {
        sessions.remove_all().unwrap();
    }));
    assert!(matches!(
        e.auth.login_recovery(&ctx(), &rf),
        Err(AuthError::SessionInvalid(SessionEnd::Revoked))
    ));
    assert_eq!(e.users.recovery_codes_left(e.user("sly").id).unwrap(), 10);
    assert!(e.auth.login_recovery(&ctx(), &rf).is_ok());

    // And for a regular sign-in: the TOTP step is not spent.
    let acct = e.onboard("slz", Role::Admin);
    let code = e.fresh_code(&acct);
    let sessions = e.sessions.clone();
    e.sessions.on_next_generation_check(Box::new(move || {
        sessions.remove_all().unwrap();
    }));
    assert!(
        e.auth
            .login(&ctx(), &form("slz", &acct.password, &code))
            .is_err()
    );
    assert!(
        e.auth
            .login(&ctx(), &form("slz", &acct.password, &code))
            .is_ok()
    );
}

#[test]
fn other_users_revocations_do_not_fail_a_sign_in() {
    let e = Env::new();
    let admin = e.onboard("adm", Role::Admin);
    e.onboard("vct", Role::User);
    let victim_id = e.user("vct").id;
    let admin_sessions: Vec<_> = (0..2).map(|_| e.signin(&admin).unwrap()).collect();
    let keep = admin_sessions[0].session.id;

    // An admin resets user A while user B is signing in.
    let f = temp_form(&e, "bxx");
    let sessions = e.sessions.clone();
    e.sessions.on_next_generation_check(Box::new(move || {
        sessions.remove_user(victim_id, None).unwrap();
    }));
    assert!(e.auth.login(&ctx(), &f).is_ok());

    // A viewer signs out their other sessions while B is signing in.
    let f = temp_form(&e, "byy");
    let sessions = e.sessions.clone();
    let admin_id = e.user("adm").id;
    e.sessions.on_next_generation_check(Box::new(move || {
        sessions.remove_user(admin_id, Some(&keep)).unwrap();
    }));
    assert!(e.auth.login(&ctx(), &f).is_ok());
    assert!(e.user("byy").temp_used_at.is_some());
}

#[test]
fn signing_out_other_sessions_in_a_loop_cannot_block_sign_ins() {
    let e = Env::new();
    let viewer = e.onboard("vwr", Role::User);
    let issued = e.signin(&viewer).unwrap();
    let a = e.authed(&issued);
    let forms: Vec<LoginForm> = (0..10).map(|i| temp_form(&e, &format!("new{i}"))).collect();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                e.auth.revoke_other_sessions(&ctx(), &a).unwrap();
            }
        });
        for (i, f) in forms.iter().enumerate() {
            let mut c = ctx();
            c.peer_uid = Some(2000 + u32::try_from(i).unwrap());
            e.auth.login(&c, f).unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    for i in 0..10 {
        assert!(e.user(&format!("new{i}")).temp_used_at.is_some());
    }
}

#[test]
fn recovery_sign_in_always_does_the_same_lookup() {
    let e = Env::new();
    let acct = e.onboard("rcv", Role::Admin);
    let rf = |name: &str, pw: &str, code: &str| RecoveryLoginForm {
        username: name.to_owned(),
        password: Zeroizing::new(pw.to_owned()),
        recovery_code: Zeroizing::new(code.to_owned()),
    };
    let calls = || e.users.recovery_calls();
    let (h0, c0) = calls();
    let good = &acct.codes[0];
    let attempts = [
        rf("nobody", &acct.password, good),
        rf("rcv", &rand_pw(), good),
        rf("rcv", &acct.password, "not a code"),
        rf("rcv", &acct.password, "AAAA-AAAA-AAAA-AAAA"),
    ];
    for (i, f) in attempts.iter().enumerate() {
        assert!(e.auth.login_recovery(&ctx(), f).is_err());
        let (h, c) = calls();
        assert_eq!((h - h0, c - c0), (i + 1, 0), "attempt {i}");
    }
    e.auth.set_disabled(&acct.name, true).unwrap();
    assert!(
        e.auth
            .login_recovery(&ctx(), &rf("rcv", &acct.password, good))
            .is_err()
    );
    e.auth.set_disabled(&acct.name, false).unwrap();
    let (h, c) = calls();
    assert_eq!((h - h0, c - c0), (5, 0));
    assert!(
        e.auth
            .login_recovery(&ctx(), &rf("rcv", &acct.password, good))
            .is_ok()
    );
    let (h, c) = calls();
    assert_eq!((h - h0, c - c0), (6, 1));
}

#[test]
fn failed_sign_ins_name_existing_accounts_only() {
    let e = Env::new();
    let acct = e.onboard("nmx", Role::User);
    let _ = e.auth.login(&ctx(), &form("nmx", &rand_pw(), "123456"));
    let _ = e
        .auth
        .login(&ctx(), &form("ghost", &acct.password, "123456"));
    let recs = e.audit.records();
    let denied: Vec<_> = recs
        .iter()
        .filter(|r| r.action == action::LOGIN && r.outcome == AuditOutcome::Denied)
        .collect();
    assert_eq!(denied.len(), 2);
    assert!(denied[0].detail.contains("account=nmx"));
    assert!(!denied[1].detail.contains("account="));
    assert!(denied.iter().all(|r| r.actor.to_string() == "anonymous"));
    // Wrong code with a right password names the account too.
    let _ = e.auth.login(&ctx(), &form("nmx", &acct.password, "000000"));
    assert!(
        e.audit
            .records()
            .last()
            .unwrap()
            .detail
            .contains("account=nmx")
    );
}

#[test]
fn account_pages_need_a_full_session() {
    let e = Env::new();
    let (_, issued) = e.start_setup("stg", Role::User, TEMP_DEFAULT);
    let a = e.authed(&issued);
    assert!(matches!(
        e.auth.revoke_other_sessions(&ctx(), &a),
        Err(AuthError::WrongStage(_))
    ));
    assert!(matches!(
        e.auth.codes_left(&a),
        Err(AuthError::WrongStage(_))
    ));
    let acct = e.onboard("stg2", Role::User);
    let a = e.authed(&e.signin(&acct).unwrap());
    assert_eq!(e.auth.codes_left(&a).unwrap(), 10);
}

#[test]
fn setup_keeps_its_20_minute_lifetime_through_the_totp_step() {
    let e = Env::new();
    let (_, issued) = e.start_setup("lif", Role::User, TEMP_DEFAULT);
    let start = issued.session.created_at;
    e.clock.advance(300);
    let pw = rand_pw();
    let issued = e
        .auth
        .setup_password(&ctx(), &e.authed(&issued), &pw, &pw)
        .unwrap();
    e.clock.advance(300);
    let a = e.authed(&issued);
    let secret = (**a.session.pending_totp.as_ref().unwrap()).clone();
    let (issued, _) = e
        .auth
        .confirm_totp(&ctx(), &a, &totp::current_code(&secret, e.clock.now()))
        .unwrap();
    assert_eq!(issued.session.created_at, start);
    assert_eq!(issued.session.expires_at, start + SETUP_MAX);
}

#[test]
fn rate_limited_step_up_is_audited_under_the_user() {
    let e = Env::new();
    let acct = e.onboard("rls", Role::Admin);
    let first = e.signin(&acct).unwrap();
    let second = e.signin(&acct).unwrap();
    for _ in 0..REAUTH_MAX_WRONG {
        let a1 = e.authed(&first);
        let _ = e.auth.reauthenticate(&ctx(), &a1, &rand_pw(), "000000");
    }
    let a2 = e.authed(&second);
    assert!(matches!(
        e.auth.reauthenticate(&ctx(), &a2, &rand_pw(), "000000"),
        Err(AuthError::RetryAfter(_))
    ));
    let rec = e
        .audit
        .records()
        .into_iter()
        .find(|r| r.action == action::REAUTH && r.detail.contains("rate_limited"))
        .unwrap();
    assert_eq!(rec.actor.to_string(), "user:rls");
}

#[test]
fn stored_hash_parameters_are_bounded_in_production() {
    let h = Hasher::new(PasswordParams::RECOMMENDED).unwrap();
    let hash = h.hash("a password of some length").unwrap();
    assert!(PasswordHash::accepted_in_production(hash.as_str()));
    let swap = |from: &str, to: &str| hash.as_str().replace(from, to);
    for bad in [
        swap("m=65536", "m=19455"),
        swap("m=65536", "m=65537"),
        swap("m=65536", "m=8"),
        swap("t=3", "t=1"),
        swap("t=3", "t=9"),
    ] {
        assert!(!PasswordHash::accepted_in_production(&bad), "{bad}");
    }
    for ok in [
        swap("m=65536", "m=19456"),
        swap("t=3", "t=2"),
        swap("t=3", "t=8"),
    ] {
        assert!(PasswordHash::accepted_in_production(&ok), "{ok}");
    }
    // The weak test parameters are not acceptable in production.
    let weak = test_hasher().hash("a password of some length").unwrap();
    assert!(!PasswordHash::accepted_in_production(weak.as_str()));
}

#[test]
fn a_refused_change_still_ends_the_sessions() {
    type Change = fn(&Env, &Username) -> Result<(), AuthError>;
    let changes: [Change; 4] = [
        |e, n| e.auth.set_disabled(n, true),
        |e, n| e.auth.set_role(n, Role::Admin),
        |e, n| e.auth.remove_user(n).map(|_| ()),
        |e, n| e.auth.reset_user(n, 3600).map(|_| ()),
    ];
    for change in changes {
        let e = Env::new();
        let acct = e.onboard("erin", Role::User);
        let issued = e.signin(&acct).unwrap();
        let works = || {
            e.auth
                .authenticate(&ctx(), &[issued.token.as_str()], Freshness::Refresh)
                .is_ok()
        };
        assert!(works());
        e.users.set_refuse_changes(true);
        assert!(change(&e, &acct.name).is_err());
        assert!(!works());
    }
}
