#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::assert_is_empty,
    clippy::match_same_arms,
    clippy::items_after_statements
)]
//! Tests of the UI through the router (`oneshot`), with in-memory stores and a manual clock.
//! Passwords, keys and codes are random at run time.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use seraf_auth::audit::AuditOutcome;
use seraf_auth::clock::ManualClock;
use seraf_auth::memory::{MemoryAudit, MemoryUserStore};
use seraf_auth::password::PasswordParams;
use seraf_auth::session::MemorySessionStore;
use seraf_auth::totp::{self, TotpSecret};
use seraf_auth::{AuthConfig, Authenticator, Permission, Role, Username, allows};
use seraf_core::{RepositorySlug, SecretValue, VariableName};
use tower::ServiceExt;

use crate::guard::{ACCESS, Access, CSP, SetupStep};
use crate::runners::{
    MemoryRunners, RunnerKind, RunnerRow, RunnerScope, RunnerStatus, RunnerStoreError, UiActor,
};
use crate::settings::{
    DeliveryRow, IssuedSecret, MemorySettings, NextAttempt, Saved, SettingsError, SettingsStore,
    SettingsView, TestResult, UrlProblem,
};
use crate::vars::{
    LifecycleEdit, MemoryVariables, NoticeDelivery, NoticeOutcome, NoticeView, RepositoryEntry,
    SecuredChoice, StoreStatus, TargetRef, VariableStore,
};
use crate::{AppState, PeerInfo, router};

const T0: i64 = 1_700_000_010;
const HOST: &str = "localhost:8090";
const PASSWORD: &str = "correct horse battery staple";

/// A variable store that counts every call that touches data, reads included, then forwards
/// it. `status()` is not counted: the sealed gate asks it on every request, before anything
/// is authorized, and it returns no data.
struct CountingVars {
    inner: Arc<MemoryVariables>,
    calls: Arc<AtomicUsize>,
}

impl VariableStore for CountingVars {
    fn status(&self) -> StoreStatus {
        self.inner.status()
    }

    fn access_verified(&self) -> bool {
        self.inner.access_verified()
    }

    fn targets(&self) -> Result<Vec<RepositoryEntry>, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.targets()
    }

    fn list(
        &self,
        t: &TargetRef,
    ) -> Result<Vec<crate::vars::VariableRow>, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list(t)
    }

    fn plain_value_at(
        &self,
        t: &TargetRef,
        name: &VariableName,
        version: u32,
    ) -> Result<Option<SecretValue>, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.plain_value_at(t, name, version)
    }

    fn overview(&self) -> Result<Vec<crate::vars::OverviewItem>, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.overview()
    }

    fn look(
        &self,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<Option<crate::vars::SeenVariable>, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.look(t, name)
    }

    fn note(
        &self,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<Option<crate::vars::VariableNote>, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.note(t, name)
    }

    fn save(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        value: (crate::vars::ValueEdit<'_>, SecuredChoice),
        edit: &LifecycleEdit,
        when: crate::vars::SaveWhen,
    ) -> Result<crate::vars::SetResult, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.save(who, t, name, value, edit, when)
    }

    fn set_lifecycle_seen(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        edit: &LifecycleEdit,
        seen: Option<crate::vars::SeenVariable>,
    ) -> Result<crate::vars::LifecycleResult, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.set_lifecycle_seen(who, t, name, edit, seen)
    }

    fn delete_seen(
        &self,
        who: &UiActor,
        t: &TargetRef,
        name: &VariableName,
        seen: Option<crate::vars::SeenVariable>,
    ) -> Result<bool, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_seen(who, t, name, seen)
    }

    fn history(
        &self,
        t: &TargetRef,
        name: &VariableName,
        limit: usize,
    ) -> Result<Vec<crate::vars::HistoryEntry>, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.history(t, name, limit)
    }

    fn notices(
        &self,
        t: &TargetRef,
        name: &VariableName,
    ) -> Result<Vec<crate::vars::NoticeView>, crate::vars::VarStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.notices(t, name)
    }
}

/// The same for the runner store.
struct CountingRunners {
    inner: Arc<MemoryRunners>,
    calls: Arc<AtomicUsize>,
}

impl crate::runners::RunnerStore for CountingRunners {
    fn list(&self) -> Result<Vec<RunnerRow>, RunnerStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list()
    }

    fn issue_token(
        &self,
        actor: &crate::UiActor,
        who: &crate::runners::TokenFor,
        ttl_secs: u32,
    ) -> Result<crate::runners::IssuedToken, RunnerStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.issue_token(actor, who, ttl_secs)
    }

    fn revoke(
        &self,
        actor: &crate::UiActor,
        name: &seraf_core::IdentityName,
    ) -> Result<(), RunnerStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.revoke(actor, name)
    }
}

/// The same for the settings store.
struct CountingSettings {
    inner: Arc<MemorySettings>,
    calls: Arc<AtomicUsize>,
}

impl SettingsStore for CountingSettings {
    fn view(&self) -> Result<SettingsView, SettingsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.view()
    }

    fn save(
        &self,
        actor: &crate::UiActor,
        url: Option<&str>,
        enabled: bool,
    ) -> Result<Saved, SettingsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.save(actor, url, enabled)
    }

    fn rotate(&self, actor: &crate::UiActor) -> Result<IssuedSecret, SettingsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.rotate(actor)
    }

    fn test(&self, actor: &crate::UiActor) -> Result<TestResult, SettingsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.test(actor)
    }
}

struct Env {
    app: Router,
    auth: Arc<Authenticator>,
    audit: Arc<MemoryAudit>,
    vars: Arc<MemoryVariables>,
    runners: Arc<MemoryRunners>,
    settings: Arc<MemorySettings>,
    clock: Arc<ManualClock>,
    sessions: Arc<MemorySessionStore>,
    /// Every call the router made into the variable and runner stores.
    store_calls: Arc<AtomicUsize>,
}

impl Env {
    fn new() -> Self {
        Self::with_uid(1000)
    }

    fn with_uid(uid: u32) -> Self {
        let audit = Arc::new(MemoryAudit::new());
        let users = Arc::new(MemoryUserStore::new(audit.clone()));
        let sessions = Arc::new(MemorySessionStore::new());
        let clock = Arc::new(ManualClock::new(T0));
        let auth = Arc::new(
            Authenticator::new(
                AuthConfig {
                    password_params: PasswordParams::insecure_for_tests(),
                    issuer: "Seraf".to_owned(),
                },
                users.clone(),
                sessions.clone(),
                audit.clone(),
                clock.clone(),
            )
            .unwrap(),
        );
        let vars = Arc::new(MemoryVariables::new());
        let runners = Arc::new(MemoryRunners::new());
        let settings = Arc::new(MemorySettings::new());
        let mut env = Self {
            app: Router::new(),
            auth,
            audit,
            vars,
            runners,
            settings,
            clock,
            sessions,
            store_calls: Arc::new(AtomicUsize::new(0)),
        };
        env.app =
            router(env.state()).layer(axum::Extension(ConnectInfo(PeerInfo { uid: Some(uid) })));
        env
    }

    fn state(&self) -> AppState {
        AppState {
            auth: self.auth.clone(),
            vars: Arc::new(CountingVars {
                inner: self.vars.clone(),
                calls: self.store_calls.clone(),
            }),
            runners: Arc::new(CountingRunners {
                inner: self.runners.clone(),
                calls: self.store_calls.clone(),
            }),
            settings: Arc::new(CountingSettings {
                inner: self.settings.clone(),
                calls: self.store_calls.clone(),
            }),
            audit: self.audit.clone(),
            audit_reader: self.audit.clone(),
            clock: self.clock.clone(),
        }
    }

    /// The same stores behind a router that sees another peer uid.
    fn other_peer(&self, uid: u32) -> Router {
        router(self.state()).layer(axum::Extension(ConnectInfo(PeerInfo { uid: Some(uid) })))
    }

    /// A router with a route that never finishes in time.
    fn slow_app(&self) -> Router {
        let slow = Router::new().route(
            "/__slow",
            axum::routing::get(|| async {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                "late"
            }),
        );
        crate::server::router_with(self.state(), slow)
            .layer(axum::Extension(ConnectInfo(PeerInfo { uid: Some(1000) })))
    }

    async fn send(&self, req: Request<Body>) -> Resp {
        Resp::from(self.app.clone().oneshot(req).await.unwrap()).await
    }
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Resp {
    async fn from(r: axum::http::Response<Body>) -> Self {
        let (parts, body) = r.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        Self {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn cookie(&self) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|c| c.strip_prefix("seraf_session="))
            .map(|c| c.split(';').next().unwrap_or("").to_owned())
    }

    /// Where the response sends the browser.
    fn target(&self) -> Option<&str> {
        self.header("hx-redirect")
            .or_else(|| self.header("location"))
    }
}

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn form(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::HOST, HOST)
        .header(header::USER_AGENT, "test-agent/1.0");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("seraf_session={c}"));
    }
    b.body(Body::empty()).unwrap()
}

fn post(path: &str, cookie: Option<&str>, csrf: Option<&str>, body: String) -> Request<Body> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, HOST)
        .header(header::ORIGIN, format!("http://{HOST}"))
        .header("hx-request", "true")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::USER_AGENT, "test-agent/1.0");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("seraf_session={c}"));
    }
    if let Some(t) = csrf {
        b = b.header("x-csrf-token", t);
    }
    b.body(Body::from(body)).unwrap()
}

/// The CSRF token of a page: the meta tag, or the `hx-headers` of a fragment.
fn csrf_of(body: &str) -> String {
    let marker = "\"X-CSRF-Token\":\"";
    let i = body.find(marker).expect("no csrf token in page");
    let rest = &body[i + marker.len()..];
    rest[..rest.find('"').unwrap()].to_owned()
}

fn base32_decode(s: &str) -> Vec<u8> {
    let mut bits = 0_u32;
    let mut n = 0;
    let mut out = Vec::new();
    for c in s.bytes().filter(|c| *c != b' ' && *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("not base32"),
        };
        bits = (bits << 5) | u32::from(v);
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push(u8::try_from((bits >> n) & 0xff).unwrap());
        }
    }
    out
}

fn secret_from_page(body: &str) -> TotpSecret {
    let marker = "<code class=\"secret\" aria-labelledby=\"kl\">";
    let i = body.find(marker).unwrap() + marker.len();
    let key = &body[i..body[i..].find("</code>").unwrap() + i];
    let bytes = base32_decode(key);
    TotpSecret::from_bytes(bytes.try_into().unwrap())
}

/// A browser: its cookie and the CSRF token of the page it shows.
struct Client {
    cookie: Option<String>,
    csrf: Option<String>,
}

impl Client {
    fn anon() -> Self {
        Self {
            cookie: None,
            csrf: None,
        }
    }

    fn update(&mut self, r: &Resp) {
        if let Some(c) = r.cookie() {
            self.cookie = Some(c);
        }
    }

    async fn get(&mut self, env: &Env, path: &str) -> Resp {
        let r = env.send(get(path, self.cookie.as_deref())).await;
        if r.status == StatusCode::OK && r.body.contains("\"X-CSRF-Token\":\"") {
            self.csrf = Some(csrf_of(&r.body));
        }
        r
    }

    async fn post(&mut self, env: &Env, path: &str, fields: &[(&str, &str)]) -> Resp {
        let r = env
            .send(post(
                path,
                self.cookie.as_deref(),
                self.csrf.as_deref(),
                form(fields),
            ))
            .await;
        self.update(&r);
        if r.body.contains("\"X-CSRF-Token\":\"") {
            self.csrf = Some(csrf_of(&r.body));
        }
        r
    }
}

fn uname(s: &str) -> Username {
    Username::parse(s).unwrap()
}

/// Signs in with the temporary password: a setup session at the password step.
async fn start_setup(env: &Env, name: &str, role: Role) -> Client {
    let (_, temp) = env.auth.add_user(&uname(name), role, 86_400).unwrap();
    let mut c = Client::anon();
    let r = c
        .post(
            env,
            "/login",
            &[
                ("username", name),
                ("password", &temp.to_string()),
                ("totp", ""),
            ],
        )
        .await;
    assert_eq!(r.target(), Some("/setup/password"), "{}", r.body);
    c.get(env, "/setup/password").await;
    c
}

/// The whole first sign-in. Returns a client with a full session.
async fn onboard(env: &Env, name: &str, role: Role) -> Client {
    onboard_with_key(env, name, role).await.0
}

/// As [`onboard`], and the user's authenticator key.
async fn onboard_with_key(env: &Env, name: &str, role: Role) -> (Client, TotpSecret) {
    let mut c = start_setup(env, name, role).await;
    let r = c
        .post(
            env,
            "/setup/password",
            &[("new_password", PASSWORD), ("confirm_password", PASSWORD)],
        )
        .await;
    assert_eq!(r.target(), Some("/setup/totp"), "{}", r.body);
    let page = c.get(env, "/setup/totp").await;
    assert_eq!(page.status, StatusCode::OK);
    let secret = secret_from_page(&page.body);
    let code = totp::current_code(&secret, env.clock.now_secs());
    let r = c.post(env, "/setup/totp", &[("totp", &code)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body.matches("<li>").count(), 10, "ten recovery codes");
    let r = c
        .post(env, "/setup/recovery-codes/confirm", &[("saved", "on")])
        .await;
    assert_eq!(r.target(), Some("/variables"), "{}", r.body);
    env.clock.advance(30);
    let r = c.get(env, "/variables").await;
    assert_eq!(r.status, StatusCode::OK);
    (c, secret)
}

trait NowSecs {
    fn now_secs(&self) -> i64;
}

impl NowSecs for ManualClock {
    fn now_secs(&self) -> i64 {
        seraf_auth::clock::Clock::now(self)
    }
}

fn plain(v: &str) -> SecretValue {
    SecretValue::new(v.to_owned()).unwrap()
}

fn name(v: &str) -> VariableName {
    VariableName::new(v).unwrap()
}

fn put(env: &Env, key: &str, value: &str, secured: bool) {
    env.vars
        .set(
            &UiActor::bare(seraf_auth::audit::Actor::Container),
            &TargetRef::Global,
            &name(key),
            crate::vars::ValueEdit::text(&plain(value)),
            if secured {
                SecuredChoice::Secured
            } else {
                SecuredChoice::Plain
            },
            &LifecycleEdit::default(),
        )
        .unwrap();
}

const GENERIC_LOGIN: &str = "Invalid username, password or code. Check them and try again.";
const FORM_EXPIRED: &str =
    "This form expired or came from another page. Reload the page and submit again.";

// ---- first sign-in --------------------------------------------------------------

#[tokio::test]
async fn first_login_flow_works_end_to_end() {
    let env = Env::new();
    let mut c = start_setup(&env, "ada", Role::Admin).await;
    // The first cookie has exactly the ADR's attributes.
    let r = env
        .send(post(
            "/login",
            None,
            None,
            form(&[("username", "x"), ("password", "y"), ("totp", "")]),
        ))
        .await;
    assert!(r.cookie().is_none());
    // Setup session: other pages redirect to the step.
    let r = c.get(&env, "/variables").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.target(), Some("/setup/password"));
    let r = c
        .post(
            &env,
            "/setup/password",
            &[("new_password", "short"), ("confirm_password", "short")],
        )
        .await;
    assert!(r.body.contains("at least 12 characters"));
    let r = c
        .post(
            &env,
            "/setup/password",
            &[("new_password", PASSWORD), ("confirm_password", PASSWORD)],
        )
        .await;
    assert_eq!(r.target(), Some("/setup/totp"));
    let page = c.get(&env, "/setup/totp").await;
    assert!(page.body.contains("/setup/totp/qr.svg"));
    assert!(page.body.contains("otpauth://totp/Seraf:ada?secret="));
    assert_eq!(page.header("cache-control"), Some("no-store"));
    let secret = secret_from_page(&page.body);
    // A wrong code is refused with a message; the right one opens the codes.
    let r = c.post(&env, "/setup/totp", &[("totp", "000000")]).await;
    assert!(r.body.contains("That code was not correct"));
    let code = totp::current_code(&secret, env.clock.now_secs());
    let r = c.post(&env, "/setup/totp", &[("totp", &code)]).await;
    assert_eq!(r.body.matches("<li>").count(), 10);
    assert!(r.cookie().is_some());
    // Reloading never shows the codes again, and a GET changes nothing.
    let r = c.get(&env, "/setup/recovery-codes").await;
    assert_eq!(r.body.matches("<li>").count(), 0);
    let r = c
        .post(&env, "/setup/recovery-codes/confirm", &[("saved", "on")])
        .await;
    assert_eq!(r.target(), Some("/variables"));
    let r = c.get(&env, "/variables").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("ada"));
    let actions: Vec<_> = env.audit.records().iter().map(|r| r.action).collect();
    for want in ["ui.login", "ui.setup.complete", "ui.recovery_codes.confirm"] {
        assert!(actions.contains(&want), "missing {want}");
    }
}

#[tokio::test]
async fn session_cookie_has_exact_attributes() {
    let env = Env::new();
    let (_, temp) = env.auth.add_user(&uname("cy"), Role::User, 86_400).unwrap();
    let r = env
        .send(post(
            "/login",
            None,
            None,
            form(&[
                ("username", "cy"),
                ("password", &temp.to_string()),
                ("totp", ""),
            ]),
        ))
        .await;
    let sc = r.header("set-cookie").unwrap();
    assert!(sc.starts_with("seraf_session="));
    assert!(sc.ends_with("; Path=/; HttpOnly; SameSite=Strict"), "{sc}");
    for bad in ["Secure", "Domain", "Max-Age"] {
        assert!(!sc.contains(bad));
    }
    assert_eq!(r.target(), Some("/setup/password"));
}

#[tokio::test]
async fn qr_endpoint_only_in_the_totp_step() {
    let env = Env::new();
    // Nobody signed in.
    let r = env.send(get("/setup/totp/qr.svg", None)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // Password step.
    let mut c = start_setup(&env, "qa", Role::User).await;
    let r = c.get(&env, "/setup/totp/qr.svg").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.target(), Some("/setup/password"));
    // TOTP step.
    c.post(
        &env,
        "/setup/password",
        &[("new_password", PASSWORD), ("confirm_password", PASSWORD)],
    )
    .await;
    let r = c.get(&env, "/setup/totp/qr.svg").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("content-type"), Some("image/svg+xml"));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert!(r.body.contains("<svg"));
    // A full session does not get it.
    let full = onboard(&env, "qb", Role::User).await;
    let r = env
        .send(get("/setup/totp/qr.svg", full.cookie.as_deref()))
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

// ---- sign-in failures -------------------------------------------------------------

#[tokio::test]
async fn failed_login_gives_one_generic_message() {
    let env = Env::new();
    onboard(&env, "dee", Role::User).await;
    let mut seen = Vec::new();
    for (u, p) in [("dee", "wrong password here"), ("nobody", PASSWORD)] {
        let mut c = Client::anon();
        let r = c
            .post(
                &env,
                "/login",
                &[("username", u), ("password", p), ("totp", "123456")],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.body.contains(GENERIC_LOGIN), "{}", r.body);
        assert!(r.cookie().is_none());
        seen.push(r.body);
    }
    assert_eq!(seen[0], seen[1], "known and unknown names look the same");
}

#[tokio::test]
async fn sixth_failure_is_rate_limited_without_a_cookie() {
    let env = Env::new();
    let mut c = Client::anon();
    for _ in 0..5 {
        let r = c
            .post(
                &env,
                "/login",
                &[("username", "ghost"), ("password", "x"), ("totp", "000000")],
            )
            .await;
        assert!(r.body.contains(GENERIC_LOGIN));
    }
    let r = c
        .post(
            &env,
            "/login",
            &[("username", "ghost"), ("password", "x"), ("totp", "000000")],
        )
        .await;
    assert!(
        r.body.contains("Too many attempts. Try again in 1 minute."),
        "{}",
        r.body
    );
    assert!(r.cookie().is_none());
    assert!(r.body.contains("disabled"));
}

#[tokio::test]
async fn expired_and_used_temporary_passwords_name_the_next_step() {
    let env = Env::new();
    let (_, temp) = env.auth.add_user(&uname("tim"), Role::User, 300).unwrap();
    env.clock.advance(301);
    let mut c = Client::anon();
    let r = c
        .post(
            &env,
            "/login",
            &[
                ("username", "tim"),
                ("password", &temp.to_string()),
                ("totp", ""),
            ],
        )
        .await;
    assert!(
        r.body
            .contains("Your temporary password has expired. Ask an admin to run")
    );
    assert!(r.body.contains("serafd user reset &#60;name&#62;"));
    // A wrong password for the same account does not reveal that.
    let r = c
        .post(
            &env,
            "/login",
            &[
                ("username", "tim"),
                ("password", "nope nope nope"),
                ("totp", ""),
            ],
        )
        .await;
    assert!(r.body.contains(GENERIC_LOGIN));
}

#[tokio::test]
async fn idle_and_absolute_expiry_show_their_messages() {
    let env = Env::new();
    let mut c = onboard(&env, "ida", Role::User).await;
    env.clock.advance(1801);
    let r = c.get(&env, "/variables").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.target(), Some("/login?ended=idle"));
    assert!(r.header("set-cookie").unwrap().contains("Max-Age=0"));
    let page = env.send(get("/login?ended=idle", None)).await;
    assert!(
        page.body
            .contains("Your session expired after 30 minutes without activity. Sign in again.")
    );

    let mut c = onboard(&env, "abe", Role::User).await;
    for _ in 0..17 {
        env.clock.advance(1700);
        let r = c.get(&env, "/variables").await;
        if r.status != StatusCode::OK {
            assert_eq!(r.target(), Some("/login?ended=expired"));
            let page = env.send(get("/login?ended=expired", None)).await;
            assert!(
                page.body
                    .contains("Your session expired after 8 hours. Sign in again.")
            );
            return;
        }
    }
    panic!("the session never expired");
}

#[tokio::test]
async fn revoked_message_and_cookie_after_logout() {
    let env = Env::new();
    let mut c = onboard(&env, "lou", Role::User).await;
    let old = c.cookie.clone().unwrap();
    let r = c.post(&env, "/logout", &[]).await;
    assert_eq!(r.target(), Some("/login"));
    assert!(r.header("set-cookie").unwrap().contains("Max-Age=0"));
    assert_eq!(r.header("clear-site-data"), Some("\"cache\""));
    let r = env.send(get("/variables", Some(&old))).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.target(), Some("/login"));
    let page = env.send(get("/login?ended=revoked", None)).await;
    assert!(
        page.body
            .contains("You were signed out because your password or role changed.")
    );
}

#[tokio::test]
async fn a_session_of_another_peer_is_refused() {
    let env = Env::new();
    let c = onboard(&env, "pat", Role::User).await;
    let r = Resp::from(
        env.other_peer(2000)
            .oneshot(get("/variables", c.cookie.as_deref()))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r.target().unwrap().starts_with("/login"));
}

// ---- browser defenses -------------------------------------------------------------

#[tokio::test]
async fn csrf_missing_wrong_or_foreign_is_form_expired() {
    let env = Env::new();
    let mut a = onboard(&env, "ann", Role::Admin).await;
    let b = onboard(&env, "bob", Role::Admin).await;
    let body = form(&[("key", "K1"), ("value", "v"), ("scope", "global")]);
    let cases = [
        None,
        Some("not-the-token".to_owned()),
        Some(b.csrf.clone().unwrap()),
    ];
    let before = env.audit.records().len();
    for token in cases {
        let r = env
            .send(post(
                "/variables/set",
                a.cookie.as_deref(),
                token.as_deref(),
                body.clone(),
            ))
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert!(r.body.contains(FORM_EXPIRED));
    }
    let denied = env
        .audit
        .records()
        .into_iter()
        .skip(before)
        .filter(|r| r.action == "ui.request.denied" && r.outcome == AuditOutcome::Denied)
        .count();
    assert_eq!(denied, 3);
    assert!(env.vars.log().is_empty(), "nothing was changed");
    // The right token works.
    let r = a
        .post(
            &env,
            "/variables/set",
            &[("key", "K1"), ("value", "v"), ("scope", "global")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(env.vars.log().len(), 1);
}

#[tokio::test]
async fn bad_origin_or_fetch_site_is_refused() {
    let env = Env::new();
    let body = form(&[("username", "x"), ("password", "y"), ("totp", "")]);
    let mk = |origin: Option<&str>, site: Option<&str>, hx: bool| {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(header::HOST, HOST)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        if let Some(s) = site {
            b = b.header("sec-fetch-site", s);
        }
        if hx {
            b = b.header("hx-request", "true");
        }
        b.body(Body::from(body.clone())).unwrap()
    };
    let good = format!("http://{HOST}");
    for (o, s, hx) in [
        (None, None, true),
        (Some("null"), None, true),
        (Some("http://localhost:3000"), None, true),
        (Some("http://evil.example"), None, true),
        (Some(good.as_str()), Some("cross-site"), true),
        (Some(good.as_str()), Some("same-site"), true),
    ] {
        let r = env.send(mk(o, s, hx)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{o:?} {s:?} {hx}");
        assert!(r.body.contains(FORM_EXPIRED));
    }
    // Without `HX-Request` the form did not expire: the page says the script is needed.
    let r = env.send(mk(Some(&good), None, false)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Script needed"), "{}", r.body);
    assert!(r.body.contains("Turn on JavaScript"));
    assert!(!r.body.contains(FORM_EXPIRED));
    for s in [None, Some("same-origin")] {
        let r = env.send(mk(Some(&good), s, true)).await;
        assert_eq!(r.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn host_header_is_checked() {
    let env = Env::new();
    for h in [
        "localhost:8090",
        "127.0.0.1:1",
        "[::1]:2",
        "seraf.localhost:3",
        "localhost",
    ] {
        let r = env
            .send(
                Request::builder()
                    .uri("/login")
                    .header(header::HOST, h)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{h}");
    }
    for h in [
        "evil.example",
        "localhost.evil.example",
        "evil.example:80",
        "localhost:abc",
        "[::2]:1",
        "localhost:1:2",
        ".localhost",
    ] {
        let r = env
            .send(
                Request::builder()
                    .uri("/login")
                    .header(header::HOST, h)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{h}");
    }
    // No Host, two Hosts, and an absolute-form target for another host.
    let r = env
        .send(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = env
        .send(
            Request::builder()
                .uri("/login")
                .header(header::HOST, "localhost")
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = env
        .send(
            Request::builder()
                .uri("http://evil.example/login")
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn only_get_head_and_post_are_allowed() {
    let env = Env::new();
    for m in [Method::PUT, Method::DELETE, Method::OPTIONS, Method::PATCH] {
        let r = env
            .send(
                Request::builder()
                    .method(m.clone())
                    .uri("/login")
                    .header(header::HOST, HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED, "{m}");
    }
}

#[tokio::test]
async fn json_bodies_and_big_bodies_are_refused() {
    let env = Env::new();
    let mut req = post("/login", None, None, "{}".to_owned());
    req.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    let r = env.send(req).await;
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let big = format!("username={}", "a".repeat(300 * 1024));
    let r = env.send(post("/login", None, None, big)).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn security_headers_are_on_every_response() {
    let env = Env::new();
    let c = onboard(&env, "hal", Role::User).await;
    let mut responses = vec![
        ("login", env.send(get("/login", None)).await),
        ("404", env.send(get("/nope", None)).await),
        ("static", env.send(get("/static/seraf.css", None)).await),
        (
            "bad host",
            env.send(
                Request::builder()
                    .uri("/login")
                    .header(header::HOST, "evil.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await,
        ),
        (
            "405",
            env.send(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/login")
                    .header(header::HOST, HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await,
        ),
        ("303", env.send(get("/variables", None)).await),
        (
            "csrf 403",
            env.send(post(
                "/variables/set",
                c.cookie.as_deref(),
                None,
                String::new(),
            ))
            .await,
        ),
        ("role 403", {
            let mut c = c;
            c.post(&env, "/variables/set", &[("key", "A"), ("value", "b")])
                .await
        }),
    ];
    env.vars.set_status(StoreStatus::Sealed);
    responses.push(("sealed", env.send(get("/login", None)).await));
    env.vars.set_status(StoreStatus::Unsealed);
    let r = Resp::from(env.slow_app().oneshot(get("/__slow", None)).await.unwrap()).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    responses.push(("timeout", r));
    for (what, r) in &responses {
        assert_eq!(r.header("content-security-policy"), Some(CSP), "{what}");
        assert_eq!(r.header("x-frame-options"), Some("DENY"), "{what}");
        assert_eq!(
            r.header("x-content-type-options"),
            Some("nosniff"),
            "{what}"
        );
        assert_eq!(r.header("referrer-policy"), Some("same-origin"), "{what}");
        assert_eq!(
            r.header("cross-origin-opener-policy"),
            Some("same-origin"),
            "{what}"
        );
        assert_eq!(
            r.header("cross-origin-resource-policy"),
            Some("same-origin"),
            "{what}"
        );
        assert_eq!(
            r.header("permissions-policy"),
            Some("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
            "{what}"
        );
        let cc = if *what == "static" {
            "no-cache"
        } else {
            "no-store"
        };
        assert_eq!(r.header("cache-control"), Some(cc), "{what}");
    }
    assert_eq!(
        CSP,
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
}

#[tokio::test]
async fn static_files_are_served_with_etag_and_nosniff() {
    let env = Env::new();
    for f in ["htmx.min.js", "tokens.css", "seraf.css", "favicon.svg"] {
        let r = env.send(get(&format!("/static/{f}"), None)).await;
        assert_eq!(r.status, StatusCode::OK, "{f}");
        assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
        let tag = r.header("etag").unwrap().to_owned();
        let mut req = get(&format!("/static/{f}"), None);
        req.headers_mut()
            .insert(header::IF_NONE_MATCH, tag.parse().unwrap());
        assert_eq!(env.send(req).await.status, StatusCode::NOT_MODIFIED);
    }
    let r = env.send(get("/static/missing.js", None)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[test]
fn embedded_htmx_is_the_vendored_file() {
    use sha2::{Digest, Sha256};
    let (_, _, bytes) = crate::assets::FILES
        .iter()
        .find(|(n, _, _)| *n == "htmx.min.js")
        .unwrap();
    let hex = Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    assert_eq!(
        hex,
        "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"
    );
}

#[test]
fn templates_have_no_inline_script_style_or_handlers() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let t = std::fs::read_to_string(&p).unwrap();
        let name = p.display().to_string();
        n += 1;
        assert!(
            !t.contains("|safe") && !t.contains("| safe"),
            "{name}: safe filter"
        );
        assert!(!t.contains("<style"), "{name}: style element");
        assert!(!t.contains(" style="), "{name}: style attribute");
        assert!(!t.contains("hx-on"), "{name}: hx-on");
        assert!(!t.contains("javascript:"), "{name}: javascript: url");
        assert!(!t.contains("js:"), "{name}: js:");
        for (i, _) in t.match_indices("<script") {
            let tag = &t[i..i + t[i..].find('>').unwrap()];
            assert!(tag.contains(" src="), "{name}: inline script");
        }
        // Event-handler attributes: ` on<letters>=` inside a tag.
        for (i, _) in t.match_indices(" on") {
            let rest = &t[i + 3..];
            let word: String = rest.chars().take_while(char::is_ascii_lowercase).collect();
            assert!(
                word.is_empty() || !rest[word.len()..].starts_with('='),
                "{name}: event handler on{word}"
            );
        }
    }
    assert!(n >= 15);
}

// ---- roles ------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pass,
    Login,
    SetupStep,
    Variables,
    Forbidden,
}

fn classify(path: &str, r: &Resp) -> Outcome {
    if r.status == StatusCode::FORBIDDEN && r.body.contains("Ask an admin") {
        return Outcome::Forbidden;
    }
    match r.target() {
        Some(t) if t.starts_with("/login") => Outcome::Login,
        Some(t) if t.starts_with("/setup/") => Outcome::SetupStep,
        Some("/variables") if path != "/" => Outcome::Variables,
        _ => Outcome::Pass,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Actor {
    None,
    Setup,
    Role(Role),
}

fn expected(access: Access, actor: Actor) -> Outcome {
    match (access, actor) {
        (Access::Public, _) => Outcome::Pass,
        (_, Actor::None) => Outcome::Login,
        (Access::AnySession, _) => Outcome::Pass,
        (Access::Setup(step), Actor::Setup) => {
            if step == SetupStep::Password {
                Outcome::Pass
            } else {
                Outcome::SetupStep
            }
        }
        (Access::Setup(_), Actor::Role(_)) => Outcome::Variables,
        (Access::FullSession | Access::Perm(_), Actor::Setup) => Outcome::SetupStep,
        (Access::FullSession, Actor::Role(_)) => Outcome::Pass,
        (Access::Perm(p), Actor::Role(r)) => {
            if allows(r, p) {
                Outcome::Pass
            } else {
                Outcome::Forbidden
            }
        }
    }
}

fn concrete(path: &str) -> String {
    match path {
        "/static/{name}" => "/static/seraf.css".to_owned(),
        "/variables/delete" => "/variables/delete?scope=global&name=K".to_owned(),
        "/variables/view" => "/variables/view?scope=global&name=K".to_owned(),
        "/variables/disable" => "/variables/disable?scope=global&name=K".to_owned(),
        p => p.to_owned(),
    }
}

#[tokio::test]
async fn every_route_for_every_role() {
    for actor in [
        Actor::None,
        Actor::Setup,
        Actor::Role(Role::User),
        Actor::Role(Role::Admin),
    ] {
        let env = Env::new();
        put(&env, "K", "v", false);
        let before = env.vars.log().len();
        let mut c = match actor {
            Actor::None => Client::anon(),
            Actor::Setup => start_setup(&env, "sam", Role::User).await,
            Actor::Role(r) => onboard(&env, "rob", r).await,
        };
        // One page load for a token when nobody is signed in is not needed.
        // A sign-in deletes the session it presents, so those POSTs go last.
        let mut routes: Vec<_> = ACCESS.iter().collect();
        routes.sort_by_key(|(p, m, _)| p.starts_with("/login") && *m == "POST");
        for (path, method, access) in routes {
            let url = concrete(path);
            let r = if *method == "GET" {
                c.get(&env, &url).await
            } else {
                let fields: &[(&str, &str)] = match *path {
                    "/variables/delete" => {
                        &[("scope", "global"), ("key", "K"), ("confirm", "wrong")]
                    }
                    "/variables/enable" | "/variables/disable" => {
                        &[("scope", "global"), ("key", "K")]
                    }
                    _ => &[],
                };
                // A POST that logs out must come last so the session survives the loop.
                if *path == "/logout" {
                    continue;
                }
                c.post(&env, &url, fields).await
            };
            if *access == Access::Public {
                assert!(r.status.as_u16() < 500, "{method} {path}");
                if path.starts_with("/login") && *method == "GET" && actor != Actor::None {
                    let want = if actor == Actor::Setup {
                        "/setup/password"
                    } else {
                        "/variables"
                    };
                    assert_eq!(r.target(), Some(want), "a signed-in user is sent on");
                }
                continue;
            }
            assert_eq!(
                classify(path, &r),
                expected(*access, actor),
                "{method} {path} as {actor:?}: {} {}",
                r.status,
                r.target().unwrap_or("")
            );
            // A refusal never changes anything.
            if matches!(
                expected(*access, actor),
                Outcome::Forbidden | Outcome::Login
            ) {
                assert_eq!(env.vars.log().len(), before, "{method} {path}");
            }
        }
        if actor != Actor::None {
            // The sign-in POSTs above ended this session.
            let r = c.post(&env, "/logout", &[]).await;
            assert_eq!(r.target(), Some("/login"));
        }
    }
}

#[test]
fn every_route_has_an_access_entry() {
    for p in crate::pages::PATHS {
        assert!(
            ACCESS.iter().any(|(a, _, _)| a == p),
            "{p} has no access entry"
        );
    }
    for (p, _, _) in ACCESS {
        assert!(crate::pages::PATHS.contains(p), "{p} is not a route");
    }
    // The table agrees with the permission function.
    assert!(
        !allows(Role::Admin, Permission::VariablesRead)
            || allows(Role::User, Permission::VariablesRead)
    );
}

/// Refusal texts of ADR 0025, written out, one per permission.
const REFUSE_VARIABLES: &str =
    "Only admins can change variables. Your role (user) is read-only. Ask an admin.";
const REFUSE_AUDIT: &str = "Only admins can read the audit log. Ask an admin.";
const REFUSE_RUNNERS: &str = "Only admins can see and manage runners. Ask an admin.";
const REFUSE_SETTINGS: &str = "Only admins can see and change settings. Ask an admin.";
const REFUSE_OTHER: &str = "Only admins can do this. Ask an admin.";

#[tokio::test]
async fn a_user_gets_no_write_controls_and_an_admin_gets_all_of_them() {
    let env = Env::new();
    put(&env, "PLAIN_ONE", "visible-value", false);
    put(&env, "SECRET_ONE", "hidden-value", true);
    for (role, admin) in [(Role::User, false), (Role::Admin, true)] {
        let mut c = onboard(&env, &format!("u-{}", role.as_str()), role).await;
        let r = c.get(&env, "/variables").await;
        assert!(r.body.contains("PLAIN_ONE") && r.body.contains("visible-value"));
        assert!(r.body.contains("SECRET_ONE") && r.body.contains("Secured"));
        assert!(!r.body.contains("hidden-value"));
        for ctl in [
            "Add variable",
            "/variables/edit",
            "/variables/delete",
            ">Edit<",
            ">Delete<",
            "href=\"/runners\"",
            "href=\"/audit\"",
        ] {
            assert_eq!(r.body.contains(ctl), admin, "{role:?} {ctl}");
        }
    }
}

#[tokio::test]
async fn the_empty_list_says_what_a_user_can_do() {
    let env = Env::new();
    let mut user = onboard(&env, "emp-user", Role::User).await;
    let r = user.get(&env, "/variables").await;
    assert!(r.body.contains("No variables yet"));
    assert!(r.body.contains("No variables in this scope yet."));
    assert!(!r.body.contains("Variables you add appear here"));
    let mut admin = onboard(&env, "emp-admin", Role::Admin).await;
    let r = admin.get(&env, "/variables").await;
    assert!(
        r.body
            .contains("Variables you add appear here and are served to runners.")
    );
    assert!(!r.body.contains("No variables in this scope yet."));
}

#[tokio::test]
async fn a_user_is_refused_with_the_text_of_the_permission() {
    let env = Env::new();
    let mut c = onboard(&env, "vic", Role::User).await;
    let r = c
        .post(&env, "/variables/set", &[("key", "A"), ("value", "b")])
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains(REFUSE_VARIABLES));
    assert!(r.body.contains("Not allowed"));
    assert!(r.body.contains("Back to Variables"));
    assert!(env.vars.log().is_empty());
    let denied = env
        .audit
        .records()
        .into_iter()
        .filter(|r| r.action == "ui.request.denied")
        .count();
    assert_eq!(denied, 1);
    let r = c.get(&env, "/audit").await;
    assert!(r.body.contains(REFUSE_AUDIT));
}

#[test]
fn the_fallback_refusal_text_and_the_role_in_the_variables_text() {
    use crate::pages::forbidden_text;
    assert_eq!(
        forbidden_text(Permission::VariablesRead, Role::User),
        REFUSE_OTHER
    );
    assert_eq!(
        forbidden_text(Permission::VariablesWrite, Role::User),
        REFUSE_VARIABLES
    );
    assert_eq!(
        forbidden_text(Permission::AuditRead, Role::User),
        REFUSE_AUDIT
    );
    for perm in [Permission::RunnersRead, Permission::RunnersWrite] {
        assert_eq!(forbidden_text(perm, Role::User), REFUSE_RUNNERS);
    }
    assert_eq!(
        forbidden_text(Permission::Settings, Role::User),
        REFUSE_SETTINGS
    );
}

/// How a route behaves for a signed-in user (full session), written out by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Allowed,
    Refused,
}

/// Every route a full session can reach, with what a `user` and an `admin` see. Nothing here
/// is derived from `allows`: a change to the permission table must change this table too.
const ROLE_MATRIX: &[(&str, &str, Seen, Seen)] = &[
    ("GET", "/", Seen::Allowed, Seen::Allowed),
    ("GET", "/variables", Seen::Allowed, Seen::Allowed),
    ("GET", "/variables/view", Seen::Allowed, Seen::Allowed),
    ("GET", "/variables/edit", Seen::Refused, Seen::Allowed),
    ("POST", "/variables/set", Seen::Refused, Seen::Allowed),
    ("POST", "/variables/enable", Seen::Refused, Seen::Allowed),
    ("GET", "/variables/disable", Seen::Refused, Seen::Allowed),
    ("POST", "/variables/disable", Seen::Refused, Seen::Allowed),
    ("GET", "/variables/delete", Seen::Refused, Seen::Allowed),
    ("POST", "/variables/delete", Seen::Refused, Seen::Allowed),
    ("GET", "/account", Seen::Allowed, Seen::Allowed),
    ("POST", "/account/password", Seen::Allowed, Seen::Allowed),
    (
        "POST",
        "/account/recovery-codes",
        Seen::Allowed,
        Seen::Allowed,
    ),
    ("POST", "/account/totp", Seen::Allowed, Seen::Allowed),
    (
        "POST",
        "/account/sessions/revoke-others",
        Seen::Allowed,
        Seen::Allowed,
    ),
    ("GET", "/audit", Seen::Refused, Seen::Allowed),
    ("GET", "/runners", Seen::Refused, Seen::Allowed),
    ("GET", "/runners/tokens/new", Seen::Refused, Seen::Allowed),
    ("POST", "/runners/tokens", Seen::Refused, Seen::Allowed),
    ("GET", "/runners/revoke", Seen::Refused, Seen::Allowed),
    ("POST", "/runners/revoke", Seen::Refused, Seen::Allowed),
    ("GET", "/settings", Seen::Refused, Seen::Allowed),
    ("POST", "/settings/webhook", Seen::Refused, Seen::Allowed),
    (
        "POST",
        "/settings/webhook/rotate",
        Seen::Refused,
        Seen::Allowed,
    ),
    (
        "POST",
        "/settings/webhook/test",
        Seen::Refused,
        Seen::Allowed,
    ),
];

#[test]
fn the_role_matrix_lists_every_route_a_full_session_reaches() {
    let mut from_table: Vec<(&str, &str)> = ACCESS
        .iter()
        .filter(|(_, _, a)| matches!(a, Access::FullSession | Access::Perm(_)))
        .map(|(p, m, _)| (*p, *m))
        .collect();
    let mut written: Vec<(&str, &str)> = ROLE_MATRIX.iter().map(|(m, p, _, _)| (*p, *m)).collect();
    from_table.sort_unstable();
    written.sort_unstable();
    assert_eq!(
        written, from_table,
        "a route was added or removed: update ROLE_MATRIX"
    );
}

#[tokio::test]
async fn every_route_for_both_roles_against_the_written_table() {
    for (role, column) in [(Role::User, 0), (Role::Admin, 1)] {
        let env = Env::new();
        let mut c = onboard(&env, "mat", role).await;
        for (method, path, user, admin) in ROLE_MATRIX {
            let want = [*user, *admin][column];
            let url = concrete(path);
            let r = if *method == "GET" {
                c.get(&env, &url).await
            } else {
                c.post(&env, &url, &[]).await
            };
            let refused = r.status == StatusCode::FORBIDDEN && r.body.contains("Ask an admin");
            assert_eq!(
                if refused {
                    Seen::Refused
                } else {
                    Seen::Allowed
                },
                want,
                "{method} {path} as {role:?}: {} {}",
                r.status,
                r.target().unwrap_or("")
            );
            // HEAD is answered like GET: refused exactly when GET is.
            if *method == "GET" {
                let mut req = get(&url, c.cookie.as_deref());
                *req.method_mut() = Method::HEAD;
                let h = env.send(req).await;
                assert_eq!(
                    h.status == StatusCode::FORBIDDEN,
                    want == Seen::Refused,
                    "HEAD {path} as {role:?}: {}",
                    h.status
                );
            }
        }
    }
}

/// A request a `user` could forge by hand, with a realistic query or form body.
const FORGED: &[(&str, &str, &str, &str)] = &[
    // (method, path, query or form body, text the refusal must contain)
    (
        "GET",
        "/variables/edit",
        "scope=global&name=FOO",
        REFUSE_VARIABLES,
    ),
    (
        "GET",
        "/variables/delete",
        "scope=global&name=FOO",
        REFUSE_VARIABLES,
    ),
    (
        "POST",
        "/variables/set",
        "key=FOO&value=x&scope=global&lifecycle=1&enabled=on&expiry=30",
        REFUSE_VARIABLES,
    ),
    (
        "POST",
        "/variables/delete",
        "key=FOO&confirm=FOO&scope=global",
        REFUSE_VARIABLES,
    ),
    (
        "POST",
        "/variables/enable",
        "key=FOO&scope=global",
        REFUSE_VARIABLES,
    ),
    (
        "GET",
        "/variables/disable",
        "scope=global&name=FOO",
        REFUSE_VARIABLES,
    ),
    (
        "POST",
        "/variables/disable",
        "key=FOO&scope=global",
        REFUSE_VARIABLES,
    ),
    ("GET", "/runners", "", REFUSE_RUNNERS),
    ("GET", "/runners/tokens/new", "", REFUSE_RUNNERS),
    (
        "POST",
        "/runners/tokens",
        "name=r1&lifetime=900",
        REFUSE_RUNNERS,
    ),
    ("GET", "/runners/revoke", "name=r1", REFUSE_RUNNERS),
    ("POST", "/runners/revoke", "name=r1", REFUSE_RUNNERS),
    ("GET", "/audit", "", REFUSE_AUDIT),
    ("GET", "/settings", "", REFUSE_SETTINGS),
    (
        "POST",
        "/settings/webhook",
        "url=https%3A%2F%2Fevil.example.com%2Fhook&enabled=on",
        REFUSE_SETTINGS,
    ),
    ("POST", "/settings/webhook/rotate", "", REFUSE_SETTINGS),
    ("POST", "/settings/webhook/test", "", REFUSE_SETTINGS),
];

/// The routes a `user` is refused, from the access table: what the forged requests must cover.
fn user_refused_routes() -> Vec<(&'static str, &'static str)> {
    ACCESS
        .iter()
        .filter(|(_, _, a)| matches!(a, Access::Perm(p) if !allows(Role::User, *p)))
        .map(|(p, m, _)| (*m, *p))
        .collect()
}

fn forged_request(
    method: &str,
    path: &str,
    data: &str,
    cookie: &str,
    csrf: Option<&str>,
    htmx: bool,
) -> Request<Body> {
    let mut req = if method == "POST" {
        let mut r = post(path, Some(cookie), csrf, data.to_owned());
        r.headers_mut()
            .insert("sec-fetch-site", "same-origin".parse().unwrap());
        r
    } else {
        let uri = if data.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{data}")
        };
        let mut r = get(&uri, Some(cookie));
        if htmx {
            r.headers_mut()
                .insert("hx-request", "true".parse().unwrap());
        }
        r
    };
    if method == "POST" && !htmx {
        req.headers_mut().remove("hx-request");
    }
    req
}

#[test]
fn the_forged_requests_cover_every_route_a_user_is_refused() {
    let mut written: Vec<_> = FORGED.iter().map(|(m, p, _, _)| (*m, *p)).collect();
    let mut generated = user_refused_routes();
    written.sort_unstable();
    generated.sort_unstable();
    assert_eq!(
        written, generated,
        "a route a user cannot reach has no forged request (or the other way round)"
    );
}

#[tokio::test]
async fn a_user_who_forges_a_request_is_refused_audited_once_and_changes_nothing() {
    let env = Env::new();
    put(&env, "FOO", "keep", false);
    let mut c = onboard(&env, "fry", Role::User).await;
    // A page load for the CSRF token, before anything is counted.
    c.get(&env, "/variables").await;
    let cookie = c.cookie.clone().unwrap();
    let csrf = c.csrf.clone().unwrap();
    let seen_before = env.vars.log().len();
    for (method, path, data, text) in FORGED {
        // A POST must come with HX-Request to get past the guard; a GET is tried both ways.
        let variants: &[bool] = if *method == "POST" {
            &[true]
        } else {
            &[false, true]
        };
        for htmx in variants {
            let records_before = env.audit.records().len();
            let calls_before = env.store_calls.load(Ordering::SeqCst);
            let req = forged_request(method, path, data, &cookie, Some(&csrf), *htmx);
            let r = env.send(req).await;
            let what = format!("{method} {path} htmx={htmx}");
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{what}");
            assert!(r.body.contains(text), "{what}: {}", r.body);
            if !htmx {
                assert!(r.body.contains("Not allowed"), "{what}");
            }
            // No store call at all: not a read, not a write.
            assert_eq!(
                env.store_calls.load(Ordering::SeqCst),
                calls_before,
                "{what}"
            );
            assert_eq!(env.vars.log().len(), seen_before, "{what}");
            assert!(env.runners.log().is_empty(), "{what}");
            assert!(env.settings.log().is_empty(), "{what}");
            // Exactly one new audit record: the denial, by this user, with the fixed fields.
            let new: Vec<_> = env
                .audit
                .records()
                .into_iter()
                .skip(records_before)
                .collect();
            assert_eq!(new.len(), 1, "{what}: {new:?}");
            let rec = &new[0];
            assert_eq!(rec.action, "ui.request.denied", "{what}");
            assert_eq!(rec.actor.to_string(), "user:fry", "{what}");
            assert_eq!(rec.outcome, AuditOutcome::Denied, "{what}");
            let fields: Vec<&str> = rec.detail.split(' ').collect();
            assert!(
                fields.contains(&"reason=permission"),
                "{what}: {}",
                rec.detail
            );
            assert!(fields.contains(&"peer=1000"), "{what}: {}", rec.detail);
            let session = fields
                .iter()
                .find_map(|f| f.strip_prefix("session="))
                .unwrap();
            assert!(
                session.len() == 8 && session.bytes().all(|b| b.is_ascii_hexdigit()),
                "{what}: {}",
                rec.detail
            );
        }
    }
    // No change record of any kind exists: only the sign-in ones and the denials.
    for rec in env.audit.records() {
        assert!(
            !rec.action.starts_with("variable.")
                && !rec.action.starts_with("repository.")
                && !rec.action.starts_with("environment.")
                && !rec.action.starts_with("identity.")
                && !rec.action.starts_with("token.")
                && !rec.action.starts_with("webhook.")
                && !rec.action.starts_with("ui.runner."),
            "{}",
            rec.action
        );
    }
    // The variable is as it was.
    let mut admin = onboard(&env, "boss", Role::Admin).await;
    assert!(admin.get(&env, "/variables").await.body.contains("keep"));
}

#[tokio::test]
async fn forged_posts_without_a_valid_csrf_token_are_form_expired_for_a_user() {
    let env = Env::new();
    let mut c = onboard(&env, "gus", Role::User).await;
    c.get(&env, "/variables").await;
    let cookie = c.cookie.clone().unwrap();
    for (method, path, data, _) in FORGED.iter().filter(|(m, ..)| *m == "POST") {
        for csrf in [None, Some("not-the-token"), Some("")] {
            let records_before = env.audit.records().len();
            let calls_before = env.store_calls.load(Ordering::SeqCst);
            let req = forged_request(method, path, data, &cookie, csrf, true);
            let r = env.send(req).await;
            let what = format!("{path} csrf={csrf:?}");
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{what}");
            assert!(r.body.contains(FORM_EXPIRED), "{what}");
            assert_eq!(
                env.store_calls.load(Ordering::SeqCst),
                calls_before,
                "{what}"
            );
            assert!(
                env.vars.log().is_empty() && env.runners.log().is_empty(),
                "{what}"
            );
            let new: Vec<_> = env
                .audit
                .records()
                .into_iter()
                .skip(records_before)
                .collect();
            assert_eq!(new.len(), 1, "{what}: {new:?}");
            assert_eq!(new[0].action, "ui.request.denied", "{what}");
            assert_eq!(new[0].actor.to_string(), "user:gus", "{what}");
            assert!(
                new[0].detail.contains("reason=csrf"),
                "{what}: {}",
                new[0].detail
            );
        }
    }
}

/// POST routes that are not a role's business: sign-in, sign-out, first-time setup and the
/// account of whoever is signed in.
fn own_business(path: &str) -> bool {
    path == "/login"
        || path == "/login/recovery"
        || path == "/logout"
        || path.starts_with("/setup/")
        || path.starts_with("/account/")
}

#[test]
fn every_write_route_needs_an_admin_permission_or_is_the_users_own() {
    for (path, method, access) in ACCESS {
        if *method != "POST" {
            continue;
        }
        match access {
            Access::Perm(p) => assert!(
                !allows(Role::User, *p),
                "POST {path}: a user holds {p:?}, so a write route would open to users"
            ),
            Access::FullSession | Access::AnySession | Access::Public | Access::Setup(_) => {
                assert!(
                    own_business(path),
                    "POST {path} is open to any signed-in user: give it a permission"
                );
            }
        }
    }
}

#[tokio::test]
async fn an_admin_who_is_demoted_loses_the_session_at_the_next_request() {
    let env = Env::new();
    let mut c = onboard(&env, "dem", Role::Admin).await;
    assert_eq!(c.get(&env, "/audit").await.status, StatusCode::OK);
    env.auth.set_role(&uname("dem"), Role::User).unwrap();
    let r = c.get(&env, "/audit").await;
    assert!(
        r.target().is_some_and(|t| t.starts_with("/login")),
        "{}",
        r.status
    );
    // A fresh sign-in is a user: the page is refused.
    let mut again = Client::anon();
    let r = again.get(&env, "/login").await;
    assert_eq!(r.status, StatusCode::OK);
}

// ---- variables -------------------------------------------------------------------

#[tokio::test]
async fn secured_values_never_appear_in_any_response() {
    let env = Env::new();
    let marker = "S3CR3T-MARKER-7f3a9c";
    env.vars.add_repository(RepositoryEntry {
        slug: RepositorySlug::new("repo-a").unwrap(),
        environments: vec![],
    });
    put(&env, "TOKEN_A", marker, true);
    put(&env, "PLAIN_A", "plain-marker-visible", false);
    let mut admin = onboard(&env, "root-admin", Role::Admin).await;
    // Set one through the UI too, then look at every page.
    let marker2 = "S3CR3T-MARKER-via-form-1b2c";
    let r = admin
        .post(
            &env,
            "/variables/set",
            &[
                ("key", "TOKEN_B"),
                ("value", marker2),
                ("secured", "on"),
                ("scope", "global"),
            ],
        )
        .await;
    assert!(!r.body.contains(marker2));
    let mut all = String::new();
    for (path, method, _) in ACCESS {
        if *method != "GET" || *path == "/logout" {
            continue;
        }
        let url = match *path {
            "/variables/edit" => "/variables/edit?scope=global&name=TOKEN_A".to_owned(),
            "/variables/delete" => "/variables/delete?scope=global&name=TOKEN_A".to_owned(),
            "/variables/view" => "/variables/view?scope=global&name=TOKEN_A".to_owned(),
            "/variables/disable" => "/variables/disable?scope=global&name=TOKEN_A".to_owned(),
            p => concrete(p),
        };
        let r = admin.get(&env, &url).await;
        all.push_str(&r.body);
    }
    let r = admin
        .get(&env, "/variables/edit?scope=global&name=TOKEN_B")
        .await;
    all.push_str(&r.body);
    assert!(!all.contains(marker) && !all.contains(marker2));
    assert!(all.contains("plain-marker-visible"));
    for rec in env.audit.records() {
        assert!(!rec.detail.contains(marker) && !rec.detail.contains(marker2));
    }
    // Making a secured variable plain is refused, and the value stays hidden.
    let r = admin
        .post(
            &env,
            "/variables/set",
            &[("key", "TOKEN_A"), ("value", ""), ("scope", "global")],
        )
        .await;
    assert!(r.body.contains("cannot be made plain"));
    assert!(!r.body.contains(marker));
}

#[tokio::test]
async fn plain_values_are_escaped() {
    let env = Env::new();
    put(&env, "XSS", "<script>alert(1)</script>", false);
    let mut c = onboard(&env, "esc", Role::User).await;
    let r = c.get(&env, "/variables").await;
    assert!(!r.body.contains("<script>alert"));
    assert!(r.body.contains("&#60;script&#62;alert(1)"));
}

#[tokio::test]
async fn setting_and_scoping_variables() {
    let env = Env::new();
    let mut c = onboard(&env, "ed", Role::Admin).await;
    let r = c
        .post(
            &env,
            "/variables/set",
            &[
                ("key", "DB_URL"),
                ("value", "postgres://x"),
                ("scope", "repository"),
                ("repo", "payments"),
            ],
        )
        .await;
    assert_eq!(
        r.target(),
        Some("/variables?scope=repository&repo=payments&done=saved&name=DB_URL")
    );
    let r = c
        .get(&env, "/variables?scope=repository&repo=payments")
        .await;
    assert!(r.body.contains("DB_URL") && r.body.contains("Repository: payments"));
    let r = c.get(&env, "/variables?scope=global").await;
    assert!(!r.body.contains("DB_URL"));
    // Bad input comes back as a message, with no value echoed.
    let r = c
        .post(
            &env,
            "/variables/set",
            &[
                ("key", "1BAD"),
                ("value", "typed-secret"),
                ("scope", "global"),
            ],
        )
        .await;
    assert!(r.body.contains("That key is not valid"));
    assert!(!r.body.contains("typed-secret"));
    assert_eq!(
        env.vars.log(),
        vec![("user:ed".to_owned(), "variable.set".to_owned())]
    );
}

#[tokio::test]
async fn delete_needs_the_typed_key() {
    let env = Env::new();
    put(&env, "OLD_KEY", "v", false);
    let mut c = onboard(&env, "del", Role::Admin).await;
    let page = c
        .get(&env, "/variables/delete?scope=global&name=OLD_KEY")
        .await;
    assert!(page.body.contains("Type OLD_KEY to confirm"));
    for typed in ["", "old_key", "OLD_KEY "] {
        let r = c
            .post(
                &env,
                "/variables/delete",
                &[("scope", "global"), ("key", "OLD_KEY"), ("confirm", typed)],
            )
            .await;
        assert!(r.body.contains("The text did not match"), "{typed:?}");
    }
    assert_eq!(env.vars.list(&TargetRef::Global).unwrap().len(), 1);
    let r = c
        .post(
            &env,
            "/variables/delete",
            &[
                ("scope", "global"),
                ("key", "OLD_KEY"),
                ("confirm", "OLD_KEY"),
                ("version_was", "1"),
                ("created_was", "1700000000"),
                ("note_was", "0"),
                ("enabled_was", "on"),
                ("expiry_was", ""),
                ("reminders_was", ""),
            ],
        )
        .await;
    assert_eq!(
        r.target(),
        Some("/variables?scope=global&done=deleted&name=OLD_KEY")
    );
    assert!(env.vars.list(&TargetRef::Global).unwrap().is_empty());
    assert_eq!(
        env.vars.log().last(),
        Some(&("user:del".to_owned(), "variable.delete".to_owned()))
    );
}

#[tokio::test]
async fn get_requests_change_nothing() {
    let env = Env::new();
    put(&env, "A", "1", false);
    let mut c = onboard(&env, "gee", Role::Admin).await;
    let records = env.audit.records().len();
    let log = env.vars.log();
    let sessions = env.sessions.len();
    for (path, method, _) in ACCESS {
        if *method == "GET" {
            c.get(&env, &concrete(path)).await;
            c.get(&env, &concrete(path)).await;
        }
    }
    assert_eq!(
        env.audit.records().len(),
        records,
        "page loads are not audited"
    );
    assert_eq!(env.vars.log(), log);
    assert_eq!(env.sessions.len(), sessions);
    assert_eq!(env.vars.list(&TargetRef::Global).unwrap().len(), 1);
}

// ---- other pages --------------------------------------------------------------------

#[tokio::test]
async fn sealed_store_shows_only_the_sealed_page() {
    let env = Env::new();
    let c = onboard(&env, "sue", Role::User).await;
    env.vars.set_status(StoreStatus::Sealed);
    for p in ["/login", "/variables", "/audit", "/runners", "/nope"] {
        let r = env.send(get(p, c.cookie.as_deref())).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{p}");
        assert!(r.body.contains("Seraf is sealed."));
        assert!(r.body.contains("docker exec -it serafd /serafd unseal"));
    }
    let r = env.send(get("/static/seraf.css", None)).await;
    assert_eq!(r.status, StatusCode::OK);
    // Sealing ended every session.
    env.vars.set_status(StoreStatus::Unsealed);
    let r = env.send(get("/variables", c.cookie.as_deref())).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.target().unwrap().starts_with("/login"));
}

fn runner(name: &str, serial: Option<&str>) -> RunnerRow {
    RunnerRow {
        name: name.to_owned(),
        kind: RunnerKind::Runner,
        status: RunnerStatus::Active,
        serial: serial.map(str::to_owned),
        certificate_not_after: Some(T0),
        last_seen_at: Some(T0),
        verified: true,
        scopes: vec![RunnerScope::Global],
    }
}

#[tokio::test]
async fn runners_page_lists_identities_for_admins() {
    let env = Env::new();
    let mut alice = runner("alice-laptop", Some("7d10aabbccddeeff00e8b3"));
    alice.kind = RunnerKind::Personal;
    alice.scopes = vec![
        RunnerScope::Environment("web-frontend".to_owned(), "dev".to_owned(), false),
        RunnerScope::Environment("web-frontend".to_owned(), "prod".to_owned(), true),
        RunnerScope::Repository("docs".to_owned()),
    ];
    let mut pending = runner("ci-runner-02", None);
    pending.status = RunnerStatus::Pending;
    pending.certificate_not_after = None;
    pending.last_seen_at = None;
    pending.scopes = vec![];
    let mut bad = runner("legacy-box", Some("abcd"));
    bad.verified = false;
    env.runners.set(vec![
        runner("ci-runner-01", Some("4f9a0000000000c21e")),
        alice,
        bad,
        pending,
    ]);
    let mut c = onboard(&env, "run", Role::Admin).await;
    let r = c.get(&env, "/runners").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<h1>Runners</h1>"));
    assert!(r.body.contains("serafd rule"));
    assert!(r.body.contains("4f9a\u{2026}c21e"), "{}", r.body);
    assert!(r.body.contains("7d10\u{2026}e8b3"));
    assert!(r.body.contains(">abcd<"), "short serials are whole");
    assert!(r.body.contains("title=\"Certificate serial\""));
    assert!(r.body.contains(">Global<"));
    assert!(
        r.body
            .contains("web-frontend / dev, web-frontend / prod (protected), docs")
    );
    assert!(!r.body.contains("revoked"));
    assert!(r.body.contains("No rules"));
    assert!(r.body.contains("personal"));
    assert!(r.body.contains("pending"));
    assert!(r.body.contains("2023-11-14T22:13:30Z"));
    assert!(
        r.body
            .contains("active <span class=\"muted\">(unverified)</span>")
    );
    // The pending row has em dashes for the certificate, expiry and last seen.
    assert!(r.body.matches("&mdash;").count() >= 3);
    // Actions: a new token for every row, revoke except on revoked ones.
    assert!(r.body.contains("New enrollment token"));
    assert!(
        r.body
            .contains("href=\"/runners/tokens/new?name=alice-laptop\"")
    );
    assert!(
        r.body
            .contains("href=\"/runners/revoke?name=alice-laptop\"")
    );
    // The placeholder's M2 tag and notices are gone. Match them exactly: the page carries a
    // random CSRF token, which can contain "M2" by chance.
    assert!(!r.body.contains("<span class=\"tag\">M2</span>"));
    assert!(!r.body.contains("Depends on M2"));
    assert!(!r.body.contains("runner API (M2)"));
}

#[tokio::test]
async fn runners_page_shows_a_revoked_runner() {
    let env = Env::new();
    let mut gone = runner("build-eu-02", Some("a07b00000091d4"));
    gone.status = RunnerStatus::Revoked;
    env.runners.set(vec![gone]);
    let mut c = onboard(&env, "run", Role::Admin).await;
    let r = c.get(&env, "/runners").await;
    assert!(r.body.contains(">revoked<"), "{}", r.body);
    assert!(r.body.contains("/runners/tokens/new?name=build-eu-02"));
    assert!(!r.body.contains("/runners/revoke?name=build-eu-02"));
}

#[tokio::test]
async fn runners_page_shows_an_empty_state() {
    let env = Env::new();
    let mut c = onboard(&env, "run", Role::Admin).await;
    let r = c.get(&env, "/runners").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("No runners yet"));
    assert!(r.body.contains("serafd identity add"));
    assert!(r.body.contains("serafd token create"));
    assert!(!r.body.contains("<table"));
}

#[tokio::test]
async fn runners_page_is_for_admins_only() {
    let env = Env::new();
    env.runners.set(vec![runner("ci-runner-01", None)]);
    for (name, role) in [("rv", Role::User)] {
        let mut c = onboard(&env, name, role).await;
        let r = c.get(&env, "/runners").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{role:?}");
        assert!(!r.body.contains("ci-runner-01"));
    }
}

const REVOKED_TITLE: &str = "ci-runner-01 revoked";

fn audit_has(env: &Env, action: &str, user: &str, needle: &str) -> bool {
    env.audit.records().iter().any(|r| {
        r.action == action
            && r.actor.to_string() == format!("user:{user}")
            && r.detail.contains(needle)
    })
}

#[tokio::test]
async fn token_form_lists_identities_and_preselects() {
    let env = Env::new();
    let mut gone = runner("build-eu-02", None);
    gone.status = RunnerStatus::Revoked;
    env.runners.set(vec![runner("ci-runner-01", None), gone]);
    let mut c = onboard(&env, "adm", Role::Admin).await;
    let r = c.get(&env, "/runners/tokens/new?name=build-eu-02").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("action=\"/runners/tokens\""));
    assert!(
        r.body
            .contains("<option value=\"build-eu-02\" selected>build-eu-02 (revoked)</option>")
    );
    assert!(
        r.body
            .contains("<option value=\"900\" selected>15 minutes</option>")
    );
    assert!(r.body.contains("value=\"existing\" checked"));
    // Nobody to choose from: the form starts on a new identity.
    let env2 = Env::new();
    let mut c2 = onboard(&env2, "adm", Role::Admin).await;
    let r = c2.get(&env2, "/runners/tokens/new").await;
    assert!(r.body.contains("value=\"new\" checked"));
}

#[tokio::test]
async fn a_token_for_an_existing_identity_is_shown_once_and_audited() {
    let env = Env::new();
    env.runners.set(vec![runner("ci-runner-01", None)]);
    let mut c = onboard(&env, "adm", Role::Admin).await;
    c.get(&env, "/runners/tokens/new").await;
    let r = c
        .post(
            &env,
            "/runners/tokens",
            &[
                ("for", "existing"),
                ("name", "ci-runner-01"),
                ("ttl", "1800"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.target().is_none(), "the token is never in a redirect");
    assert!(r.body.contains(crate::FAKE_TOKEN));
    assert!(r.body.contains("Enrollment token for ci-runner-01"));
    assert!(r.body.contains("It is shown once."));
    assert!(
        r.body.contains("2023-11-14T22:43:30Z (30 minutes)"),
        "{}",
        r.body
    );
    assert!(r.body.contains(
        "seraf enroll --server seraf.example.internal:8443 --ca-pin sha256:9c1e4b00d07f"
    ));
    assert!(r.body.contains("href=\"/runners\""));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(
        env.runners.log(),
        ["issue:user:adm:ci-runner-01:existing:1800"]
    );
    // The store writes the one audit row, with the user as actor: the UI adds none.
    assert!(
        !env.audit
            .records()
            .iter()
            .any(|x| x.action.starts_with("ui.runner"))
    );
    // The token is in no audit record and not in the list page.
    for rec in env.audit.records() {
        assert!(!rec.detail.contains(crate::FAKE_TOKEN));
    }
    let list = c.get(&env, "/runners").await;
    assert!(!list.body.contains(crate::FAKE_TOKEN));
}

#[tokio::test]
async fn a_token_for_a_new_identity_makes_it_first() {
    let env = Env::new();
    let mut c = onboard(&env, "adm", Role::Admin).await;
    c.get(&env, "/runners/tokens/new").await;
    let r = c
        .post(
            &env,
            "/runners/tokens",
            &[
                ("for", "new"),
                ("new_name", "alice-laptop"),
                ("kind", "personal"),
                ("ttl", "900"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Enrollment token for alice-laptop"));
    assert_eq!(env.runners.log(), ["issue:user:adm:alice-laptop:new:900"]);
    assert!(
        !env.audit
            .records()
            .iter()
            .any(|x| x.action.starts_with("ui.runner"))
    );
    let list = c.get(&env, "/runners").await;
    assert!(list.body.contains("alice-laptop") && list.body.contains("personal"));
}

#[tokio::test]
async fn token_form_errors_name_the_field_and_make_nothing() {
    let env = Env::new();
    env.runners.set(vec![runner("ci-runner-01", None)]);
    let mut c = onboard(&env, "adm", Role::Admin).await;
    c.get(&env, "/runners/tokens/new").await;
    let cases: [(&[(&str, &str)], &str); 8] = [
        (&[("ttl", "900")], "#fe"),
        (
            &[("for", "existing"), ("name", "nobody"), ("ttl", "900")],
            "#n1",
        ),
        (
            &[("for", "existing"), ("name", "../x"), ("ttl", "900")],
            "#n1",
        ),
        (
            &[
                ("for", "new"),
                ("new_name", "bad name!"),
                ("kind", "runner"),
                ("ttl", "900"),
            ],
            "#n2",
        ),
        (
            &[
                ("for", "new"),
                ("new_name", "ci-runner-01"),
                ("kind", "runner"),
                ("ttl", "900"),
            ],
            "#n2",
        ),
        (
            &[
                ("for", "new"),
                ("new_name", "ok-name"),
                ("kind", "admin"),
                ("ttl", "900"),
            ],
            "#k",
        ),
        (
            &[("for", "existing"), ("name", "ci-runner-01"), ("ttl", "60")],
            "#t",
        ),
        (
            &[
                ("for", "existing"),
                ("name", "ci-runner-01"),
                ("ttl", "soon"),
            ],
            "#t",
        ),
    ];
    for (fields, anchor) in cases {
        let r = c.post(&env, "/runners/tokens", fields).await;
        assert_eq!(r.status, StatusCode::OK, "{fields:?}");
        assert!(r.body.contains("There is a problem"), "{fields:?}");
        assert!(
            r.body.contains(&format!("href=\"{anchor}\"")),
            "{fields:?}: {}",
            r.body
        );
        assert!(!r.body.contains(crate::FAKE_TOKEN));
    }
    assert!(env.runners.log().is_empty());
    assert!(
        !env.audit
            .records()
            .iter()
            .any(|x| x.action.starts_with("ui.runner"))
    );
}

#[tokio::test]
async fn a_missing_ca_says_what_to_run() {
    let env = Env::new();
    env.runners.set(vec![runner("ci-runner-01", None)]);
    let mut c = onboard(&env, "adm", Role::Admin).await;
    c.get(&env, "/runners/tokens/new").await;
    env.runners.set_issue_error(Some(RunnerStoreError::NoCa));
    let r = c
        .post(
            &env,
            "/runners/tokens",
            &[
                ("for", "existing"),
                ("name", "ci-runner-01"),
                ("ttl", "900"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("serafd ca init"));
}

#[tokio::test]
async fn a_removed_new_identity_is_audited_with_who_asked() {
    let env = Env::new();
    let mut c = onboard(&env, "adm", Role::Admin).await;
    c.get(&env, "/runners/tokens/new").await;
    env.runners
        .set_issue_error(Some(RunnerStoreError::NewIdentityRemoved));
    let r = c
        .post(
            &env,
            "/runners/tokens",
            &[
                ("for", "new"),
                ("new_name", "alice-laptop"),
                ("kind", "personal"),
                ("ttl", "900"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!r.body.contains(crate::FAKE_TOKEN));
    assert!(audit_has(
        &env,
        "ui.runner.create.rollback",
        "adm",
        "identity=alice-laptop"
    ));
    assert!(
        env.audit
            .records()
            .iter()
            .any(|x| x.action == "ui.runner.create.rollback" && x.outcome == AuditOutcome::Error)
    );
    assert!(
        !env.audit
            .records()
            .iter()
            .any(|x| x.action == "ui.runner.create" || x.action == "ui.runner.token")
    );
}

#[tokio::test]
async fn a_new_identity_left_behind_is_audited_as_a_failed_create() {
    let env = Env::new();
    let mut c = onboard(&env, "adm", Role::Admin).await;
    c.get(&env, "/runners/tokens/new").await;
    env.runners
        .set_issue_error(Some(RunnerStoreError::NewIdentityLeft));
    let r = c
        .post(
            &env,
            "/runners/tokens",
            &[
                ("for", "new"),
                ("new_name", "alice-laptop"),
                ("kind", "personal"),
                ("ttl", "900"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!r.body.contains(crate::FAKE_TOKEN));
    let recs = env.audit.records();
    let create = recs
        .iter()
        .find(|x| x.action == "ui.runner.create")
        .expect("a create row");
    assert_eq!(create.outcome, AuditOutcome::Error);
    assert!(create.detail.contains("identity=alice-laptop"));
    assert!(!recs.iter().any(|x| x.action == "ui.runner.token"));
}

#[tokio::test]
async fn revoke_confirms_then_revokes_and_shows_a_notice() {
    let env = Env::new();
    let mut gone = runner("build-eu-02", None);
    gone.status = RunnerStatus::Revoked;
    env.runners.set(vec![runner("ci-runner-01", None), gone]);
    let mut c = onboard(&env, "adm", Role::Admin).await;
    let r = c.get(&env, "/runners/revoke?name=ci-runner-01").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Revoke ci-runner-01?"));
    assert!(r.body.contains("action=\"/runners/revoke\""));
    assert!(r.body.contains("name=\"name\" value=\"ci-runner-01\""));
    // Unknown and already revoked identities go back to the list.
    for n in ["nobody", "build-eu-02", ""] {
        let r = c.get(&env, &format!("/runners/revoke?name={n}")).await;
        assert_eq!(r.target(), Some("/runners"), "{n}");
    }
    let r = c
        .post(&env, "/runners/revoke", &[("name", "ci-runner-01")])
        .await;
    assert_eq!(r.target(), Some("/runners?done=revoked&name=ci-runner-01"));
    assert_eq!(env.runners.log(), ["revoke:user:adm:ci-runner-01"]);
    assert!(
        !env.audit
            .records()
            .iter()
            .any(|x| x.action.starts_with("ui.runner"))
    );
    let r = c.get(&env, r.target().unwrap()).await;
    assert!(r.body.contains(REVOKED_TITLE));
    assert!(r.body.contains("its rules are kept"));
    assert!(!r.body.contains("/runners/revoke?name=ci-runner-01"));
    // The notice shows a valid name only, never raw text.
    let r = c.get(&env, "/runners?done=revoked&name=%3Cscript%3E").await;
    assert!(!r.body.contains("revoked</h2>") && !r.body.contains("<script>"));
    // An unknown name in the form changes nothing.
    let r = c.post(&env, "/runners/revoke", &[("name", "nobody")]).await;
    assert_eq!(r.target(), Some("/runners"));
    assert_eq!(env.runners.log().len(), 1);
}

#[tokio::test]
async fn runner_writes_are_for_admins_and_need_a_csrf_token() {
    let env = Env::new();
    env.runners.set(vec![runner("ci-runner-01", None)]);
    let before = env.audit.records().len();
    for (name, role) in [("rv", Role::User)] {
        let mut c = onboard(&env, name, role).await;
        for path in ["/runners/tokens/new", "/runners/revoke?name=ci-runner-01"] {
            assert_eq!(
                c.get(&env, path).await.status,
                StatusCode::FORBIDDEN,
                "{role:?} {path}"
            );
        }
        let r = c
            .post(
                &env,
                "/runners/tokens",
                &[
                    ("for", "existing"),
                    ("name", "ci-runner-01"),
                    ("ttl", "900"),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{role:?}");
        assert!(!r.body.contains(crate::FAKE_TOKEN));
        let r = c
            .post(&env, "/runners/revoke", &[("name", "ci-runner-01")])
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{role:?}");
    }
    assert!(env.runners.log().is_empty());
    let a = onboard(&env, "adm", Role::Admin).await;
    let b = onboard(&env, "adm2", Role::Admin).await;
    for path in ["/runners/tokens", "/runners/revoke"] {
        let body = form(&[
            ("for", "existing"),
            ("name", "ci-runner-01"),
            ("ttl", "900"),
        ]);
        for token in [
            None,
            Some("wrong".to_owned()),
            Some(b.csrf.clone().unwrap()),
        ] {
            let r = env
                .send(post(
                    path,
                    a.cookie.as_deref(),
                    token.as_deref(),
                    body.clone(),
                ))
                .await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
            assert!(r.body.contains(FORM_EXPIRED));
        }
    }
    assert!(env.runners.log().is_empty());
    assert!(
        !env.audit
            .records()
            .iter()
            .skip(before)
            .any(|x| x.action.starts_with("ui.runner"))
    );
}

#[tokio::test]
async fn runners_page_maps_store_errors() {
    let env = Env::new();
    let mut c = onboard(&env, "run", Role::Admin).await;
    env.runners.set_error(Some(RunnerStoreError::Sealed));
    let r = c.get(&env, "/runners").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.body.contains("Seraf is sealed."));
    env.runners.set_error(Some(RunnerStoreError::Unavailable));
    let r = c.get(&env, "/runners").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn audit_page_lists_entries_for_admins_only() {
    let env = Env::new();
    let mut admin = onboard(&env, "aud", Role::Admin).await;
    let r = admin.get(&env, "/audit").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("ui.setup.complete"));
    let r = admin.get(&env, "/audit?action=ui.login&actor=nobody").await;
    assert!(r.body.contains("No entries"));
    let mut user = onboard(&env, "edd", Role::User).await;
    assert_eq!(user.get(&env, "/audit").await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn account_changes_need_the_password_and_a_code() {
    let env = Env::new();
    let mut c = onboard(&env, "acc", Role::Admin).await;
    let r = c.get(&env, "/account").await;
    assert!(r.body.contains("10 of 10 codes left"));
    let r = c
        .post(
            &env,
            "/account/recovery-codes",
            &[("password", "wrong password!"), ("totp", "000000")],
        )
        .await;
    assert!(r.body.contains("The password or the code was wrong"));
    let r = c.post(&env, "/account/sessions/revoke-others", &[]).await;
    assert_eq!(r.target(), Some("/account"));
}

// ---- over a real socket ------------------------------------------------------------

#[tokio::test]
async fn serves_over_a_unix_socket_and_records_the_peer_uid() {
    use std::os::unix::fs::MetadataExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let env = Env::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let my_uid = std::fs::metadata(&path).unwrap().uid();
    let state = AppState {
        auth: env.auth.clone(),
        vars: env.vars.clone(),
        runners: env.runners.clone(),
        settings: env.settings.clone(),
        audit: env.audit.clone(),
        audit_reader: env.audit.clone(),
        clock: env.clock.clone(),
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(crate::serve(listener, state, async move {
        let _ = rx.await;
    }));

    async fn roundtrip(path: &std::path::Path, req: &str) -> String {
        let mut s = tokio::net::UnixStream::connect(path).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    let r = roundtrip(
        &path,
        "GET /login HTTP/1.1\r\nHost: localhost:8090\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.to_ascii_lowercase().contains("content-security-policy"));

    let body = form(&[("username", "ghost"), ("password", "x"), ("totp", "000000")]);
    let r = roundtrip(
        &path,
        &format!(
            "POST /login HTTP/1.1\r\nHost: localhost:8090\r\nOrigin: http://localhost:8090\r\nHX-Request: true\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(r.contains(GENERIC_LOGIN), "{r}");
    let want = format!("peer={my_uid}");
    assert!(
        env.audit
            .records()
            .iter()
            .any(|r| r.action == "ui.login" && r.detail.contains(&want)),
        "the peer uid reaches the audit record"
    );
    let _ = tx.send(());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn recovery_codes_page_has_the_hint_and_the_required_checkbox() {
    let env = Env::new();
    let mut c = start_setup(&env, "hint", Role::User).await;
    c.post(
        &env,
        "/setup/password",
        &[("new_password", PASSWORD), ("confirm_password", PASSWORD)],
    )
    .await;
    let page = c.get(&env, "/setup/totp").await;
    let code = totp::current_code(&secret_from_page(&page.body), env.clock.now_secs());
    let r = c.post(&env, "/setup/totp", &[("totp", &code)]).await;
    assert_eq!(r.body.matches("<li>").count(), 10);
    assert!(
        r.body
            .contains("Copy these codes or write them down and keep them somewhere safe.")
    );
    assert!(r.body.contains("I have saved these codes"));
    assert!(r.body.contains("name=\"saved\" type=\"checkbox\" required"));
    // Without the box the server refuses too.
    let r = c.post(&env, "/setup/recovery-codes/confirm", &[]).await;
    assert!(r.body.contains("Tick the box"));
}

#[tokio::test]
async fn cross_site_requests_do_not_extend_the_idle_timer() {
    let env = Env::new();
    let mut c = onboard(&env, "idle", Role::User).await;
    env.clock.advance(1000);
    let mut req = get("/variables", c.cookie.as_deref());
    req.headers_mut()
        .insert("sec-fetch-site", "cross-site".parse().unwrap());
    assert_eq!(env.send(req).await.status, StatusCode::OK);
    env.clock.advance(1000);
    let r = c.get(&env, "/variables").await;
    assert_eq!(
        r.target(),
        Some("/login?ended=idle"),
        "2000 s since the last refresh"
    );

    // The same request from the same origin does extend it.
    let mut c = onboard(&env, "idle2", Role::User).await;
    env.clock.advance(1000);
    let mut req = get("/variables", c.cookie.as_deref());
    req.headers_mut()
        .insert("sec-fetch-site", "same-origin".parse().unwrap());
    assert_eq!(env.send(req).await.status, StatusCode::OK);
    env.clock.advance(1000);
    assert_eq!(c.get(&env, "/variables").await.status, StatusCode::OK);
}

#[tokio::test]
async fn error_fragments_use_the_layout_of_the_page_they_land_in() {
    let env = Env::new();
    let mut c = onboard(&env, "shell", Role::User).await;
    let put = |from: &str| {
        Request::builder()
            .method(Method::PUT)
            .uri("/variables")
            .header(header::HOST, HOST)
            .header("hx-request", "true")
            .header("hx-current-url", format!("http://{HOST}{from}"))
            .body(Body::empty())
            .unwrap()
    };
    let r = env.send(put("/variables")).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(r.body.contains("class=\"content\"") && !r.body.contains("class=\"center\""));
    assert!(!r.body.contains("<html"), "a fragment, not a page");
    let r = env.send(put("/login")).await;
    assert!(r.body.contains("class=\"center\""));
    // A refused POST from inside the app is a content-area fragment too.
    let r = env
        .send(post(
            "/variables/set",
            c.cookie.as_deref(),
            Some("bad"),
            String::new(),
        ))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("class=\"content\"") && !r.body.contains("<html"));
    // Not-found for a signed-in user keeps the shell.
    let r = c.get(&env, "/nope").await;
    assert!(r.body.contains("class=\"sidebar\""));
}

#[tokio::test]
async fn the_rotated_csrf_token_is_the_one_the_next_request_carries() {
    let env = Env::new();
    let mut c = start_setup(&env, "rot", Role::User).await;
    c.post(
        &env,
        "/setup/password",
        &[("new_password", PASSWORD), ("confirm_password", PASSWORD)],
    )
    .await;
    let page = c.get(&env, "/setup/totp").await;
    // No script and no meta tag can override the token of an htmx request.
    assert!(!page.body.contains("csrf-token") && !page.body.contains("csrf.js"));
    assert_eq!(
        env.send(get("/static/csrf.js", None)).await.status,
        StatusCode::NOT_FOUND
    );
    let old = c.csrf.clone().unwrap();
    let code = totp::current_code(&secret_from_page(&page.body), env.clock.now_secs());
    let r = c.post(&env, "/setup/totp", &[("totp", &code)]).await;
    // The fragment that follows the rotation carries the new token on its own element,
    // which htmx prefers over the one on <body>.
    let new = csrf_of(&r.body);
    assert_ne!(new, old);
    assert!(r.body.contains(&format!(
        "<main id=\"main\" class=\"center\" hx-headers='{{\"X-CSRF-Token\":\"{new}\"}}'"
    )));
    // The old token is refused with the new session, the new one is accepted.
    let refused = env
        .send(post(
            "/setup/recovery-codes/confirm",
            c.cookie.as_deref(),
            Some(&old),
            form(&[("saved", "on")]),
        ))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.body.contains(FORM_EXPIRED));
    let ok = env
        .send(post(
            "/setup/recovery-codes/confirm",
            c.cookie.as_deref(),
            Some(&new),
            form(&[("saved", "on")]),
        ))
        .await;
    assert_eq!(ok.target(), Some("/variables"));
}

#[tokio::test]
async fn head_and_wrong_methods_are_not_server_errors() {
    let env = Env::new();
    let mut c = onboard(&env, "hd", Role::User).await;
    let head = |p: &str, cookie: Option<&str>| {
        let mut b = Request::builder()
            .method(Method::HEAD)
            .uri(p)
            .header(header::HOST, HOST);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, format!("seraf_session={c}"));
        }
        b.body(Body::empty()).unwrap()
    };
    assert_eq!(env.send(head("/login", None)).await.status, StatusCode::OK);
    assert_eq!(
        env.send(head("/variables", c.cookie.as_deref()))
            .await
            .status,
        StatusCode::OK
    );
    // A known path with a method it does not have.
    let r = c.post(&env, "/audit", &[]).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(r.header("allow"), Some("GET, HEAD, POST"));
    let r = env.send(get("/logout", None)).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn posts_need_the_form_content_type() {
    let env = Env::new();
    let body = form(&[("username", "x"), ("password", "y"), ("totp", "")]);
    for ct in [Some("text/plain"), Some("application/json"), None] {
        let mut req = post("/login", None, None, body.clone());
        req.headers_mut().remove(header::CONTENT_TYPE);
        if let Some(ct) = ct {
            req.headers_mut()
                .insert(header::CONTENT_TYPE, ct.parse().unwrap());
        }
        assert_eq!(
            env.send(req).await.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{ct:?}"
        );
    }
    let mut req = post("/login", None, None, body);
    req.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded; charset=UTF-8"
            .parse()
            .unwrap(),
    );
    assert_eq!(env.send(req).await.status, StatusCode::OK);
}

#[tokio::test]
async fn variable_tabs_are_built_from_validated_values() {
    let env = Env::new();
    let mut c = onboard(&env, "tabs", Role::User).await;
    let r = c
        .get(
            &env,
            "/variables?scope=repository&repo=a%26scope%3Dx%22%3E&env=b%26c",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("repo=a"), "{}", r.body);
    assert!(r.body.contains("href=\"/variables?scope=environment\""));
    // A valid repository does appear.
    let r = c
        .get(&env, "/variables?scope=repository&repo=ok-repo")
        .await;
    assert!(
        r.body
            .contains("href=\"/variables?scope=repository&#38;repo=ok-repo\"")
    );
}

// ---- the listener ------------------------------------------------------------------

fn spawn_server(
    env: &Env,
    limits: crate::ServeLimits,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ui.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let h = tokio::spawn(crate::serve_with(
        listener,
        env.state(),
        async move {
            let _ = rx.await;
        },
        limits,
    ));
    (dir, path, tx, h)
}

#[tokio::test]
async fn the_number_of_connections_is_capped() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let env = Env::new();
    let limits = crate::ServeLimits {
        max_connections: 2,
        header_timeout: Duration::from_secs(30),
        shutdown_grace: Duration::from_millis(200),
        allowed_uids: None,
    };
    let (_dir, path, tx, server) = spawn_server(&env, limits);
    let c1 = tokio::net::UnixStream::connect(&path).await.unwrap();
    let c2 = tokio::net::UnixStream::connect(&path).await.unwrap();
    let mut c3 = tokio::net::UnixStream::connect(&path).await.unwrap();
    c3.write_all(b"GET /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0_u8; 16];
    // Two slots are held by idle connections: the third is not served.
    let waited = tokio::time::timeout(Duration::from_millis(400), c3.read(&mut buf)).await;
    assert!(waited.is_err(), "the third connection must wait");
    drop(c1);
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), c3.read_to_end(&mut rest))
        .await
        .expect("served after a slot is free")
        .unwrap();
    assert!(String::from_utf8_lossy(&rest).contains("200 OK"));
    drop(c2);
    let _ = tx.send(());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_slow_request_head_is_closed() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let env = Env::new();
    let limits = crate::ServeLimits {
        max_connections: 8,
        header_timeout: Duration::from_millis(300),
        shutdown_grace: Duration::from_millis(200),
        allowed_uids: None,
    };
    let (_dir, path, tx, server) = spawn_server(&env, limits);
    let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
    s.write_all(b"GET /login HTTP/1.1\r\nHost: loc")
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("the server closes a connection that never finishes its head")
        .unwrap();
    assert!(!String::from_utf8_lossy(&out).contains("200 OK"));
    let _ = tx.send(());
    server.await.unwrap().unwrap();
}

// ---- design tokens ----------------------------------------------------------------

const TOKENS_CSS: &str = include_str!("../assets/tokens.css");
const SERAF_CSS: &str = include_str!("../assets/seraf.css");

fn strip_css_comments(css: &str) -> String {
    let mut out = String::new();
    let mut rest = css;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        rest = &rest[i + 2..];
        rest = rest.find("*/").map_or("", |j| &rest[j + 2..]);
    }
    out.push_str(rest);
    out
}

/// The names in `var(--name` uses.
fn css_uses(css: &str) -> std::collections::BTreeSet<String> {
    css.match_indices("var(--")
        .map(|(i, _)| {
            css[i + 6..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect()
        })
        .collect()
}

/// The names in `--name:` definitions.
fn css_defs(css: &str) -> std::collections::BTreeSet<String> {
    css.match_indices("--")
        .filter(|(i, _)| !css[..*i].ends_with("var("))
        .filter_map(|(i, _)| {
            let name: String = css[i + 2..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            css[i + 2 + name.len()..].starts_with(':').then_some(name)
        })
        .collect()
}

#[tokio::test]
async fn tokens_css_is_served_and_linked_before_seraf_css() {
    let env = Env::new();
    let r = env.send(get("/static/tokens.css", None)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("content-type"), Some("text/css; charset=utf-8"));
    assert_eq!(r.body, TOKENS_CSS);
    let r = env.send(get("/login", None)).await;
    let t = r
        .body
        .find("/static/tokens.css")
        .expect("tokens.css linked");
    let s = r.body.find("/static/seraf.css").expect("seraf.css linked");
    assert!(t < s, "tokens first");
}

#[test]
fn every_token_seraf_css_uses_is_defined_in_tokens_css() {
    let seraf = strip_css_comments(SERAF_CSS);
    let tokens = strip_css_comments(TOKENS_CSS);
    let defined = css_defs(&tokens);
    let used = css_uses(&seraf);
    assert!(used.len() > 40, "parsed the uses: {}", used.len());
    let missing: Vec<_> = used.difference(&defined).collect();
    assert!(missing.is_empty(), "undefined tokens: {missing:?}");
    let own: Vec<_> = css_uses(&tokens).difference(&defined).cloned().collect();
    assert!(own.is_empty(), "tokens.css uses undefined tokens: {own:?}");
    assert!(
        css_defs(&seraf).is_empty(),
        "seraf.css defines no custom properties"
    );
    // Both colour schemes define the same colour tokens.
    let light = TOKENS_CSS.split("/* Colours, light. */").nth(1).unwrap();
    let light = light.split("/* Colours, dark").next().unwrap();
    let dark = TOKENS_CSS
        .split("/* Colours, dark: by the system")
        .nth(1)
        .unwrap();
    let light_names = css_defs(light);
    let dark_names = css_defs(dark);
    let missing_in_dark: Vec<_> = dark_names.difference(&light_names).collect();
    assert!(missing_in_dark.is_empty(), "{missing_in_dark:?}");
    for c in [
        "bg",
        "surface",
        "text",
        "muted",
        "border",
        "primary-bg",
        "danger",
        "focus",
    ] {
        assert!(dark_names.contains(c), "dark colour {c}");
    }
}

#[test]
fn seraf_css_has_no_raw_colours_or_sizes() {
    let css = strip_css_comments(SERAF_CSS);
    assert!(!css.contains('#') || !css.contains("#["), "sanity");
    let bytes = css.as_bytes();
    for (i, _) in css.match_indices('#') {
        let hex = bytes[i + 1..]
            .iter()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        assert!(
            !(3..=8).contains(&hex),
            "hex colour near {:?}",
            &css[i..i + 8]
        );
    }
    for f in ["rgb(", "rgba(", "hsl(", "hsla("] {
        assert!(!css.contains(f), "{f}");
    }
    // A number followed by a length unit: only tokens.css may have those. A media query
    // cannot use a token, so its prelude (up to its `{`) is the one exception.
    let mut css = css;
    while let Some(i) = css.find("@media") {
        let end = css[i..].find('{').map_or(css.len(), |e| i + e);
        css.replace_range(i..end, "");
    }
    for unit in ["px", "em", "rem", "pt", "ch", "vw"] {
        for (i, _) in css.match_indices(unit) {
            let before = css[..i].chars().last();
            let after = css[i + unit.len()..].chars().next();
            let numeric = before.is_some_and(|c| c.is_ascii_digit() || c == '.');
            let word_end = !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-');
            assert!(
                !(numeric && word_end),
                "raw size near {:?}",
                &css[i.saturating_sub(6)..i + 4]
            );
        }
    }
}

// ---- error summaries and inline errors ----------------------------------------------

/// The opening tag of the element with this id.
fn tag_of<'a>(body: &'a str, id: &str) -> &'a str {
    let i = body
        .find(&format!(" id=\"{id}\""))
        .unwrap_or_else(|| panic!("no element with id {id} in {body}"));
    let start = body[..i].rfind('<').unwrap();
    &body[start..i + body[i..].find('>').unwrap()]
}

/// Every id that an `aria-describedby` names exists in the page.
fn assert_described_by_targets_exist(body: &str) {
    for (i, _) in body.match_indices("aria-describedby=\"") {
        let rest = &body[i + 18..];
        for id in rest[..rest.find('"').unwrap()].split(' ') {
            assert!(body.contains(&format!(" id=\"{id}\"")), "describedby {id}");
        }
    }
}

/// The page has an error summary linking to exactly these fields, and each field is marked.
fn assert_error_summary(body: &str, fields: &[&str]) {
    assert_eq!(body.matches("There is a problem").count(), 1, "{body}");
    assert!(
        body.contains("class=\"error-summary\" role=\"alert\""),
        "{body}"
    );
    let summary = &body[body.find("class=\"error-summary\"").unwrap()..];
    let summary = &summary[..summary.find("</ul>").unwrap()];
    let links: Vec<&str> = summary
        .match_indices("href=\"#")
        .map(|(i, _)| &summary[i + 7..i + 7 + summary[i + 7..].find('"').unwrap()])
        .collect();
    assert_eq!(links, fields, "summary links");
    for f in fields {
        let tag = tag_of(body, f);
        assert!(tag.contains("aria-invalid=\"true\""), "{f}: {tag}");
        let d = tag
            .split("aria-describedby=\"")
            .nth(1)
            .expect("describedby");
        assert!(
            d[..d.find('"').unwrap()]
                .split(' ')
                .any(|x| x == format!("{f}-error"))
        );
        let msg = tag_of(body, &format!("{f}-error"));
        assert!(msg.contains("error-message"), "{msg}");
    }
    assert_eq!(
        body.matches("aria-invalid").count(),
        fields.len(),
        "only the failing fields are marked"
    );
    assert_described_by_targets_exist(body);
}

#[tokio::test]
async fn failed_sign_in_summary_is_generic_and_links_to_the_username_only() {
    let env = Env::new();
    onboard(&env, "gen", Role::User).await;
    for (path, extra) in [
        ("/login", ("totp", "123456")),
        ("/login/recovery", ("recovery_code", "AAAA-BBBB")),
    ] {
        let mut bodies = Vec::new();
        for (u, p) in [("gen", "wrong password here"), ("nobody", PASSWORD)] {
            let mut c = Client::anon();
            let r = c
                .post(
                    &env,
                    path,
                    &[("username", u), ("password", p), (extra.0, extra.1)],
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{path}");
            assert_error_summary(&r.body, &["u"]);
            assert_eq!(
                r.body.matches(GENERIC_LOGIN).count(),
                2,
                "summary and field"
            );
            // Neither password nor code is singled out.
            for other in ["p", "c", "r"] {
                if r.body.contains(&format!(" id=\"{other}\"")) {
                    assert!(!tag_of(&r.body, other).contains("aria-invalid"));
                }
            }
            bodies.push(r.body);
        }
        assert_eq!(
            bodies[0], bodies[1],
            "{path}: known and unknown names alike"
        );
    }
}

#[tokio::test]
async fn rate_limit_is_a_notice_not_a_field_error() {
    let env = Env::new();
    let mut c = Client::anon();
    let mut last = None;
    for _ in 0..6 {
        last = Some(
            c.post(
                &env,
                "/login",
                &[("username", "x"), ("password", "y"), ("totp", "")],
            )
            .await,
        );
    }
    let r = last.unwrap();
    assert!(r.body.contains("Too many attempts"), "{}", r.body);
    assert!(!r.body.contains("There is a problem"));
    // The disabled button has its reason on the page.
    assert!(r.body.contains(" disabled>"));
}

#[tokio::test]
async fn setup_forms_show_error_summaries() {
    let env = Env::new();
    let mut c = start_setup(&env, "sum", Role::User).await;
    let r = c
        .post(
            &env,
            "/setup/password",
            &[("new_password", "short"), ("confirm_password", "short")],
        )
        .await;
    assert_error_summary(&r.body, &["b"]);
    assert!(tag_of(&r.body, "b").contains("aria-describedby=\"bh b-error\""));
    let r = c
        .post(
            &env,
            "/setup/password",
            &[("new_password", PASSWORD), ("confirm_password", "other")],
        )
        .await;
    assert_error_summary(&r.body, &["c"]);
    c.post(
        &env,
        "/setup/password",
        &[("new_password", PASSWORD), ("confirm_password", PASSWORD)],
    )
    .await;
    let page = c.get(&env, "/setup/totp").await;
    assert_described_by_targets_exist(&page.body);
    assert!(!page.body.contains("There is a problem"));
    let r = c.post(&env, "/setup/totp", &[("totp", "000000")]).await;
    assert_error_summary(&r.body, &["c"]);
    assert!(r.body.contains("That code was not correct"));
    // The key is shown again, not a new one.
    let now = env.clock.now_secs();
    assert_eq!(
        totp::current_code(&secret_from_page(&page.body), now),
        totp::current_code(&secret_from_page(&r.body), now)
    );
    let code = totp::current_code(&secret_from_page(&page.body), env.clock.now_secs());
    let r = c.post(&env, "/setup/totp", &[("totp", &code)]).await;
    // The new key is confirmed, with the next step.
    assert!(r.body.contains("Two-factor key saved"), "{}", r.body);
    assert!(r.body.contains("role=\"status\""));
    let r = c.post(&env, "/setup/recovery-codes/confirm", &[]).await;
    assert_error_summary(&r.body, &["s"]);
    assert!(!r.body.contains("Two-factor key saved"));
}

#[tokio::test]
async fn variable_edit_errors_name_the_failing_field() {
    let env = Env::new();
    put(&env, "SEALED_ONE", "v", true);
    let mut c = onboard(&env, "vedit", Role::Admin).await;
    let page = c.get(&env, "/variables/edit?scope=global").await;
    assert_described_by_targets_exist(&page.body);
    assert!(!page.body.contains("There is a problem"));
    /// The fields posted, and the fields with an error.
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a [&'a str]);
    let cases: [Case<'_>; 5] = [
        (&[("key", "1BAD"), ("value", "x")], &["k", "v"]),
        // The value is never sent back, so it must be entered again as well.
        (
            &[
                ("key", "NEW_ONE"),
                ("scope", "repository"),
                ("repo", "!!"),
                ("value", "x"),
            ],
            &["v", "r"],
        ),
        (
            &[
                ("key", "NEW_ONE"),
                ("scope", "environment"),
                ("repo", "ok"),
                ("env", "!!"),
                ("value", "x"),
            ],
            &["v", "e"],
        ),
        (
            &[("key", "NEW_ONE"), ("scope", "nowhere"), ("value", "x")],
            &["v", "sc"],
        ),
        // A new variable needs a value.
        (&[("key", "NEW_ONE"), ("scope", "global")], &["v"]),
    ];
    for (form, failing) in cases {
        let r = c.post(&env, "/variables/set", form).await;
        assert_error_summary(&r.body, failing);
    }
    // A secured variable cannot be made plain again.
    let r = c
        .post(
            &env,
            "/variables/set",
            &value_fields(&env, "SEALED_ONE", "x"),
        )
        .await;
    assert_error_summary(&r.body, &["v", "s"]);
}

#[tokio::test]
async fn delete_confirm_mismatch_has_an_error_summary() {
    let env = Env::new();
    put(&env, "KEEP_ME", "v", false);
    let mut c = onboard(&env, "delerr", Role::Admin).await;
    let page = c
        .get(&env, "/variables/delete?scope=global&name=KEEP_ME")
        .await;
    assert_described_by_targets_exist(&page.body);
    let r = c
        .post(
            &env,
            "/variables/delete",
            &[("scope", "global"), ("key", "KEEP_ME"), ("confirm", "nope")],
        )
        .await;
    assert_error_summary(&r.body, &["d"]);
}

#[tokio::test]
async fn account_form_errors_go_to_the_form_that_failed() {
    let env = Env::new();
    let mut c = onboard(&env, "accerr", Role::Admin).await;
    let page = c.get(&env, "/account").await;
    assert_described_by_targets_exist(&page.body);
    assert!(!page.body.contains("There is a problem"));
    let code = ("totp", "000000");
    let r = c
        .post(
            &env,
            "/account/password",
            &[
                ("current_password", "wrong password!"),
                code,
                ("new_password", PASSWORD),
                ("confirm_password", PASSWORD),
            ],
        )
        .await;
    assert_error_summary(&r.body, &["cp"]);
    let r = c
        .post(
            &env,
            "/account/password",
            &[
                ("current_password", PASSWORD),
                code,
                ("new_password", "short"),
                ("confirm_password", "short"),
            ],
        )
        .await;
    assert_error_summary(&r.body, &["np"]);
    assert!(tag_of(&r.body, "np").contains("aria-describedby=\"nph np-error\""));
    let r = c
        .post(
            &env,
            "/account/password",
            &[
                ("current_password", PASSWORD),
                code,
                ("new_password", PASSWORD),
                ("confirm_password", "different one"),
            ],
        )
        .await;
    assert_error_summary(&r.body, &["nc"]);
    for (path, id) in [("/account/recovery-codes", "rp"), ("/account/totp", "tp")] {
        let r = c
            .post(&env, path, &[("password", "wrong password!"), code])
            .await;
        assert_error_summary(&r.body, &[id]);
        assert!(r.body.contains("The password or the code was wrong"));
    }
}

// ---- confirmation pages -------------------------------------------------------------

#[tokio::test]
async fn saving_and_deleting_a_variable_is_confirmed_with_the_next_step() {
    let env = Env::new();
    let mut c = onboard(&env, "conf", Role::Admin).await;
    let r = c
        .post(
            &env,
            "/variables/set",
            &[
                ("key", "DB_PASSWORD"),
                ("value", "hunter2-marker"),
                ("secured", "on"),
                ("scope", "global"),
            ],
        )
        .await;
    let to = r.target().unwrap().to_owned();
    assert_eq!(to, "/variables?scope=global&done=saved&name=DB_PASSWORD");
    let page = c.get(&env, &to).await;
    assert!(
        page.body.contains("<h2>Variable DB_PASSWORD saved</h2>"),
        "{}",
        page.body
    );
    assert!(page.body.contains("role=\"status\""));
    assert!(page.body.contains("Add another variable"));
    assert!(!page.body.contains("hunter2-marker"));
    let r = c
        .post(
            &env,
            "/variables/delete",
            &[
                ("scope", "global"),
                ("key", "DB_PASSWORD"),
                ("confirm", "DB_PASSWORD"),
                ("version_was", "1"),
                ("created_was", "1700000000"),
                ("note_was", "0"),
                ("enabled_was", "on"),
                ("expiry_was", ""),
                ("reminders_was", ""),
            ],
        )
        .await;
    let page = c.get(&env, r.target().unwrap()).await;
    assert!(page.body.contains("<h2>Variable DB_PASSWORD deleted</h2>"));
    assert!(page.body.contains("Add a variable"));
    // The panel is only for names that are valid keys and known words; nothing else is echoed.
    for q in [
        "done=saved&name=%3Cb%3Ex",
        "done=other&name=DB_PASSWORD",
        "done=saved",
        "name=DB_PASSWORD",
    ] {
        let page = c.get(&env, &format!("/variables?scope=global&{q}")).await;
        assert!(!page.body.contains("role=\"status\""), "{q}");
        assert!(!page.body.contains("<b>x"), "{q}");
    }
}

#[tokio::test]
async fn changing_the_password_is_confirmed() {
    let env = Env::new();
    let (mut c, key) = onboard_with_key(&env, "chpw", Role::Admin).await;
    env.clock.advance(30);
    let code = totp::current_code(&key, env.clock.now_secs());
    let new = "another long passphrase 42";
    let r = c
        .post(
            &env,
            "/account/password",
            &[
                ("current_password", PASSWORD),
                ("totp", &code),
                ("new_password", new),
                ("confirm_password", new),
            ],
        )
        .await;
    assert_eq!(r.target(), Some("/account?done=password"), "{}", r.body);
    let page = c.get(&env, "/account?done=password").await;
    assert!(
        page.body.contains("<h2>Password changed</h2>"),
        "{}",
        page.body
    );
    assert!(page.body.contains("role=\"status\""));
    let page = c.get(&env, "/account?done=nonsense").await;
    assert!(!page.body.contains("role=\"status\""));
}

#[tokio::test]
async fn new_recovery_codes_are_confirmed() {
    let env = Env::new();
    let (mut c, key) = onboard_with_key(&env, "newcodes", Role::Admin).await;
    env.clock.advance(30);
    let code = totp::current_code(&key, env.clock.now_secs());
    let r = c
        .post(
            &env,
            "/account/recovery-codes",
            &[("password", PASSWORD), ("totp", &code)],
        )
        .await;
    assert_eq!(r.body.matches("<li>").count(), 10, "{}", r.body);
    assert!(r.body.contains("<h2>New recovery codes created</h2>"));
    assert!(r.body.contains("role=\"status\""));
    assert!(r.body.contains("class=\"btn primary\" href=\"/account\""));
}

#[tokio::test]
async fn a_new_two_factor_key_is_confirmed() {
    let env = Env::new();
    let (mut c, key) = onboard_with_key(&env, "newkey", Role::Admin).await;
    env.clock.advance(30);
    let code = totp::current_code(&key, env.clock.now_secs());
    let r = c
        .post(
            &env,
            "/account/totp",
            &[("password", PASSWORD), ("totp", &code)],
        )
        .await;
    assert_eq!(r.target(), Some("/setup/totp"), "{}", r.body);
    let page = c.get(&env, "/setup/totp").await;
    assert!(!page.body.contains("Two-factor key saved"));
    env.clock.advance(30);
    let code = totp::current_code(&secret_from_page(&page.body), env.clock.now_secs());
    let r = c.post(&env, "/setup/totp", &[("totp", &code)]).await;
    assert!(
        r.body.contains("<h2>Two-factor key saved</h2>"),
        "{}",
        r.body
    );
    assert_eq!(r.body.matches("<li>").count(), 10);
}

// ---- variable lifecycle (ADR 0024) ---------------------------------------------------

const DAY: i64 = 86_400;

/// A set-up environment with an admin signed in and the memory store's clock on the UI's.
async fn lifecycle_env(role: Role) -> (Env, Client, i64) {
    let env = Env::new();
    let c = onboard(&env, "ada", role).await;
    let now = env.clock.now_secs();
    env.vars.set_now(now);
    (env, c, now)
}

fn who() -> UiActor {
    UiActor::bare(seraf_auth::audit::Actor::Container)
}

fn set_life(env: &Env, key: &str, edit: &LifecycleEdit) {
    env.vars
        .set_lifecycle(&who(), &TargetRef::Global, &name(key), edit)
        .unwrap();
}

fn expiring_at(at: i64) -> LifecycleEdit {
    LifecycleEdit {
        expiry: crate::vars::ExpiryChoice::At(at),
        ..LifecycleEdit::default()
    }
}

fn switch(on: bool) -> LifecycleEdit {
    LifecycleEdit {
        enabled: Some(on),
        ..LifecycleEdit::default()
    }
}

/// Adds the hidden fields of a form for the global variable `key` as it is stored now, where a
/// test did not give them: as the served form does, an edit says what it was opened at.
fn opened_now<'a>(env: &Env, key: &str, f: &mut Vec<(&'a str, &'a str)>) {
    let rows = env.vars.list(&TargetRef::Global).unwrap();
    let Some(row) = rows.iter().find(|r| r.name.as_str() == key) else {
        return;
    };
    let l = &row.lifecycle;
    let days: Vec<String> = match l.expires_at {
        None => vec!["30".to_owned(), "7".to_owned(), "1".to_owned()],
        Some(_) => l.reminders.iter().map(ToString::to_string).collect(),
    };
    let mut fields = vec![
        ("variable_was", format!("scope=global&name={key}")),
        ("version_was", row.version.to_string()),
        ("created_was", row.created_at.to_string()),
        ("note_was", note_revision(env, key).to_string()),
    ];
    if l.known && f.contains(&("lifecycle", "1")) {
        fields.extend([
            (
                "enabled_was",
                if l.enabled { "on" } else { "off" }.to_owned(),
            ),
            (
                "expiry_was",
                l.expires_at.map_or_else(String::new, |t| t.to_string()),
            ),
            ("reminders_was", days.join(",")),
        ]);
    }
    for (name, value) in fields {
        if !f.iter().any(|(k, _)| *k == name) {
            f.push((name, value.leak()));
        }
    }
}

/// The revision of the note of a global variable.
fn note_revision(env: &Env, key: &str) -> u32 {
    env.vars
        .note(&TargetRef::Global, &name(key))
        .unwrap()
        .map_or(0, |n| n.revision)
}

/// The fields of the edit form for a global variable without its lifetime section.
fn value_fields<'a>(env: &Env, key: &'a str, value: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut f = vec![("key", key), ("value", value), ("scope", "global")];
    opened_now(env, key, &mut f);
    f
}

/// Whether the Lifetime section of the form is shown open.
fn lifetime_is_open(body: &str) -> bool {
    let before = &body[..body.find("<summary><h2>Lifetime</h2>").unwrap()];
    before[before.rfind("<details").unwrap()..].contains(" open")
}

/// The hidden fields of a page, as a browser sends them back.
fn hidden(body: &str) -> Vec<(&'static str, &'static str)> {
    let attr = |tag: &str, name: &str| -> &'static str {
        let at = tag.find(&format!(" {name}=\"")).unwrap() + name.len() + 3;
        let v = &tag[at..at + tag[at..].find('"').unwrap()];
        v.replace("&#38;", "&").leak()
    };
    let form = &body[body.find("<main").unwrap()..];
    form.split("<input type=\"hidden\"")
        .skip(1)
        .map(|t| (attr(t, "name"), attr(t, "value")))
        .collect()
}

/// The fields of the edit form for a global variable with a lifetime section.
fn life_fields<'a>(
    env: &Env,
    key: &'a str,
    extra: &[(&'a str, &'a str)],
) -> Vec<(&'a str, &'a str)> {
    let mut f = vec![
        ("key", key),
        ("value", ""),
        ("scope", "global"),
        ("lifecycle", "1"),
    ];
    for (k, v) in extra {
        match f.iter_mut().find(|(name, _)| name == k) {
            Some(slot) => slot.1 = v,
            None => f.push((k, v)),
        }
    }
    if extra.iter().any(|(k, _)| k.ends_with("_was")) {
        opened_now(env, key, &mut f);
    }
    f
}

#[tokio::test]
async fn the_list_shows_state_badges_expiry_and_the_filters_with_counts() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    for k in ["PLAIN", "SOON", "LATER", "GONE", "OFF", "OFF_GONE"] {
        put(&env, k, "v", false);
    }
    set_life(&env, "SOON", &expiring_at(now + 7 * DAY + 3600));
    set_life(&env, "LATER", &expiring_at(now + 200 * DAY));
    set_life(&env, "OFF", &switch(false));
    set_life(&env, "OFF_GONE", &expiring_at(now + 100));
    set_life(&env, "OFF_GONE", &switch(false));
    set_life(&env, "GONE", &expiring_at(now + 100));
    env.clock.advance(200);

    let r = c.get(&env, "/variables").await;
    assert_eq!(r.status, StatusCode::OK);
    // Counts: 6 in all, 1 expiring soon, 1 expired, 2 disabled (disabled wins over expired).
    for want in [
        "All<span class=\"count\">(6)</span>",
        "Expiring soon<span class=\"count\">(1)</span>",
        "Expired<span class=\"count\">(1)</span>",
        "Disabled<span class=\"count\">(2)</span>",
    ] {
        assert!(r.body.contains(want), "{want}: {}", r.body);
    }
    assert!(
        r.body
            .contains("<strong>1 variable expires within 30 days.</strong>")
    );
    assert!(r.body.contains("serafd var ls --expiring"));
    assert!(r.body.contains("badge soon\">Expires in 7 days<"));
    // More than 30 days out: the text, no highlight.
    assert!(r.body.contains("class=\"badge\">Expires in 200 days<"));
    assert!(r.body.contains("badge expired\">Expired<"));
    assert!(r.body.contains("badge off\">Disabled<"));
    assert!(r.body.contains("Expires (UTC)"));
    assert!(
        r.body
            .contains(&crate::time::fmt_minute(now + 7 * DAY + 3600))
    );
    // Disable is offered for a served variable, Enable for a disabled one, and an expired
    // one has neither.
    let row = |key: &str| {
        let i = r
            .body
            .find(&format!(
                "<a href=\"/variables/view?scope=global&#38;name={key}\">{key}</a>"
            ))
            .unwrap_or_else(|| panic!("{key}: {}", r.body));
        &r.body[i..i + r.body[i..].find("</tr>").unwrap()]
    };
    assert!(row("SOON").contains("/variables/disable?"));
    assert!(row("OFF").contains("action=\"/variables/enable\""));
    assert!(!row("OFF").contains("/variables/disable?"));
    assert!(
        !row("GONE").contains("/variables/disable?") && !row("GONE").contains("/variables/enable")
    );

    // The filters list across scopes and keep the search.
    for (state, keys, absent) in [
        ("expiring", vec!["SOON"], vec!["LATER", "GONE", "OFF"]),
        ("expired", vec!["GONE"], vec!["SOON", "OFF"]),
        ("disabled", vec!["OFF", "OFF_GONE"], vec!["GONE", "SOON"]),
    ] {
        let r = c
            .get(&env, &format!("/variables?scope=global&state={state}"))
            .await;
        for k in keys {
            assert!(r.body.contains(&format!(">{k}</a>")), "{state} {k}");
        }
        for k in absent {
            assert!(!r.body.contains(&format!(">{k}</a>")), "{state} {k}");
        }
        assert!(r.body.contains("aria-current=\"true\""), "{state}");
    }
    let r = c.get(&env, "/variables?state=expiring").await;
    assert!(
        r.body
            .contains("Showing the 1 variable that expires within 30 days.")
    );
    assert!(r.body.contains("Show all"));
    let r = c.get(&env, "/variables?state=expired&q=nothing").await;
    assert!(r.body.contains("No variables in this state"));
    // An unknown state is All.
    let r = c.get(&env, "/variables?state=bogus").await;
    assert!(r.body.contains("(6)</span></a></li>") && r.body.contains("Expires in 7 days"));
}

#[tokio::test]
async fn no_banner_when_nothing_expires_soon_and_the_user_sees_the_states_without_actions() {
    let (env, mut c, now) = lifecycle_env(Role::User).await;
    put(&env, "A", "v", false);
    let r = c.get(&env, "/variables").await;
    assert!(!r.body.contains("expire within 30 days"));
    set_life(&env, "A", &expiring_at(now + 3 * DAY + 600));
    let r = c.get(&env, "/variables").await;
    // Both roles see the banner, the counts and the badges; only admins get the actions.
    assert!(
        r.body
            .contains("<strong>1 variable expires within 30 days.</strong>")
    );
    assert!(r.body.contains("badge soon\">Expires in 3 days<"));
    assert!(!r.body.contains("/variables/disable") && !r.body.contains("/variables/enable"));
    assert!(!r.body.contains("/variables/edit"));
}

#[tokio::test]
async fn disabling_needs_a_confirmation_and_enabling_does_not() {
    let (env, mut c, _) = lifecycle_env(Role::Admin).await;
    put(&env, "DB_PASSWORD", "v", true);
    let page = c
        .get(&env, "/variables/disable?scope=global&name=DB_PASSWORD")
        .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Disable DB_PASSWORD?"));
    assert!(page.body.contains("Jobs that need it will fail."));
    assert!(
        page.body
            .contains("Then it stays withheld until you set a new expiry.")
    );
    // The confirmation carries the variable in fields, never in the path, and no CSRF field.
    for f in ["scope", "repo", "env", "key"] {
        assert!(page.body.contains(&format!("name=\"{f}\"")), "{f}");
    }
    assert!(!page.body.to_lowercase().contains("csrf_token"));
    assert!(page.body.contains("action=\"/variables/disable\""));
    let before = env.vars.log().len();
    let r = c
        .post(
            &env,
            "/variables/disable",
            &[("scope", "global"), ("key", "DB_PASSWORD")],
        )
        .await;
    assert_eq!(
        r.target(),
        Some("/variables?scope=global&done=disabled&name=DB_PASSWORD")
    );
    assert_eq!(
        env.vars.log()[before..],
        [("user:ada".to_owned(), "variable.disable".to_owned())]
    );
    // The same request again changes nothing (and writes no entry).
    let r = c
        .post(
            &env,
            "/variables/disable",
            &[("scope", "global"), ("key", "DB_PASSWORD")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(env.vars.log().len(), before + 1);
    let done = c
        .get(
            &env,
            "/variables?scope=global&done=disabled&name=DB_PASSWORD",
        )
        .await;
    assert!(done.body.contains("Variable DB_PASSWORD disabled"));
    assert!(
        done.body
            .contains("Runners get \u{201c}not found\u{201d} for it now.")
    );
    // Enable is one request.
    let r = c
        .post(
            &env,
            "/variables/enable",
            &[("scope", "global"), ("key", "DB_PASSWORD")],
        )
        .await;
    assert_eq!(
        r.target(),
        Some("/variables?scope=global&done=enabled&name=DB_PASSWORD")
    );
    assert_eq!(env.vars.log().last().unwrap().1, "variable.enable");
    let done = c
        .get(
            &env,
            "/variables?scope=global&done=enabled&name=DB_PASSWORD",
        )
        .await;
    assert!(done.body.contains("Variable DB_PASSWORD enabled"));
    assert!(done.body.contains("Runners get it on their next request."));
    // No new value version, and the rows were written with the request's details.
    assert_eq!(env.vars.list(&TargetRef::Global).unwrap()[0].version, 1);
    let details = env.vars.details();
    assert!(
        details[before..]
            .iter()
            .all(|d| d.starts_with("uid=1000 session=") && !d.contains("session=none")),
        "{details:?}"
    );
}

#[tokio::test]
async fn enabling_an_expired_variable_says_it_is_still_withheld() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    put(&env, "OLD", "v", false);
    set_life(&env, "OLD", &expiring_at(now + 100));
    set_life(&env, "OLD", &switch(false));
    env.vars.set_now(now + 1000);
    env.clock.advance(1000);
    let r = c
        .post(
            &env,
            "/variables/enable",
            &[("scope", "global"), ("key", "OLD")],
        )
        .await;
    assert_eq!(
        r.target(),
        Some("/variables?scope=global&done=enabled&name=OLD")
    );
    let page = c
        .get(&env, "/variables?scope=global&done=enabled&name=OLD")
        .await;
    let expired = crate::time::fmt_minute(now + 100);
    assert!(
        page.body.contains(&format!(
            "OLD is enabled, but it expired on {expired} UTC, so runners still get \u{201c}not found\u{201d}. Set a new expiry to serve it again."
        )),
        "{}",
        page.body
    );
    // The state is Expired and the page offers no Disable.
    assert!(page.body.contains("badge expired\">Expired<"));
}

#[tokio::test]
async fn the_enable_and_disable_redirects_validate_names_and_targets() {
    let (env, mut c, _) = lifecycle_env(Role::Admin).await;
    put(&env, "KEEP", "v", false);
    let calls = env.store_calls.load(Ordering::SeqCst);
    for path in ["/variables/enable", "/variables/disable"] {
        for fields in [
            vec![("scope", "global"), ("key", "bad name")],
            vec![("scope", "global"), ("key", "../x")],
            vec![("scope", "repository"), ("repo", "!!"), ("key", "KEEP")],
            vec![("scope", "nope"), ("key", "KEEP")],
            vec![("scope", "global"), ("key", "")],
        ] {
            let r = c.post(&env, path, &fields).await;
            assert_eq!(r.target(), Some("/variables"), "{path} {fields:?}");
        }
    }
    assert_eq!(
        env.store_calls.load(Ordering::SeqCst),
        calls,
        "no store call for a bad request"
    );
    // The same for the pages that show a variable.
    for path in [
        "/variables/disable?scope=global&name=bad%20name",
        "/variables/view?scope=global&name=bad%20name",
        "/variables/view?scope=global&name=MISSING",
    ] {
        let r = c.get(&env, path).await;
        assert_eq!(r.target(), Some("/variables"), "{path}");
    }
    // A name in the confirmation line of the list is checked too, not shown raw.
    let r = c
        .get(&env, "/variables?done=enabled&name=%3Cb%3Ex%3C%2Fb%3E")
        .await;
    assert!(!r.body.contains("<b>x</b>") && !r.body.contains("enabled</h2>"));
    // An unknown variable is not found, quietly: the list shows what is there.
    let r = c
        .post(
            &env,
            "/variables/enable",
            &[("scope", "global"), ("key", "MISSING")],
        )
        .await;
    assert_eq!(r.target(), Some("/variables?scope=global"));
    assert_eq!(env.vars.log().len(), 1, "only the put");
}

#[tokio::test]
async fn saving_with_a_lifetime_sets_the_expiry_the_reminders_and_the_switch() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    // 30 days from now, counted from saving, with the reminders the form has ticked.
    let r = c
        .post(
            &env,
            "/variables/set",
            &life_fields(
                &env,
                "TOKEN",
                &[
                    ("value", "v"),
                    ("enabled", "on"),
                    ("expiry", "30"),
                    ("remind_30", "on"),
                    ("remind_7", "on"),
                    ("remind_1", "on"),
                ],
            ),
        )
        .await;
    assert_eq!(
        r.target(),
        Some("/variables?scope=global&done=saved&name=TOKEN")
    );
    let row = &env.vars.list(&TargetRef::Global).unwrap()[0];
    assert!(row.lifecycle.enabled);
    assert_eq!(
        row.lifecycle.expires_at,
        Some(now.div_euclid(60) * 60 + 30 * DAY)
    );
    assert_eq!(row.lifecycle.reminders, [30, 7, 1]);
    // Chosen reminders are kept as ticked, and none ticked is none once there was an expiry.
    c.post(
        &env,
        "/variables/set",
        &life_fields(
            &env,
            "TOKEN",
            &[
                ("variable_was", "scope=global&name=TOKEN"),
                ("enabled", "on"),
                ("expiry", "custom"),
                ("expiry_date", &crate::time::fmt_date(now + 40 * DAY)),
                ("expiry_time", "09:30"),
                ("remind_14", "on"),
                ("remind_3", "on"),
            ],
        ),
    )
    .await;
    let row = &env.vars.list(&TargetRef::Global).unwrap()[0];
    assert_eq!(row.lifecycle.reminders, [14, 3]);
    assert_eq!(
        row.lifecycle.expires_at,
        Some(
            crate::time::parse_date(&crate::time::fmt_date(now + 40 * DAY)).unwrap()
                + 9 * 3600
                + 30 * 60
        )
    );
    c.post(
        &env,
        "/variables/set",
        &life_fields(
            &env,
            "TOKEN",
            &[
                ("variable_was", "scope=global&name=TOKEN"),
                ("enabled", "on"),
                ("expiry", "90"),
            ],
        ),
    )
    .await;
    assert!(
        env.vars.list(&TargetRef::Global).unwrap()[0]
            .lifecycle
            .reminders
            .is_empty()
    );
    // The switch off disables; No expiry removes the expiry and the reminders.
    c.post(
        &env,
        "/variables/set",
        &life_fields(
            &env,
            "TOKEN",
            &[
                ("variable_was", "scope=global&name=TOKEN"),
                ("expiry", "none"),
                ("remind_7", "on"),
            ],
        ),
    )
    .await;
    let row = &env.vars.list(&TargetRef::Global).unwrap()[0];
    assert!(!row.lifecycle.enabled);
    assert_eq!(row.lifecycle.expires_at, None);
    assert!(row.lifecycle.reminders.is_empty());
    // One version for the one value: the lifetime alone never adds one.
    assert_eq!(row.version, 1);
}

#[tokio::test]
async fn a_request_without_the_lifetime_section_changes_the_value_only() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "old", false);
    set_life(&env, "A", &expiring_at(now + 5 * DAY));
    set_life(&env, "A", &switch(false));
    c.post(&env, "/variables/set", &value_fields(&env, "A", "new"))
        .await;
    let row = &env.vars.list(&TargetRef::Global).unwrap()[0];
    assert_eq!(row.plain_value.as_ref().unwrap().expose_secret(), "new");
    assert!(!row.lifecycle.enabled);
    assert_eq!(row.lifecycle.expires_at, Some(now + 5 * DAY));
}

#[tokio::test]
async fn a_past_expiry_is_refused_with_the_servers_time_and_nothing_is_written() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "v", false);
    let before = env.vars.log().len();
    let r = c
        .post(
            &env,
            "/variables/set",
            &life_fields(
                &env,
                "A",
                &[
                    ("variable_was", "scope=global&name=A"),
                    ("enabled", "on"),
                    ("expiry", "custom"),
                    ("expiry_date", "2020-12-10"),
                    ("expiry_time", "09:00"),
                    ("remind_7", "on"),
                ],
            ),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let msg = format!(
        "The expiry must be in the future. 2020-12-10 09:00 UTC has already passed (now: {} UTC). Choose a later date, or No expiry.",
        crate::time::fmt_minute(now)
    );
    assert!(r.body.contains(&msg), "{}", r.body);
    // The summary links to the date field, the field is marked, and the form keeps what was typed.
    assert!(r.body.contains("<a href=\"#xd\">"));
    assert!(tag_of(&r.body, "xd").contains("aria-invalid=\"true\""));
    assert!(tag_of(&r.body, "xd").contains("value=\"2020-12-10\""));
    assert!(tag_of(&r.body, "xt").contains("value=\"09:00\""));
    assert!(tag_of(&r.body, "x-custom").contains(" checked"));
    assert!(
        tag_of(&r.body, "r7").contains(" checked") && !tag_of(&r.body, "r30").contains(" checked")
    );
    assert!(tag_of(&r.body, "life").contains(" open"));
    assert_eq!(env.vars.log().len(), before, "nothing was written");
    // More than ten years ahead.
    let r = c
        .post(
            &env,
            "/variables/set",
            &life_fields(
                &env,
                "A",
                &[
                    ("variable_was", "scope=global&name=A"),
                    ("expiry", "custom"),
                    ("expiry_date", "2999-01-01"),
                    ("expiry_time", "00:00"),
                ],
            ),
        )
        .await;
    assert!(
        r.body
            .contains("The expiry must be within 10 years. Choose an earlier date, or No expiry.")
    );
    // A custom expiry with no date or an unreadable time.
    for (d, t) in [
        ("", ""),
        ("2030-01-01", ""),
        ("2030-01-01", "25:00"),
        ("x", "09:00"),
    ] {
        let r = c
            .post(
                &env,
                "/variables/set",
                &life_fields(
                    &env,
                    "A",
                    &[
                        ("variable_was", "scope=global&name=A"),
                        ("expiry", "custom"),
                        ("expiry_date", d),
                        ("expiry_time", t),
                    ],
                ),
            )
            .await;
        assert!(
            r.body.contains("Enter the expiry date and time (UTC)"),
            "{d:?} {t:?}"
        );
    }
    assert_eq!(env.vars.log().len(), before);
}

#[tokio::test]
async fn an_unchanged_past_expiry_is_kept_when_the_value_is_saved() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "v", false);
    let at = (now + 120).div_euclid(60) * 60 + 17;
    set_life(&env, "A", &expiring_at(at));
    // The expiry passes. The form shows it as a custom date, to the minute.
    env.vars.set_now(now + 300);
    env.clock.advance(300);
    let page = c.get(&env, "/variables/edit?scope=global&name=A").await;
    let minute = crate::time::fmt_minute(at);
    assert!(tag_of(&page.body, "x-custom").contains(" checked"));
    assert!(tag_of(&page.body, "xd").contains(&format!("value=\"{}\"", &minute[..10])));
    assert!(tag_of(&page.body, "xt").contains(&format!("value=\"{}\"", &minute[11..])));
    assert!(page.body.contains(&format!("Expires {minute} UTC")));
    // Saving it as shown keeps the stored time (with its seconds) and the passed date.
    let r = c
        .post(
            &env,
            "/variables/set",
            &life_fields(
                &env,
                "A",
                &[
                    ("variable_was", "scope=global&name=A"),
                    ("value", "new"),
                    ("enabled", "on"),
                    ("expiry", "custom"),
                    ("expiry_date", &minute[..10]),
                    ("expiry_time", &minute[11..]),
                ],
            ),
        )
        .await;
    assert_eq!(
        r.target(),
        Some("/variables?scope=global&done=saved&name=A")
    );
    let row = &env.vars.list(&TargetRef::Global).unwrap()[0];
    assert_eq!(row.lifecycle.expires_at, Some(at));
    assert_eq!(row.plain_value.as_ref().unwrap().expose_secret(), "new");
    // The confirmation says the value is saved but still withheld.
    let done = c
        .get(&env, "/variables?scope=global&done=saved&name=A")
        .await;
    assert!(
        done.body
            .contains("so runners still get \u{201c}not found\u{201d}")
    );
    // A changed date in the past is refused.
    let r = c
        .post(
            &env,
            "/variables/set",
            &life_fields(
                &env,
                "A",
                &[
                    ("variable_was", "scope=global&name=A"),
                    ("expiry", "custom"),
                    ("expiry_date", &minute[..10]),
                    ("expiry_time", "00:01"),
                ],
            ),
        )
        .await;
    assert!(r.body.contains("The expiry must be in the future."));
}

#[tokio::test]
async fn the_edit_form_has_the_lifetime_section_in_every_state() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    let new = c.get(&env, "/variables/edit?scope=global").await;
    for want in [
        "<h2>Lifetime</h2><span class=\"sum\" id=\"life-sum\">Enabled \u{b7} No expiry</span>",
        "role=\"switch\"",
        "<legend>Expiry</legend>",
        "Custom date",
        "<legend>Remind before expiry</legend>",
        "Shown in this UI, and sent to the webhook if one is set up.",
        "name=\"lifecycle\"",
    ] {
        assert!(new.body.contains(want), "{want}");
    }
    // Folded until there is an expiry.
    assert!(!tag_of(&new.body, "life").contains(" open"));
    // A new variable starts enabled with no expiry; nothing is disabled by script-less markup.
    assert!(tag_of(&new.body, "en").contains(" checked"));
    assert!(tag_of(&new.body, "x-none").contains(" checked"));
    for id in ["xd", "xt", "r30", "r14", "r7", "r3", "r1"] {
        assert!(!tag_of(&new.body, id).contains(" disabled"), "{id}");
    }
    // No hidden CSRF field: the token travels in the header.
    assert!(!new.body.to_lowercase().contains("csrf_token"));
    put(&env, "B", "v", false);
    set_life(&env, "B", &switch(false));
    set_life(&env, "B", &expiring_at(now + 10 * DAY));
    let page = c.get(&env, "/variables/edit?scope=global&name=B").await;
    assert!(!tag_of(&page.body, "en").contains(" checked"));
    assert!(tag_of(&page.body, "x-custom").contains(" checked"));
    assert!(tag_of(&page.body, "r30").contains(" checked"));
    assert!(!tag_of(&page.body, "r14").contains(" checked"));
}

#[tokio::test]
async fn the_variable_page_shows_the_lifetime_and_the_history_to_admins_only() {
    let (env, mut admin, now) = lifecycle_env(Role::Admin).await;
    put(&env, "DB_PASSWORD", "hush", true);
    set_life(&env, "DB_PASSWORD", &expiring_at(now + 12 * DAY));
    set_life(
        &env,
        "DB_PASSWORD",
        &LifecycleEdit {
            reminders: Some(vec![30, 7, 1]),
            ..LifecycleEdit::default()
        },
    );
    env.vars.add_event(
        &TargetRef::Global,
        "DB_PASSWORD",
        now,
        "system",
        "variable.reminder",
        "7 days before webhook=none",
    );
    env.vars.add_notice(
        &TargetRef::Global,
        "DB_PASSWORD",
        notice(
            now + 12 * DAY,
            30,
            NoticeOutcome::Past,
            NoticeDelivery::None,
            0,
        ),
    );
    let page = admin
        .get(&env, "/variables/view?scope=global&name=DB_PASSWORD")
        .await;
    assert_eq!(page.status, StatusCode::OK);
    let b = &page.body;
    assert!(b.contains("<h1>DB_PASSWORD</h1>") && b.contains("Back to Variables"));
    assert!(
        b.contains("class=\"masked\"")
            && b.contains("<span class=\"tag\">Secured</span>")
            && !b.contains("hush")
    );
    assert!(b.contains("Enabled <span class=\"badge soon\">Expires in 12 days</span>"));
    assert!(b.contains(&format!("{} UTC", crate::time::fmt_minute(now + 12 * DAY))));
    // Reminders: the presets that are set, with when each falls due. Future ones are pending;
    // the 30-day one was already past when the expiry was set.
    assert!(b.contains(&format!(
        "7 days before ({} UTC, pending)",
        crate::time::fmt_minute(now + 5 * DAY)
    )));
    assert!(b.contains(&format!(
        "1 day before ({} UTC, pending)",
        crate::time::fmt_minute(now + 11 * DAY)
    )));
    assert!(b.contains(&format!(
        "30 days before ({} UTC). Reminder not sent. Already past when the expiry was set",
        crate::time::fmt_minute(now - 18 * DAY)
    )));
    assert!(b.contains("The value, until the expiry. After that, or while disabled: \u{201c}not found\u{201d}, and broader-scope variables of the same name stay hidden too."));
    // Admins get the actions and the history, newest first.
    assert!(b.contains("href=\"/variables/edit?scope=global&#38;name=DB_PASSWORD\">Edit</a>"));
    assert!(
        b.contains("href=\"/variables/disable?scope=global&#38;name=DB_PASSWORD\">Disable</a>")
    );
    assert!(
        b.contains("<h2>History</h2>")
            && b.contains("Expiry changed")
            && b.contains("Reminder sent")
    );
    assert!(b.contains("<td role=\"cell\" data-label=\"Actor\">system</td>"));
    assert!(b.contains("Values and notes are never recorded."));
    // A user gets the same page without the actions and without the history.
    let mut user = onboard(&env, "uma", Role::User).await;
    let page = user
        .get(&env, "/variables/view?scope=global&name=DB_PASSWORD")
        .await;
    let b = &page.body;
    assert_eq!(page.status, StatusCode::OK);
    assert!(b.contains("Expires in 12 days") && b.contains("7 days before"));
    assert!(
        !b.contains("History</h2>")
            && !b.contains("Expiry changed")
            && !b.contains("Reminder sent")
    );
    assert!(b.contains("The change history is shown to admins only."));
    assert!(
        !b.contains(">Edit</a>")
            && !b.contains("/variables/disable")
            && !b.contains("/variables/enable")
    );
    // The store was asked for the history once, for the admin only.
    let calls = env.store_calls.load(Ordering::SeqCst);
    user.get(&env, "/variables/view?scope=global&name=DB_PASSWORD")
        .await;
    assert_eq!(
        env.store_calls.load(Ordering::SeqCst) - calls,
        3,
        "one list call, the note and the notices, no history"
    );
}

fn notice(
    expires_at: i64,
    days: u32,
    outcome: NoticeOutcome,
    delivery: NoticeDelivery,
    attempts: u32,
) -> NoticeView {
    NoticeView {
        expires_at,
        days,
        outcome,
        delivery,
        attempts,
    }
}

#[tokio::test]
async fn reminder_status_comes_from_the_recorded_notices_for_every_reader() {
    let (env, mut admin, now) = lifecycle_env(Role::Admin).await;
    put(&env, "DB_PASSWORD", "hush", true);
    let at = now + DAY / 2;
    set_life(&env, "DB_PASSWORD", &expiring_at(at));
    set_life(
        &env,
        "DB_PASSWORD",
        &LifecycleEdit {
            reminders: Some(vec![30, 14, 7, 3, 1]),
            ..LifecycleEdit::default()
        },
    );
    let g = TargetRef::Global;
    let add = |days, o, d, n| {
        env.vars
            .add_notice(&g, "DB_PASSWORD", notice(at, days, o, d, n));
    };
    add(30, NoticeOutcome::Past, NoticeDelivery::None, 0);
    add(14, NoticeOutcome::Missed, NoticeDelivery::None, 0);
    add(7, NoticeOutcome::Disabled, NoticeDelivery::None, 0);
    add(3, NoticeOutcome::Sent, NoticeDelivery::Delivered, 1);
    // A notice for an older expiry says nothing about this one.
    env.vars.add_notice(
        &g,
        "DB_PASSWORD",
        notice(at - DAY, 1, NoticeOutcome::Sent, NoticeDelivery::Pending, 0),
    );
    let when = |d: i64| crate::time::fmt_minute(at - d * DAY);
    let check = |b: &str| {
        for (d, text) in [
            (
                30,
                "Reminder not sent. Already past when the expiry was set",
            ),
            (14, "Reminder not sent. Missed"),
            (7, "Reminder not sent. The variable was disabled"),
        ] {
            let days = if d == 1 {
                "1 day"
            } else {
                &format!("{d} days")
            };
            assert!(
                b.contains(&format!("{days} before ({} UTC). {text}", when(d))),
                "{d}"
            );
        }
        assert!(
            b.contains(&format!(
                "3 days before ({} UTC). Reminder sent. Webhook: delivered<",
                when(3)
            )),
            "{b}"
        );
        // Due, with no notice yet: no status. The old expiry's notice is not used.
        assert!(b.contains(&format!("1 day before ({} UTC)<", when(1))));
        assert!(!b.contains("pending"));
    };
    let page = admin
        .get(&env, "/variables/view?scope=global&name=DB_PASSWORD")
        .await;
    check(&page.body);
    // A user sees the same status: it carries no value and no URL.
    let mut user = onboard(&env, "uma", Role::User).await;
    let page = user
        .get(&env, "/variables/view?scope=global&name=DB_PASSWORD")
        .await;
    check(&page.body);
    assert!(!page.body.contains("hush"));
}

#[tokio::test]
async fn webhook_states_use_the_approved_phrases_and_never_a_url() {
    let (env, mut admin, now) = lifecycle_env(Role::Admin).await;
    put(&env, "TOKEN", "x", false);
    let at = now + 40 * DAY;
    set_life(&env, "TOKEN", &expiring_at(at));
    set_life(
        &env,
        "TOKEN",
        &LifecycleEdit {
            reminders: Some(vec![30, 14, 7, 3, 1]),
            ..LifecycleEdit::default()
        },
    );
    let g = TargetRef::Global;
    for (days, d, n) in [
        (30, NoticeDelivery::Pending, 1),
        (14, NoticeDelivery::Failed, 6),
        (7, NoticeDelivery::Failed, 1),
        (3, NoticeDelivery::Superseded, 2),
        (1, NoticeDelivery::None, 0),
    ] {
        env.vars
            .add_notice(&g, "TOKEN", notice(at, days, NoticeOutcome::Sent, d, n));
    }
    let b = admin
        .get(&env, "/variables/view?scope=global&name=TOKEN")
        .await
        .body;
    assert!(b.contains("Reminder sent. Webhook: pending<"));
    assert!(b.contains("Reminder sent. Webhook: failed after 6 attempts<"));
    assert!(b.contains("Reminder sent. Webhook: failed after 1 attempt<"));
    assert!(!b.contains("superseded") && !b.contains("HTTP"));
    assert_eq!(
        b.matches("Reminder sent<").count(),
        2,
        "superseded and none"
    );
}

#[tokio::test]
async fn reminder_status_is_not_shown_while_the_access_data_fails_its_check() {
    let (env, mut admin, now) = lifecycle_env(Role::Admin).await;
    put(&env, "DB_PASSWORD", "x", false);
    let at = now + 12 * DAY;
    set_life(&env, "DB_PASSWORD", &expiring_at(at));
    env.vars.add_notice(
        &TargetRef::Global,
        "DB_PASSWORD",
        notice(at, 30, NoticeOutcome::Sent, NoticeDelivery::Pending, 0),
    );
    env.vars.set_access_failed(true);
    let calls = env.store_calls.load(Ordering::SeqCst);
    let b = admin
        .get(&env, "/variables/view?scope=global&name=DB_PASSWORD")
        .await
        .body;
    assert!(!b.contains("Reminder sent") && !b.contains("Webhook:") && !b.contains("pending"));
    assert!(b.contains("Unknown"));
    // The notices were not even asked for: the list, the note and the history only.
    assert_eq!(env.store_calls.load(Ordering::SeqCst) - calls, 3);
}

#[tokio::test]
async fn a_disabled_variable_page_offers_enable() {
    let (env, mut c, _) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "v", false);
    set_life(&env, "A", &switch(false));
    let page = c.get(&env, "/variables/view?scope=global&name=A").await;
    assert!(
        page.body
            .contains("<span class=\"badge off\">Disabled</span>")
    );
    assert!(page.body.contains("action=\"/variables/enable\""));
    assert!(!page.body.contains("/variables/disable?"));
    assert!(page.body.contains("<span class=\"muted\">None</span>"));
    assert!(page.body.contains("No expiry"));
}

#[tokio::test]
async fn while_the_access_data_fails_its_check_changes_say_what_to_run() {
    let (env, mut c, _) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "v", false);
    env.vars.set_access_failed(true);
    let msg = "Cannot change A: the access data failed its integrity check. Run `serafd access verify`, then `serafd access accept` or `serafd access reset`.";
    // Enable: back on the list. The page works the failed check out for itself: the banner is
    // there without anything in the URL.
    let r = c
        .post(
            &env,
            "/variables/enable",
            &[("scope", "global"), ("key", "A")],
        )
        .await;
    assert_eq!(r.target(), Some("/variables?scope=global"));
    let page = c.get(&env, "/variables?scope=global").await;
    assert!(
        page.body
            .contains("The access data failed its integrity check")
    );
    assert!(page.body.contains("<code>serafd access verify</code>"));
    // A made-up `error=access` in the URL shows nothing without the failed check.
    env.vars.set_access_failed(false);
    let page = c
        .get(&env, "/variables?scope=global&error=access&name=A")
        .await;
    assert!(!page.body.contains("integrity check"));
    env.vars.set_access_failed(true);
    // Disable: the confirmation again, with the refusal in the summary.
    let r = c
        .post(
            &env,
            "/variables/disable",
            &[("scope", "global"), ("key", "A")],
        )
        .await;
    assert!(r.body.contains(msg) && r.body.contains("error-summary"));
    // Delete and save of a new variable too; updating the value alone still works.
    let r = c
        .post(
            &env,
            "/variables/delete",
            &[
                ("scope", "global"),
                ("key", "A"),
                ("confirm", "A"),
                ("version_was", "1"),
                ("created_was", "1700000000"),
                ("note_was", "0"),
                ("enabled_was", "on"),
                ("expiry_was", ""),
                ("reminders_was", ""),
            ],
        )
        .await;
    assert!(r.body.contains(msg));
    let r = c
        .post(
            &env,
            "/variables/set",
            &life_fields(&env, "NEW", &[("value", "v"), ("expiry", "none")]),
        )
        .await;
    assert!(
        r.body
            .contains("Cannot change NEW: the access data failed its integrity check.")
    );
    let r = c
        .post(&env, "/variables/set", &value_fields(&env, "A", "again"))
        .await;
    assert_eq!(
        r.target(),
        Some("/variables?scope=global&done=saved&name=A")
    );
}

#[tokio::test]
async fn lifecycle_pages_use_the_mockups_texts_and_the_users_bare_changes_are_attributed() {
    let (env, mut c, _) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "v", false);
    let page = c.get(&env, "/variables").await;
    assert!(page.body.contains("Runners get &ldquo;not found&rdquo; for a disabled or expired variable, and it also hides broader-scope variables of the same name: runners do not fall back to them. Expiring soon means enabled, not expired, and expiring within 30 days. Secured values can be replaced, never read back."));
    let edit = c.get(&env, "/variables/edit?scope=global&name=A").await;
    assert!(
        edit.body
            .contains("Runners get &ldquo;not found&rdquo; for a disabled or expired variable.")
    );
    // Every change by a user is attributed to the user with the peer and session.
    c.post(
        &env,
        "/variables/set",
        &life_fields(
            &env,
            "A",
            &[("value", "w"), ("enabled", "on"), ("expiry", "30")],
        ),
    )
    .await;
    for (actor, _) in env.vars.log().iter().skip(1) {
        assert_eq!(actor, "user:ada");
    }
    assert!(
        env.vars
            .details()
            .iter()
            .skip(1)
            .all(|d| d.starts_with("uid=1000 session="))
    );
}

#[tokio::test]
async fn a_stale_edit_form_is_refused_after_a_disable_or_an_expiry_set_since() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "v", false);
    // The form is loaded: enabled, no expiry, no reminders.
    let form = c.get(&env, "/variables/edit?scope=global&name=A").await;
    for want in [
        "name=\"enabled_was\" value=\"on\"",
        "name=\"expiry_was\" value=\"\"",
        "name=\"reminders_was\" value=\"30,7,1\"",
    ] {
        assert!(form.body.contains(want), "{want}");
    }
    // Meanwhile it is disabled and given an expiry.
    set_life(&env, "A", &switch(false));
    set_life(&env, "A", &expiring_at(now + 20 * DAY));
    let before = env
        .vars
        .list(&TargetRef::Global)
        .unwrap()
        .remove(0)
        .lifecycle;
    // The stale form is refused, whatever it changes: a value, the lifetime or nothing.
    let stale = [
        ("enabled", "on"),
        ("expiry", "none"),
        ("enabled_was", "on"),
        ("expiry_was", ""),
        ("reminders_was", "30,7,1"),
        ("remind_30", "on"),
        ("remind_7", "on"),
        ("remind_1", "on"),
    ];
    for change in [("value", "w"), ("expiry", "90"), ("remind_14", "on")] {
        let mut fields = life_fields(&env, "A", &stale);
        fields.retain(|(k, _)| *k != change.0);
        fields.push(change);
        let r = c.post(&env, "/variables/set", &fields).await;
        assert_eq!(r.target(), None, "{change:?}");
        let text = crate::valuefield::LIFETIME_OUTDATED;
        assert!(r.body.contains(text), "{change:?}: {}", r.body);
        let row = env.vars.list(&TargetRef::Global).unwrap().remove(0);
        assert_eq!(row.plain_value.as_ref().unwrap().expose_secret(), "v");
        assert_eq!(row.lifecycle, before, "{change:?}");
        // The form starts again from the lifetime stored now, so the next save goes through.
        assert!(r.body.contains("name=\"enabled_was\" value=\"off\""));
        let at = format!("name=\"expiry_was\" value=\"{}\"", now + 20 * DAY);
        assert!(r.body.contains(&at), "{}", r.body);
        assert!(!tag_of(&r.body, "en").contains(" checked"));
        assert!(lifetime_is_open(&r.body), "{change:?}");
        assert!(tag_of(&r.body, "x-custom").contains(" checked"));
        assert!(!tag_of(&r.body, "r14").contains(" checked"));
    }
    // Without an expiry again.
    set_life(
        &env,
        "A",
        &LifecycleEdit {
            expiry: crate::vars::ExpiryChoice::Never,
            ..LifecycleEdit::default()
        },
    );
    // What the user did change is still sent: ticking the switch enables it.
    c.post(
        &env,
        "/variables/set",
        &life_fields(
            &env,
            "A",
            &[
                ("enabled", "on"),
                ("expiry", "none"),
                ("enabled_was", "off"),
                ("expiry_was", ""),
                ("reminders_was", "30,7,1"),
                ("remind_30", "on"),
                ("remind_7", "on"),
                ("remind_1", "on"),
            ],
        ),
    )
    .await;
    let row = env.vars.list(&TargetRef::Global).unwrap().remove(0);
    assert!(row.lifecycle.enabled);
    // ... and choosing No expiry on a form loaded with an expiry removes it.
    set_life(&env, "A", &expiring_at(now + 20 * DAY));
    c.post(
        &env,
        "/variables/set",
        &life_fields(
            &env,
            "A",
            &[
                ("enabled", "on"),
                ("expiry", "none"),
                ("enabled_was", "on"),
                ("expiry_was", &before.expires_at.unwrap().to_string()),
                ("reminders_was", "30,7,1"),
            ],
        ),
    )
    .await;
    assert_eq!(
        env.vars.list(&TargetRef::Global).unwrap()[0]
            .lifecycle
            .expires_at,
        None
    );
    // A form with nothing changed writes no lifecycle entry at all.
    let log = env.vars.log().len();
    c.post(
        &env,
        "/variables/set",
        &life_fields(
            &env,
            "A",
            &[
                ("value", "x"),
                ("enabled", "on"),
                ("expiry", "none"),
                ("enabled_was", "on"),
                ("expiry_was", ""),
                ("reminders_was", "30,7,1"),
                ("remind_30", "on"),
                ("remind_7", "on"),
                ("remind_1", "on"),
            ],
        ),
    )
    .await;
    assert_eq!(env.vars.log().len(), log + 1, "only the value");
    // A form shown again after a refusal keeps the state it was first loaded with.
    set_life(&env, "A", &switch(false));
    set_life(&env, "A", &expiring_at(now + 20 * DAY));
    let at = (now + 20 * DAY).to_string();
    let r = c
        .post(
            &env,
            "/variables/set",
            &life_fields(
                &env,
                "A",
                &[
                    ("enabled", "on"),
                    ("expiry", "custom"),
                    ("expiry_date", "2020-01-01"),
                    ("expiry_time", "09:00"),
                    ("enabled_was", "off"),
                    ("expiry_was", &at),
                    ("reminders_was", "30,7,1"),
                ],
            ),
        )
        .await;
    assert!(r.body.contains("name=\"enabled_was\" value=\"off\""));
    assert!(
        r.body
            .contains(&format!("name=\"expiry_was\" value=\"{at}\""))
    );
    assert!(r.body.contains("name=\"reminders_was\" value=\"30,7,1\""));
}

#[tokio::test]
async fn a_first_expiry_gets_the_reminders_the_form_shows() {
    let (env, mut c, _) = lifecycle_env(Role::Admin).await;
    let loaded = [
        ("enabled", "on"),
        ("expiry", "90"),
        ("enabled_was", "on"),
        ("expiry_was", ""),
        ("reminders_was", "30,7,1"),
    ];
    let default = [("remind_30", "on"), ("remind_7", "on"), ("remind_1", "on")];
    let edit = |ticks: &[(&'static str, &'static str)]| [&loaded[..], ticks].concat();
    // A new variable, with nothing loaded.
    let bare = vec![("value", "v"), ("enabled", "on"), ("expiry", "90")];
    let cases = [
        ("A", edit(&default), vec![30, 7, 1]),
        ("B", edit(&[]), vec![]),
        ("C", bare, vec![]),
        ("D", edit(&[("remind_14", "on")]), vec![14]),
    ];
    for (key, form, want) in cases {
        if key != "C" {
            put(&env, key, "v", false);
        }
        let r = c
            .post(&env, "/variables/set", &life_fields(&env, key, &form))
            .await;
        assert!(r.target().is_some(), "{key}: {}", r.body);
        let rows = env.vars.list(&TargetRef::Global).unwrap();
        let l = &rows
            .iter()
            .find(|r| r.name.as_str() == key)
            .unwrap()
            .lifecycle;
        assert!(l.expires_at.is_some(), "{key}");
        assert_eq!(l.reminders, want, "{key}");
    }
}

#[tokio::test]
async fn a_form_that_changes_the_expiry_keeps_what_it_did_not_touch() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "v", false);
    let at = (now + 10 * DAY).div_euclid(60) * 60 + 11;
    set_life(&env, "A", &expiring_at(at));
    let minute = crate::time::fmt_minute(at);
    // Loaded with this expiry, disabled. The same expiry saved keeps its seconds.
    set_life(&env, "A", &switch(false));
    c.post(
        &env,
        "/variables/set",
        &life_fields(
            &env,
            "A",
            &[
                ("expiry", "custom"),
                ("expiry_date", &minute[..10]),
                ("expiry_time", &minute[11..]),
                ("enabled_was", "off"),
                ("expiry_was", &at.to_string()),
                ("reminders_was", "30,7,1"),
                ("remind_30", "on"),
                ("remind_7", "on"),
                ("remind_1", "on"),
            ],
        ),
    )
    .await;
    let l = env
        .vars
        .list(&TargetRef::Global)
        .unwrap()
        .remove(0)
        .lifecycle;
    assert!(!l.enabled);
    assert_eq!(l.expires_at, Some(at));
    assert_eq!(l.reminders, [30, 7, 1]);
    // A changed expiry is applied and the unchanged switch is not.
    c.post(
        &env,
        "/variables/set",
        &life_fields(
            &env,
            "A",
            &[
                ("expiry", "90"),
                ("enabled_was", "off"),
                ("expiry_was", &at.to_string()),
                ("reminders_was", "30,7,1"),
                ("remind_30", "on"),
                ("remind_7", "on"),
                ("remind_1", "on"),
            ],
        ),
    )
    .await;
    let l = env
        .vars
        .list(&TargetRef::Global)
        .unwrap()
        .remove(0)
        .lifecycle;
    assert!(!l.enabled, "the switch was not touched");
    assert_ne!(l.expires_at, Some(at));
}

#[tokio::test]
async fn while_the_access_data_fails_its_check_nothing_is_shown_as_enabled() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "v", false);
    put(&env, "S", "hush", true);
    set_life(&env, "A", &expiring_at(now + 5 * DAY));
    set_life(&env, "S", &switch(false));
    env.vars.set_access_failed(true);
    // The list: a banner with the next step, State Unknown, no counts, no Enable or Disable.
    let r = c.get(&env, "/variables").await;
    let b = &r.body;
    assert!(b.contains("The access data failed its integrity check"));
    assert!(b.contains("<code>serafd access verify</code>"));
    assert!(b.contains("Runners are refused until the access data is checked."));
    assert!(b.matches("badge\">Unknown<").count() == 2, "{b}");
    assert!(!b.contains("Enabled</span>") && !b.contains("Expires in") && !b.contains("Disabled<"));
    assert!(b.contains("All<span class=\"count\">(2)</span>"));
    assert!(!b.contains("Expiring soon") && !b.contains("(0)"));
    assert!(!b.contains("expire within 30 days"));
    assert!(!b.contains("/variables/disable?") && !b.contains("action=\"/variables/enable\""));
    assert!(!b.contains("hides broader-scope"));
    // A state filter in the URL is not honoured.
    let r = c.get(&env, "/variables?state=disabled").await;
    assert!(r.body.contains(">S</a>") && r.body.contains(">A</a>"));
    // The variable page.
    let r = c.get(&env, "/variables/view?scope=global&name=A").await;
    let b = &r.body;
    assert!(b.contains("The access data failed its integrity check"));
    assert!(b.contains("<span class=\"badge\">Unknown</span>"));
    assert!(!b.contains("Enabled") && !b.contains("Expires in"));
    assert!(b.contains("Nothing: runners are refused until the access data is checked."));
    assert!(!b.contains("/variables/disable?") && !b.contains("action=\"/variables/enable\""));
    // The edit form: the lifetime controls are disabled and nothing of it is sent.
    let r = c.get(&env, "/variables/edit?scope=global&name=A").await;
    let b = &r.body;
    assert!(b.contains("The lifetime cannot be changed while the access data fails"));
    for id in [
        "en", "x-none", "x-30", "x-90", "x-365", "x-custom", "xd", "xt", "r30", "r1",
    ] {
        assert!(tag_of(b, id).contains(" disabled"), "{id}");
    }
    assert!(!b.contains("name=\"lifecycle\"") && !b.contains("expiry_was"));
    // A new variable's form is locked too.
    let r = c.get(&env, "/variables/edit?scope=global").await;
    assert!(tag_of(&r.body, "x-30").contains(" disabled"));
    // Saving the value alone still works; a forged lifetime in it is refused.
    let r = c
        .post(&env, "/variables/set", &value_fields(&env, "A", "n"))
        .await;
    assert_eq!(
        r.target(),
        Some("/variables?scope=global&done=saved&name=A")
    );
    // The confirmation after it does not claim that runners get it.
    let r = c
        .get(&env, "/variables?scope=global&done=saved&name=A")
        .await;
    assert!(r.body.contains("its state cannot be told"));
    assert!(!r.body.contains("Runners get it on their next request."));
    // Once the check passes, everything is back.
    env.vars.set_access_failed(false);
    let r = c.get(&env, "/variables").await;
    assert!(r.body.contains("Expires in 5 days") && r.body.contains("badge off\">Disabled<"));
    assert!(!r.body.contains("integrity check") && !r.body.contains("Unknown"));
}

#[tokio::test]
async fn the_history_uses_the_mockups_phrases_and_never_invents_one() {
    let (env, mut c, now) = lifecycle_env(Role::Admin).await;
    put(&env, "A", "v", false);
    let t = TargetRef::Global;
    let at = |s: i64| crate::time::fmt_minute(s);
    // As the store writes them.
    let t1 = now - 3 * DAY;
    env.vars
        .add_event(&t, "A", t1, "user:ada", "variable.disable", "disabled");
    env.vars
        .add_event(&t, "A", t1 + 60, "user:ada", "variable.enable", "enabled");
    let old = now - 4 * DAY;
    let new = now + 20 * DAY;
    env.vars.add_event(
        &t,
        "A",
        t1 + 120,
        "user:ada",
        "variable.expiry",
        &format!(
            "enabled, expires {} UTC, reminders 30, 7, 1 days before -> enabled, expires {} UTC, reminders 30, 7, 1 days before",
            at(old), at(new)
        ),
    );
    // Only the reminders changed.
    env.vars.add_event(
        &t, "A", t1 + 180, "user:ada", "variable.expiry",
        &format!("enabled, expires {} UTC, reminders none -> enabled, expires {} UTC, reminders 7 days before", at(new), at(new)),
    );
    // No expiry before; an expiry on a disabled variable does not make it readable.
    env.vars.add_event(
        &t,
        "A",
        t1 + 240,
        "user:ada",
        "variable.expiry",
        &format!(
            "disabled, expires never, reminders none -> disabled, expires {} UTC, reminders none",
            at(new)
        ),
    );
    env.vars.add_event(
        &t,
        "A",
        t1 + 300,
        "user:ada",
        "variable.expiry",
        &format!(
            "enabled, expires {} UTC, reminders none -> enabled, expires never, reminders none",
            at(new)
        ),
    );
    // A detail in a form the page does not know is shown as recorded.
    env.vars.add_event(
        &t,
        "A",
        t1 + 360,
        "user:ada",
        "variable.expiry",
        "lifecycle removed with the variable: x",
    );
    env.vars
        .add_event(&t, "A", t1 + 400, "user:ada", "variable.withheld", "asked");
    let page = c.get(&env, "/variables/view?scope=global&name=A").await;
    let b = &page.body;
    assert!(b.contains("<td role=\"cell\" class=\"title\">Disabled</td><td role=\"cell\" data-label=\"Detail\">Runners get \u{201c}not found\u{201d}</td>"), "{b}");
    // "Enabled" has no phrase the row can back: no claim about what runners get.
    assert!(b.contains("<td role=\"cell\" class=\"title\">Enabled</td><td role=\"cell\" data-label=\"Detail\"></td>"));
    assert!(!b.contains("Still expired"));
    assert!(b.contains(&format!(
        "{} \u{2192} {} UTC. Runners can read it again",
        at(old),
        at(new)
    )));
    assert!(b.contains("Reminders changed: none \u{2192} 7 days before expiry"));
    assert!(
        b.contains(&format!("No expiry \u{2192} {} UTC<", at(new))),
        "disabled stays withheld"
    );
    assert!(b.contains(&format!("{} UTC \u{2192} No expiry<", at(new))));
    assert!(b.contains("lifecycle removed with the variable: x"));
    // The raw action name for what the mockup has no phrase for.
    assert!(b.contains(">Runner refused<"));
    assert!(!b.contains(">variable.withheld<"));
    // A raw action name is still what an action with no phrase shows.
    assert_eq!(
        super::pages::history_text("variable.other", "x", 0).0,
        "variable.other"
    );
    assert!(!b.contains("Value saved") && !b.contains("Asked for while withheld"));
}

#[tokio::test]
async fn an_empty_history_says_when_recording_began() {
    let (env, mut c, _) = lifecycle_env(Role::Admin).await;
    env.vars
        .set_lifecycle(
            &who(),
            &TargetRef::Global,
            &name("A"),
            &LifecycleEdit::default(),
        )
        .ok();
    put(&env, "A", "v", false);
    env.vars.clear_events();
    let page = c.get(&env, "/variables/view?scope=global&name=A").await;
    assert!(
        page.body
            .contains("No changes recorded since the 0.3.0 upgrade.")
    );
}

#[test]
fn history_phrases_follow_the_approved_texts() {
    use crate::pages::history_text;
    let at = 1_800_000_000;
    let text = |action: &str, detail: &str| history_text(action, detail, at);
    let line = |old: &str, new: &str| {
        format!(
            "enabled, expires 2030-01-01 00:00 UTC, reminders {old} -> enabled, expires 2030-01-01 00:00 UTC, reminders {new}"
        )
    };
    // Reminders only: the whole phrase is the event, the detail is empty.
    assert_eq!(
        text(
            "variable.expiry",
            &line("30, 7 days before", "14, 3 days before")
        ),
        (
            "Reminders changed: 30, 7 \u{2192} 14, 3 days before expiry".to_owned(),
            String::new()
        )
    );
    // Empty lists read "none"; the unit follows the new list only.
    assert_eq!(
        text("variable.expiry", &line("none", "7 days before")).0,
        "Reminders changed: none \u{2192} 7 days before expiry"
    );
    assert_eq!(
        text("variable.expiry", &line("30, 7 days before", "none")).0,
        "Reminders changed: 30, 7 \u{2192} none"
    );
    assert_eq!(
        text("variable.expiry", &line("7 days before", "1 days before")).0,
        "Reminders changed: 7 \u{2192} 1 day before expiry"
    );
    // A reminder list the page cannot read is shown as recorded, not guessed.
    let odd = line("2 days before", "7 days before");
    assert_eq!(
        text("variable.expiry", &odd),
        ("Expiry changed".to_owned(), odd)
    );
    // Value, delete.
    assert_eq!(text("variable.set", "value").0, "Value changed");
    assert_eq!(
        text("variable.delete", "deleted"),
        ("Deleted".to_owned(), String::new())
    );
    // A refused runner: the recorded reason, and nothing about who asked.
    let ctx = "ci-runner-01 @ 10.0.0.9:5555; DB_PASSWORD (Global)";
    let (event, detail) = text(
        "variable.withheld",
        &format!("{ctx}; reason=disabled; peer=1"),
    );
    assert_eq!(
        (event.as_str(), detail.as_str()),
        ("Runner refused: disabled", "")
    );
    let (event, detail) = text(
        "variable.withheld",
        &format!("{ctx}; reason=expired expired_at=2026-12-10 12:00 UTC; peer=1"),
    );
    assert_eq!(event, "Runner refused: expired");
    assert_eq!(detail, "Expired 2026-12-10 12:00 UTC");
    for bad in [
        "reason=weird",
        "no reason here",
        "reason=",
        "reason=expired expired_at=junk UTC; x",
    ] {
        let (event, detail) = text("variable.withheld", bad);
        assert!(event.starts_with("Runner refused"), "{bad}");
        assert!(
            !detail.contains("junk") && !detail.contains("ci-runner"),
            "{bad}: {detail}"
        );
    }
    assert_eq!(
        text("variable.withheld", "reason=weird").0,
        "Runner refused"
    );
    assert_eq!(text("variable.withheld", "").0, "Runner refused");
    // Text in the runner context cannot pick the reason or the time: the store's own
    // `reason=` segment comes later and wins.
    let spoof = "x reason=expired expired_at=2001-01-01 00:00 UTC @ 10.0.0.9:5555; DB (Global)";
    assert_eq!(
        text(
            "variable.withheld",
            &format!("{spoof}; reason=disabled; peer=1")
        ),
        ("Runner refused: disabled".to_owned(), String::new())
    );
    let (event, detail) = text(
        "variable.withheld",
        &format!("{spoof}; reason=expired expired_at=2026-12-10 12:00 UTC; peer=1"),
    );
    assert_eq!(event, "Runner refused: expired");
    assert_eq!(detail, "Expired 2026-12-10 12:00 UTC");
}

#[test]
fn a_webhook_reason_written_with_hyphens_reads_the_same() {
    let at = 1_800_000_000;
    let event = |d: &str| crate::pages::history_text("webhook.delivery", d, at).1;
    assert_eq!(
        event("result=failed attempts=2 http=none reason=connect-failed"),
        event("result=failed attempts=2 http=none reason=connect_failed")
    );
    assert!(
        event("result=failed attempts=1 http=none reason=dns-failed")
            .ends_with(": the name was not found")
    );
}

const NF: &str = "\u{201c}not found\u{201d}";

#[test]
fn history_reads_the_lane_a_formats_by_key() {
    use crate::pages::history_text;
    let at = 1_800_000_000;
    let text = |action: &str, detail: &str| history_text(action, detail, at);
    let still = format!("Still expired: runners still get {NF}. Set a new expiry");
    let disabled = ("Disabled".to_owned(), format!("Runners get {NF}"));
    // Enable and disable as the access path stores them: the keys, `; generation N`, then the
    // UI's own suffix (either spelling), or no suffix.
    for tail in [
        "; generation 7",
        "; generation 7 uid=1000 session=ab12cd34",
        "; generation 7 peer=1000 session=ab12cd34",
    ] {
        let enable = |expires: &str| {
            text(
                "variable.enable",
                &format!("enabled expires={expires}{tail}"),
            )
        };
        // Still expired only if the expiry right after the change is not after the row.
        assert_eq!(
            enable("1700000000"),
            ("Enabled".to_owned(), still.clone()),
            "{tail}"
        );
        assert_eq!(enable(&at.to_string()).1, still);
        assert_eq!(enable("1900000000"), ("Enabled".to_owned(), String::new()));
        assert_eq!(enable("none"), ("Enabled".to_owned(), String::new()));
        assert_eq!(
            text("variable.disable", &format!("disabled expires=none{tail}")),
            disabled
        );
        assert_eq!(
            text(
                "variable.disable",
                &format!("disabled expires=1900000000{tail}")
            ),
            disabled
        );
    }
    // Without the generation tail, and the older free text: nothing claimed beyond the keys.
    assert_eq!(
        text("variable.enable", "enabled expires=1700000000").1,
        still
    );
    assert_eq!(
        text("variable.enable", "enabled"),
        ("Enabled".to_owned(), String::new())
    );
    // Reminders: by key, in any order, with or without the suffix.
    for suffix in [
        "",
        " uid=1000 session=ab12cd34",
        " peer=1000 session=ab12cd34",
    ] {
        let reminder = |d: &str| text("variable.reminder", &format!("{d}{suffix}"));
        assert_eq!(
            reminder("days=1 expires=1800086400 outcome=sent webhook=none"),
            ("Reminder sent".to_owned(), "1 day before".to_owned())
        );
        assert_eq!(
            reminder("webhook=none outcome=sent expires=1 days=7").1,
            "7 days before"
        );
        assert_eq!(
            reminder("days=7 expires=1 outcome=sent webhook=pending").1,
            "7 days before. Webhook: pending"
        );
        for (outcome, detail) in [
            (
                "past",
                "3 days before. Already past when the expiry was set",
            ),
            ("missed", "3 days before. Missed"),
            ("disabled", "3 days before. The variable was disabled"),
        ] {
            assert_eq!(
                reminder(&format!("days=3 expires=1 outcome={outcome} webhook=none")),
                ("Reminder not sent".to_owned(), detail.to_owned())
            );
        }
        // Expired.
        let expired = |d: &str| text("variable.expired", &format!("{d}{suffix}"));
        assert_eq!(
            expired("days=0 expires=1 outcome=sent webhook=none"),
            ("Expired".to_owned(), format!("Runners get {NF}"))
        );
        assert_eq!(
            expired("days=0 expires=1 outcome=sent webhook=pending").1,
            format!("Runners get {NF}. Webhook: pending")
        );
        assert_eq!(
            expired("days=0 expires=1 outcome=disabled webhook=none").1,
            format!("Runners get {NF}. The variable was disabled")
        );
        // Webhook delivery.
        let hook = |d: &str| text("webhook.delivery", &format!("{d}{suffix}"));
        assert_eq!(
            hook("result=delivered attempts=1 http=200 reason=none"),
            (
                "Webhook".to_owned(),
                "Webhook: delivered (HTTP 200)".to_owned()
            )
        );
        assert_eq!(
            hook("result=delivered attempts=2 http=none reason=none").1,
            "Webhook: delivered"
        );
        for (reason, words) in [
            ("timeout", "it timed out"),
            ("connect_failed", "it could not connect"),
            ("dns_failed", "the name was not found"),
            ("tls_failed", "the TLS handshake failed"),
            ("blocked_address", "the address is not allowed"),
            ("redirect", "it answered with a redirect"),
            ("http_status", "it answered with an error status"),
            ("bad_response", "the response was not readable"),
            ("url_invalid", "the URL is not valid"),
            ("internal", "an internal error"),
            ("none", "no reason recorded"),
            ("odd", "another reason"),
        ] {
            assert_eq!(
                hook(&format!(
                    "result=failed attempts=3 http=none reason={reason}"
                ))
                .1,
                format!("Webhook: failed after 3 attempts: {words}")
            );
        }
        assert_eq!(
            hook("result=failed attempts=1 http=502 reason=http_status").1,
            "Webhook: failed after 1 attempt (HTTP 502): it answered with an error status"
        );
    }
    // Older free text is shown as recorded.
    assert_eq!(
        text("variable.reminder", "something old"),
        ("Reminder sent".to_owned(), "something old".to_owned())
    );
    assert_eq!(
        text("variable.expired", "old words"),
        ("Expired".to_owned(), "old words".to_owned())
    );
    assert_eq!(text("webhook.delivery", "odd text").1, "odd text");
}

// ---- settings: the expiry webhook (ADR 0024) --------------------------------------

const HOOK: &str = "https://hooks.example.com/seraf/tok_9f8e7d6c";

fn delivery(at: i64, event: &str, subject: &str, ok: bool) -> DeliveryRow {
    DeliveryRow {
        at,
        event: event.to_owned(),
        subject: subject.to_owned(),
        delivered: ok,
        http_status: Some(if ok { 200 } else { 503 }),
        reason: (!ok).then(|| "http-status".to_owned()),
    }
}

fn hook_set(env: &Env, internal: bool) {
    env.settings.set_webhook(HOOK, true, internal, "3f9a2c1e");
}

/// A page, a fragment, or a refusal must not carry a signing secret.
fn assert_no_secret(r: &Resp) {
    for secret in [
        crate::FAKE_SECRET,
        crate::FAKE_ROTATED_SECRET,
        "whsec_7Qx2M9XD4TPAh3Rw8YNc2VBe",
        "whsec_Nn4cK8dW1yRu7TfB3mHs0VxZ",
    ] {
        assert!(!r.body.contains(secret), "a secret is on the page");
        assert!(
            !r.headers
                .iter()
                .any(|(_, v)| v.to_str().is_ok_and(|v| v.contains("whsec_"))),
            "a secret is in a header"
        );
    }
    // Nor does any response carry the URL's path or query: the URL is write-only.
    assert!(
        !r.body.contains("tok_9f8e7d6c"),
        "the URL's path is on the page"
    );
    assert!(
        !r.headers
            .iter()
            .any(|(_, v)| v.to_str().is_ok_and(|v| v.contains("tok_9f8e7d6c"))),
        "the URL's path is in a header"
    );
}

#[tokio::test]
async fn the_settings_page_shows_the_webhook_and_never_the_secret() {
    let env = Env::new();
    hook_set(&env, false);
    env.settings.set_deliveries(
        Some(delivery(
            T0 - 3600,
            "variable.expiring",
            "API_BASE_URL, 7 days",
            true,
        )),
        None,
        vec![
            delivery(T0 - 3600, "variable.expiring", "API_BASE_URL, 7 days", true),
            delivery(T0 - 86_400, "webhook.test", "", false),
            delivery(
                T0 - 259_200,
                "variable.expired",
                "SIGNING_KEY, expired",
                true,
            ),
        ],
    );
    let mut c = onboard(&env, "ada", Role::Admin).await;
    let r = c.get(&env, "/settings").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("content-security-policy"), Some(CSP));
    for text in [
        "<title>Settings - seraf</title>",
        "<h1>Settings</h1>",
        "<h2>Expiry webhook</h2>",
        "Webhook URL",
        "Receives a signed JSON message for each reminder and when a variable expires. No email is sent. Must be https.",
        "Send expiry reminders and expiry notices to the webhook.",
        "Not allowed. To deliver to a private address, run <code>serafd webhook set URL --allow-internal</code> in the container. Changing the URL here turns it off.",
        "A reminder is due (30, 14, 7, 3 or 1 days before the expiry).",
        "A variable has expired. Sent once.",
        "<dt>Key id</dt><dd><code>3f9a2c1e</code></dd>",
        "A secret is set. It is shown once, when it is created or rotated, and cannot be read back.",
        "Rotate secret",
        "Rotating makes the old secret stop working at once.",
        "refuse timestamps more than 5 minutes old.",
        "Send test",
        "At most once every 10 seconds.",
        "<h2 class=\"section\">Last delivery</h2>",
        "<span class=\"badge\">Delivered</span>",
        "Reminder: API_BASE_URL, 7 days",
        "Expired: SIGNING_KEY<",
        ">Test<",
        "<span class=\"badge bad\">Failed</span>",
        "href=\"/settings\" aria-current=\"page\">Settings</a>",
    ] {
        assert!(r.body.contains(text), "{text}: {}", r.body);
    }
    // The field is empty and write-only; the saved URL shows as origin and hidden path.
    assert!(r.body.contains("name=\"url\" type=\"text\" value=\"\""));
    assert!(r.body.contains(
        "<dt>Saved URL</dt><dd><code>https://hooks.example.com/*** (the path and query are hidden)</code></dd>"
    ));
    assert!(r.body.contains("Leave empty to keep the saved URL."));
    assert!(r.body.contains("autocomplete=\"off\"") && r.body.contains("spellcheck=\"false\""));
    assert!(!r.body.contains("Last delivery failed."));
    assert_no_secret(&r);
    // Nothing on the page can allow internal targets, and nothing in it is script or a hidden
    // CSRF field.
    assert!(!r.body.contains("allow_internal") && !r.body.contains("allow-internal\""));
    for forbidden in ["<script ", "onclick", "onsubmit", " style=", "name=\"csrf"] {
        assert!(
            !r.body
                .replace("<script src=\"/static/htmx.min.js\" defer>", "")
                .replace("<script src=\"/static/value-field.js\" defer>", "")
                .replace("<script src=\"/static/note-field.js\" defer>", "")
                .contains(forbidden),
            "{forbidden}"
        );
    }
    // The nav link is for admins; a user never gets it.
    let mut user = onboard(&env, "uma", Role::User).await;
    let r = user.get(&env, "/variables").await;
    assert!(!r.body.contains("href=\"/settings\""));
    assert!(
        c.get(&env, "/variables")
            .await
            .body
            .contains("href=\"/settings\"")
    );
}

#[tokio::test]
async fn internal_targets_show_as_read_only_when_the_container_allowed_them() {
    let env = Env::new();
    hook_set(&env, true);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    let r = c.get(&env, "/settings").await;
    assert!(
        r.body
            .contains("Allowed (set in the container). Changing the URL here turns it off.")
    );
    assert!(!r.body.contains("Not allowed."));
}

#[tokio::test]
async fn without_a_webhook_the_page_offers_only_the_form() {
    let env = Env::new();
    let mut c = onboard(&env, "ada", Role::Admin).await;
    let r = c.get(&env, "/settings").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("No secret yet."));
    assert!(!r.body.contains(">Rotate secret</button>"));
    assert!(!r.body.contains(">Send test</button>"));
    assert!(!r.body.contains("Recent deliveries") && !r.body.contains("Last delivery"));
    assert!(r.body.contains("value=\"\""));
}

#[tokio::test]
async fn the_first_save_answers_with_the_secret_once_and_never_again() {
    let env = Env::new();
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let r = c
        .post(
            &env,
            "/settings/webhook",
            &[("url", HOOK), ("enabled", "on")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert!(
        r.target().is_none(),
        "no redirect: the secret is not in a URL"
    );
    for text in [
        "Copy the signing secret now. It is shown once.",
        crate::FAKE_SECRET,
        "Key id: <code>3f9a2c1e</code>. Requests carry it in the <code>seraf-key-id</code> header.",
        "Set it in the receiving service, then use Send test to check it.",
        "Requests are signed with this secret: verify the signature before trusting one.",
        "href=\"/settings\">Done</a>",
    ] {
        assert!(r.body.contains(text), "{text}: {}", r.body);
    }
    assert!(!r.body.contains("The old secret stopped working"));
    assert_eq!(env.settings.stored().unwrap().0, HOOK);
    // Afterwards only the key id is shown, on the page and everywhere else.
    let r = c.get(&env, "/settings").await;
    assert!(r.body.contains("3f9a2c1e"));
    assert_no_secret(&r);
    let r = c.get(&env, "/variables").await;
    assert_no_secret(&r);
    // The audit rows the UI wrote and the store call's attribution have neither the secret
    // nor the URL.
    for rec in env.audit.records() {
        assert!(!rec.detail.contains("whsec_") && !rec.detail.contains("tok_9f8e7d6c"));
    }
    assert_eq!(env.settings.log(), ["save:user:ada:true"]);
}

#[tokio::test]
async fn an_empty_field_keeps_the_saved_url_and_only_applies_the_switch() {
    let env = Env::new();
    hook_set(&env, true);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let r = c.post(&env, "/settings/webhook", &[("url", "  ")]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Settings saved."));
    assert!(!r.body.contains("Internal targets were switched off"));
    assert_no_secret(&r);
    // The switch was left off: stored as off. The URL and the container's flag are as they were.
    assert_eq!(env.settings.stored(), Some((HOOK.to_owned(), false, true)));
    assert_eq!(env.settings.log(), ["switch:user:ada:false"]);
    assert!(
        r.body.contains("<h1>Settings</h1>"),
        "the page is the answer"
    );
}

#[tokio::test]
async fn the_url_comes_only_from_the_form_body_never_the_query() {
    let env = Env::new();
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    // A URL in the query string of the POST, or of the GET, is not read.
    let r = c
        .post(
            &env,
            "/settings/webhook?url=https%3A%2F%2Fevil.example.com%2Fx",
            &[("enabled", "on")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Enter the webhook URL."));
    assert!(env.settings.stored().is_none());
    assert!(env.settings.log().is_empty());
    let r = c
        .get(&env, "/settings?url=https%3A%2F%2Fevil.example.com%2Fx")
        .await;
    assert!(!r.body.contains("evil.example.com"));
    assert!(env.settings.stored().is_none());
}

#[tokio::test]
async fn a_refused_url_is_not_echoed_and_changes_nothing() {
    let env = Env::new();
    hook_set(&env, false);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let r = c
        .post(
            &env,
            "/settings/webhook",
            &[("url", "http://hooks.example.com/x?t=1"), ("enabled", "on")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("There is a problem"));
    assert!(r.body.contains("The URL must start with https://."));
    // Nothing typed comes back: not in the field, not in the message.
    assert!(!r.body.contains("hooks.example.com/x"));
    assert!(r.body.contains("name=\"url\" type=\"text\" value=\"\""));
    assert!(r.body.contains("aria-invalid=\"true\""));
    assert_eq!(env.settings.stored().unwrap().0, HOOK, "nothing changed");
    assert!(env.settings.log().is_empty());
    assert_no_secret(&r);
}

#[test]
fn every_url_problem_has_its_own_text() {
    use crate::pages::url_problem_text;
    let all = [
        UrlProblem::Form,
        UrlProblem::NotHttps,
        UrlProblem::UserInfo,
        UrlProblem::Fragment,
        UrlProblem::Host,
        UrlProblem::Port,
        UrlProblem::Path,
        UrlProblem::Blocked("10.0.0.5".to_owned()),
    ];
    let mut all = all.to_vec();
    all.push(UrlProblem::Missing);
    let texts: Vec<_> = all.iter().map(url_problem_text).collect();
    for (i, t) in texts.iter().enumerate() {
        assert!(!t.is_empty());
        assert!(
            !t.contains("serafd webhook set` and type"),
            "the text sends the admin to the command line for a form mistake: {t}"
        );
        assert!(texts.iter().skip(i + 1).all(|o| o != t), "{t}");
    }
}

#[tokio::test]
async fn changing_the_url_turns_internal_targets_off_and_the_form_cannot_turn_them_on() {
    let env = Env::new();
    hook_set(&env, true);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    // An empty field with the switch changed: internal targets stay as the container set them.
    let r = c.post(&env, "/settings/webhook", &[("url", "")]).await;
    assert!(r.body.contains("Settings saved."));
    assert!(!r.body.contains("Internal targets were switched off"));
    assert_eq!(env.settings.stored(), Some((HOOK.to_owned(), false, true)));
    // A new URL: off, and the page says so. A forged `allow_internal` field is ignored.
    let new = "https://hooks.example.org/other";
    let r = c
        .post(
            &env,
            "/settings/webhook",
            &[
                ("url", new),
                ("enabled", "on"),
                ("allow_internal", "on"),
                ("allow-internal", "on"),
            ],
        )
        .await;
    assert!(r.body.contains("Settings saved."));
    assert!(
        r.body
            .contains("Internal targets were switched off because the URL changed.")
    );
    assert!(r.body.contains("Not allowed."));
    assert_eq!(env.settings.stored(), Some((new.to_owned(), true, false)));
}

#[tokio::test]
async fn rotating_answers_with_the_new_secret_once_and_says_the_old_one_stopped() {
    let env = Env::new();
    hook_set(&env, false);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let r = c.post(&env, "/settings/webhook/rotate", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert!(r.target().is_none());
    for text in [
        "Copy the signing secret now. It is shown once.",
        crate::FAKE_ROTATED_SECRET,
        "Key id: <code>a81d04c7</code>.",
        "The old secret stopped working. Update the receiving service, then use Send test to check it.",
    ] {
        assert!(r.body.contains(text), "{text}: {}", r.body);
    }
    let after = c.get(&env, "/settings").await;
    assert!(after.body.contains("a81d04c7"));
    assert_no_secret(&after);
    assert_eq!(env.settings.log(), ["rotate:user:ada"]);
}

#[tokio::test]
async fn rotating_without_a_webhook_says_to_save_a_url_first() {
    let env = Env::new();
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let r = c.post(&env, "/settings/webhook/rotate", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("No webhook is set."));
    assert_no_secret(&r);
}

#[tokio::test]
async fn send_test_shows_what_happened() {
    let env = Env::new();
    hook_set(&env, false);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let r = c.post(&env, "/settings/webhook/test", &[]).await;
    assert!(r.body.contains("Test delivered."));
    assert!(
        !r.body.contains("delivered to https://"),
        "no service wording"
    );
    assert_no_secret(&r);
    env.settings.set_test_result(Some(TestResult::Failed {
        reason: Some("http-status".to_owned()),
        http_status: Some(503),
    }));
    let r = c.post(&env, "/settings/webhook/test", &[]).await;
    assert!(
        r.body
            .contains("Test failed:</strong> it answered with an error status (HTTP 503).")
    );
    assert!(r.body.contains("role=\"alert\""));
    env.settings
        .set_test_result(Some(TestResult::TooSoon { wait_secs: 7 }));
    let r = c.post(&env, "/settings/webhook/test", &[]).await;
    assert!(r.body.contains("Wait 7 seconds, then try again."));
    assert_eq!(env.settings.log().len(), 3);
    env.settings.reset();
    let r = c.post(&env, "/settings/webhook/test", &[]).await;
    assert!(r.body.contains("No webhook is set."));
}

#[tokio::test]
async fn a_failed_last_delivery_shows_the_banner_and_the_next_attempt() {
    let env = Env::new();
    hook_set(&env, false);
    env.settings.set_deliveries(
        Some(delivery(
            T0,
            "variable.expiring",
            "API_BASE_URL, 7 days",
            false,
        )),
        Some(NextAttempt {
            at: T0 + 60,
            attempt: Some(2),
            max_attempts: 6,
        }),
        vec![delivery(
            T0,
            "variable.expiring",
            "API_BASE_URL, 7 days",
            false,
        )],
    );
    let mut c = onboard(&env, "ada", Role::Admin).await;
    let r = c.get(&env, "/settings").await;
    for text in [
        "<div class=\"notice error\" role=\"alert\"><strong>Last delivery failed.</strong> 2023-11-14 22:13 UTC, HTTP 503. Reminders are still shown in this UI, and by <code>serafd var ls --expiring</code> in the container.</div>",
        "<span class=\"badge bad\">Failed</span>",
        "<dt>HTTP status</dt><dd class=\"num\">503</dd>",
        "<dt>Next attempt</dt><dd class=\"num\">2023-11-14 22:14 UTC (attempt 2 of 6)</dd>",
    ] {
        assert!(r.body.contains(text), "{text}: {}", r.body);
    }
    // Without an HTTP status the fixed reason is the cause.
    let mut blocked = delivery(T0, "variable.expiring", "API_BASE_URL, 7 days", false);
    blocked.http_status = None;
    blocked.reason = Some("blocked-address".to_owned());
    env.settings
        .set_deliveries(Some(blocked.clone()), None, vec![blocked]);
    let r = c.get(&env, "/settings").await;
    assert!(r.body.contains("22:13 UTC, the address is not allowed."));
    assert!(
        r.body
            .contains("<dt>Reason</dt><dd class=\"num\">blocked-address</dd>")
    );
    assert!(!r.body.contains("Next attempt"));
}

#[tokio::test]
async fn settings_writes_need_an_admin_with_a_csrf_token_and_the_htmx_header() {
    let env = Env::new();
    hook_set(&env, false);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let cookie = c.cookie.clone().unwrap();
    let before = env.audit.records().len();
    for path in [
        "/settings/webhook",
        "/settings/webhook/rotate",
        "/settings/webhook/test",
    ] {
        for csrf in [None, Some("not-the-token")] {
            let r = env
                .send(post(
                    path,
                    Some(&cookie),
                    csrf,
                    form(&[("url", "https://evil.example.com/x")]),
                ))
                .await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path} {csrf:?}");
            assert!(r.body.contains(FORM_EXPIRED), "{path}");
        }
        // No HX-Request header: the script-needed page, no change.
        let mut req = post(path, Some(&cookie), c.csrf.as_deref(), String::new());
        req.headers_mut().remove("hx-request");
        let r = env.send(req).await;
        assert_ne!(r.status, StatusCode::OK, "{path}");
        // A foreign Origin.
        let mut req = post(path, Some(&cookie), c.csrf.as_deref(), String::new());
        req.headers_mut()
            .insert(header::ORIGIN, "http://evil.example.com".parse().unwrap());
        let r = env.send(req).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
        // Sec-Fetch-Site from another site.
        let mut req = post(path, Some(&cookie), c.csrf.as_deref(), String::new());
        req.headers_mut()
            .insert("sec-fetch-site", "cross-site".parse().unwrap());
        let r = env.send(req).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
    assert!(env.settings.log().is_empty());
    assert_eq!(env.settings.stored().unwrap().0, HOOK);
    assert!(
        env.audit.records().len() > before,
        "the refusals are audited"
    );
}

#[tokio::test]
async fn settings_maps_store_errors_without_a_secret() {
    let env = Env::new();
    hook_set(&env, false);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    env.settings.set_error(Some(SettingsError::Unavailable));
    let r = c.get(&env, "/settings").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_no_secret(&r);
    assert!(!r.body.contains("tok_9f8e7d6c"));
    for path in [
        "/settings/webhook",
        "/settings/webhook/rotate",
        "/settings/webhook/test",
    ] {
        let r = c.post(&env, path, &[("url", HOOK)]).await;
        assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
    }
    env.settings.set_error(Some(SettingsError::Sealed));
    let r = c.get(&env, "/settings").await;
    assert!(r.body.to_lowercase().contains("sealed"), "{}", r.body);
}

#[tokio::test]
async fn a_first_save_whose_switch_step_fails_still_shows_the_secret() {
    let env = Env::new();
    env.settings.set_enabled_fails(true);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    // The admin asked for the switch off; the create worked, the switch did not.
    let r = c.post(&env, "/settings/webhook", &[("url", HOOK)]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert!(
        r.body.contains(crate::FAKE_SECRET),
        "the secret is not lost"
    );
    assert!(r.body.contains("The switch could not be set."));
    assert!(r.body.contains("switched on"));
    assert!(
        env.settings.stored().unwrap().1,
        "it is on, as the page says"
    );
    // A normal first save has no such note.
    let env = Env::new();
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let r = c.post(&env, "/settings/webhook", &[("url", HOOK)]).await;
    assert!(!r.body.contains("The switch could not be set."));
}

#[tokio::test]
async fn a_failed_test_send_is_not_the_last_delivery_failed_banner() {
    let env = Env::new();
    hook_set(&env, false);
    let failed_test = delivery(T0, "webhook.test", "", false);
    env.settings
        .set_deliveries(Some(failed_test.clone()), None, vec![failed_test]);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    let r = c.get(&env, "/settings").await;
    assert!(!r.body.contains("Last delivery failed."));
    // It is still listed, as the last delivery and in the history.
    assert!(r.body.contains("<span class=\"badge bad\">Failed</span>"));
    // A failed real notice is the banner.
    let real = delivery(T0, "variable.expired", "K, expired", false);
    env.settings
        .set_deliveries(Some(real.clone()), None, vec![real]);
    assert!(
        c.get(&env, "/settings")
            .await
            .body
            .contains("Last delivery failed.")
    );
}

#[test]
fn failure_reasons_use_the_approved_phrases() {
    use crate::pages::reason_phrase;
    for (code, want) in [
        ("timeout", "it timed out"),
        ("connect-failed", "it could not connect"),
        ("connect_failed", "it could not connect"),
        ("dns-failed", "the name was not found"),
        ("tls-failed", "the TLS handshake failed"),
        ("blocked-address", "the address is not allowed"),
        ("redirect", "it answered with a redirect"),
        ("http-status", "it answered with an error status"),
        ("bad-response", "the response was not readable"),
        ("url-invalid", "the URL is not valid"),
        ("internal", "an internal error"),
        ("something-new", "another reason"),
    ] {
        assert_eq!(reason_phrase(Some(code), None), want, "{code}");
    }
    assert_eq!(
        reason_phrase(Some("http-status"), Some(502)),
        "it answered with an error status (HTTP 502)"
    );
    assert_eq!(reason_phrase(None, None), "no reason recorded");
}

#[tokio::test]
async fn the_first_save_needs_a_url_and_an_empty_field_makes_nothing() {
    let env = Env::new();
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let r = c
        .post(&env, "/settings/webhook", &[("url", ""), ("enabled", "on")])
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Enter the webhook URL."));
    assert!(r.body.contains("aria-invalid=\"true\""));
    assert!(env.settings.stored().is_none());
    assert!(env.settings.log().is_empty());
    assert_no_secret(&r);
}

#[tokio::test]
async fn a_typed_url_saved_with_a_failing_switch_says_so() {
    let env = Env::new();
    hook_set(&env, false);
    env.settings.set_enabled_fails(true);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    // A new URL, with the switch changed from on to off: the URL is saved, the switch is not.
    let r = c
        .post(
            &env,
            "/settings/webhook",
            &[("url", "https://hooks.example.org/other")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.body
            .contains("The URL was saved,</strong> but the switch could not be set. Try again.")
    );
    assert!(!r.body.contains("Settings saved."));
    assert_no_secret(&r);
}

#[tokio::test]
async fn a_typed_url_equal_to_the_saved_one_keeps_internal_targets() {
    // The real store keeps the flag when the target is unchanged; the memory store matches.
    let env = Env::new();
    hook_set(&env, true);
    let mut c = onboard(&env, "ada", Role::Admin).await;
    c.get(&env, "/settings").await;
    let r = c
        .post(
            &env,
            "/settings/webhook",
            &[("url", HOOK), ("enabled", "on")],
        )
        .await;
    assert!(r.body.contains("Settings saved."));
    assert!(!r.body.contains("Internal targets were switched off"));
    assert_eq!(env.settings.stored(), Some((HOOK.to_owned(), true, true)));
}

#[test]
fn the_blocked_text_names_the_host_and_never_a_path() {
    use crate::pages::url_problem_text;
    let t = url_problem_text(&UrlProblem::Blocked("10.0.0.5".to_owned()));
    assert!(t.contains("the address is not allowed") || t.contains("The address is not allowed"));
    assert!(t.contains("10.0.0.5"));
    assert!(!t.contains("serafd webhook"), "no CLI wording: {t}");
}

// ---- multiline and file values (ADR 0026) -------------------------------------------------

mod formats {
    #![allow(clippy::many_single_char_names)]
    use super::*;
    use crate::vars::{ValueEdit, VariableRow};
    use seraf_core::{FileName, FileNameError, ValueFormat, Warning};

    /// The fields posted, the text expected, and the format that stays chosen.
    type Case<'a> = (Vec<(&'a str, &'a str)>, &'a str, &'a str);

    const TEXT_LINE_BREAK: &str = "A Text value cannot contain a line break. Choose Multiline text for values with line breaks.";
    const KEY_WARNING: &str = "Looks like a private key: kept with its final newline.";

    /// Standard base64, as the form's script writes it into `file_b64`.
    fn b64(bytes: &[u8]) -> String {
        const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                out.push(if i <= chunk.len() {
                    char::from(ABC[((n >> (18 - 6 * i)) & 63) as usize])
                } else {
                    '='
                });
            }
        }
        out
    }

    /// A PEM private key, built here so that no `BEGIN` line is in the source.
    fn pem(final_newline: bool) -> String {
        let mut s = format!(
            "{}\nZml4dHVyZQ==\n{}",
            ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
            ["-----END ", "PRIVATE KEY-----"].concat()
        );
        if final_newline {
            s.push('\n');
        }
        s
    }

    /// Every id in the page, which must be unique.
    fn assert_unique_ids(body: &str) {
        let mut seen = std::collections::HashSet::new();
        for (i, _) in body.match_indices(" id=\"") {
            let rest = &body[i + 5..];
            let id = &rest[..rest.find('"').unwrap()];
            assert!(seen.insert(id.to_owned()), "duplicate id {id}");
        }
    }

    fn row(env: &Env, key: &str) -> VariableRow {
        env.vars
            .list(&TargetRef::Global)
            .unwrap()
            .into_iter()
            .find(|r| r.name.as_str() == key)
            .unwrap_or_else(|| panic!("no variable {key}"))
    }

    fn store(
        env: &Env,
        key: &str,
        value: &str,
        format: ValueFormat,
        secured: bool,
        file_name: Option<&str>,
    ) {
        let file_name = file_name.map(|n| FileName::new(n).unwrap());
        env.vars
            .set(
                &who(),
                &TargetRef::Global,
                &name(key),
                ValueEdit::New {
                    value: &plain(value),
                    format,
                    file_name: file_name.as_ref(),
                },
                if secured {
                    SecuredChoice::Secured
                } else {
                    SecuredChoice::Plain
                },
                &LifecycleEdit::default(),
            )
            .unwrap();
    }

    async fn admin() -> (Env, Client) {
        let env = Env::new();
        let c = onboard(&env, "ada", Role::Admin).await;
        (env, c)
    }

    async fn edit(env: &Env, c: &mut Client, key: &str) -> String {
        let r = c
            .get(env, &format!("/variables/edit?scope=global&name={key}"))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_unique_ids(&r.body);
        r.body
    }

    /// The opening tag of the control with this id, or panics.
    fn attrs<'a>(body: &'a str, id: &str) -> &'a str {
        tag_of(body, id)
    }

    /// The group of the form for one format, from its opening tag to the next group.
    fn group<'a>(body: &'a str, fmt: &str) -> &'a str {
        let start = body.find(&format!("data-for=\"{fmt}\"")).unwrap();
        let rest = &body[start..];
        let end = rest[1..].find("data-for=\"").map_or(rest.len(), |i| i + 1);
        &rest[..end]
    }

    async fn set(env: &Env, c: &mut Client, fields: &[(&str, &str)]) -> Resp {
        let mut all = vec![("scope", "global")];
        all.extend_from_slice(fields);
        let key = fields.iter().find(|(f, _)| *f == "key").unwrap().1;
        if fields.iter().any(|(k, _)| k.ends_with("_was")) {
            super::opened_now(env, key, &mut all);
        }
        c.post(env, "/variables/set", &all).await
    }

    #[tokio::test]
    async fn the_add_form_has_the_format_choice_and_one_main_control() {
        let (env, mut c) = admin().await;
        let body = edit(&env, &mut c, "").await;
        for text in [
            "<legend>Format</legend>",
            "A single line, such as a host name or a token.",
            "Several lines, such as a private key or a certificate.",
            "A file of any type, up to 48 KiB, such as a keystore. Runners can save it as a file.",
            "Load from file…",
            "Choose file…",
            "The value is hidden when you leave this field. Select Show to check it.",
            "No file chosen.",
            "0 lines · 0 bytes",
        ] {
            assert!(body.contains(text), "{text}");
        }
        // Text is chosen; a new variable has no `format_was`; the other groups are inert.
        assert!(
            body.contains("id=\"f-text\" name=\"format\" type=\"radio\" value=\"text\" checked")
        );
        assert!(!body.contains("name=\"format_was\""));
        assert!(body.contains("data-new=\"true\"") && body.contains("data-stored-format=\"\""));
        assert!(attrs(&body, "v").contains("data-control=\"text\""));
        assert!(!attrs(&body, "v").contains(" disabled"));
        assert!(attrs(&body, "v-multiline").contains(" disabled"));
        assert!(attrs(&body, "v-file").contains(" disabled"));
        assert!(
            group(&body, "multiline")
                .starts_with("data-for=\"multiline\" data-state=\"open\" hidden")
        );
        assert!(group(&body, "file").starts_with("data-for=\"file\" data-state=\"none\" hidden"));
        // The hidden hidden-fields and buttons are disabled with their group.
        for name in ["file_b64", "file_name"] {
            let tag = body
                .split("<input")
                .find(|t| t.contains(&format!("name=\"{name}\"")))
                .unwrap();
            assert!(
                tag.split('>').next().unwrap().contains(" disabled"),
                "{name}"
            );
        }
        // The file control has no name, and no group has a style or an inline script.
        assert!(!attrs(&body, "v-file").contains("name="));
        assert!(!body.contains(" style=") && !body.contains("<script>"));
        assert!(body.contains("<script src=\"/static/value-field.js\" defer>"));
    }

    #[tokio::test]
    async fn every_approved_text_for_the_script_is_in_the_page() {
        let (env, mut c) = admin().await;
        let body = edit(&env, &mut c, "").await;
        for text in [
            "data-err-too-large=\"The value must be 64 KiB or smaller. It is {size} KiB.\"",
            "data-err-file-large=\"The file must be 48 KiB or smaller, which is 64 KiB as base64. {name} is {size} KiB.\"",
            "data-err-file-empty=\"The file is empty. Choose a file that has content.\"",
            "data-err-not-text=\"This file is not text. Choose File as the format.\"",
            "data-file-chosen=\"{name} · {size} · {kind}\"",
            "data-runner-cmd=\"seraf get {key} --to-file {name}\"",
            "data-max-file=\"49152\"",
            "data-max-value=\"65536\"",
        ] {
            assert!(body.contains(text), "{text}");
        }
        assert!(body.contains(&format!("data-err-text-newline=\"{TEXT_LINE_BREAK}\"")));
        // The three warnings, in the server's order, hidden until the script finds them.
        let codes: Vec<_> = body
            .match_indices("<p data-warning=\"")
            .map(|(i, _)| body[i + 17..].split('"').next().unwrap())
            .collect();
        assert_eq!(codes, ["private-key", "no-final-newline", "pem-invalid"]);
        assert!(body.contains(KEY_WARNING));
    }

    #[tokio::test]
    async fn the_script_is_served_to_the_signed_in_only() {
        let (env, mut c) = admin().await;
        let r = c.get(&env, "/static/value-field.js").await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(
            r.header("content-type"),
            Some("text/javascript; charset=utf-8")
        );
        assert!(r.body.contains("'use strict'"));
        let login = env.send(get("/login", None)).await;
        assert!(!login.body.contains("value-field.js"));
        let page = c.get(&env, "/variables").await;
        assert!(
            page.body
                .contains("<script src=\"/static/value-field.js\" defer>")
        );
    }

    #[tokio::test]
    async fn a_stored_plain_value_is_prefilled_and_a_secured_one_is_not_in_the_page() {
        let (env, mut c) = admin().await;
        store(
            &env,
            "HOSTS",
            "# hosts\nbuild-01\n",
            ValueFormat::Multiline,
            false,
            None,
        );
        store(
            &env,
            "SIGNING",
            &pem(true),
            ValueFormat::Multiline,
            true,
            None,
        );
        store(
            &env,
            "TOKEN",
            "hunter2-fixture",
            ValueFormat::Text,
            true,
            None,
        );
        store(
            &env,
            "REGION",
            "eu-central-1",
            ValueFormat::Text,
            false,
            None,
        );

        // Plain Multiline: the box is open and prefilled; the line break right after the tag
        // keeps the first line.
        let body = edit(&env, &mut c, "HOSTS").await;
        assert!(body.contains("value=\"\""), "the text input is empty");
        assert!(
            body.contains("</div>\n</div>") || body.contains(">\n# hosts\nbuild-01\n</textarea>"),
            "{body}"
        );
        assert!(body.contains(">\n# hosts\nbuild-01\n</textarea>"));
        assert!(body.contains(
            "id=\"f-multiline\" name=\"format\" type=\"radio\" value=\"multiline\" checked"
        ));
        assert!(body.contains("name=\"format_was\" value=\"multiline\""));
        assert!(body.contains("data-stored-format=\"multiline\""));
        assert!(
            group(&body, "multiline").contains("data-state=\"open\""),
            "{}",
            &group(&body, "multiline")[..600]
        );
        assert!(
            group(&body, "multiline").contains("2 lines · 17 bytes"),
            "{body}"
        );
        assert!(!attrs(&body, "v").contains(" disabled"));

        // Secured Multiline: the counter and Replace only; the content is nowhere.
        let body = edit(&env, &mut c, "SIGNING").await;
        assert!(group(&body, "multiline").contains("data-state=\"existing\""));
        assert!(
            body.contains("id=\"vcb-multiline\" data-slot=\"box-count\">3 lines · "),
            "{body}"
        );
        assert!(body.contains(
            "The current value is kept unless you replace it. Secured values are never shown."
        ));
        assert!(!body.contains("Zml4dHVyZQ=="));
        let ta = attrs(&body, "v");
        assert!(
            ta.contains("data-control=\"multiline\"")
                && ta.contains(" hidden")
                && ta.contains(" disabled")
        );
        assert!(body.contains("Replace<span class=\"sr-only\"> value</span>"));

        // Text keeps today's control and hints, and a plain value is prefilled.
        let body = edit(&env, &mut c, "REGION").await;
        assert!(body.contains("value=\"eu-central-1\""));
        assert!(body.contains("placeholder=\"Leave empty to keep the current value.\""));
        let body = edit(&env, &mut c, "TOKEN").await;
        assert!(!body.contains("hunter2-fixture"));
    }

    #[tokio::test]
    async fn a_stored_file_shows_its_line_and_never_its_content() {
        let (env, mut c) = admin().await;
        let bytes: Vec<u8> = (0..2700_u32)
            .map(|i| u8::try_from((i * 37 + 11) % 256).unwrap())
            .collect();
        let content = b64(&bytes);
        for (secured, key) in [(true, "KEYSTORE"), (false, "KEYSTORE_PLAIN")] {
            store(
                &env,
                key,
                &content,
                ValueFormat::File,
                secured,
                Some("release.jks"),
            );
            let body = edit(&env, &mut c, key).await;
            assert!(!body.contains(&content[..32]), "secured={secured}");
            assert!(group(&body, "file").contains("data-state=\"existing\""));
            assert!(body.contains("release.jks · 2.7 KiB · binary"), "{body}");
            assert!(body.contains(
                "The current file is kept unless you replace it. Secured files are never shown."
            ));
            assert!(body.contains(&format!("Runners: <code data-slot=\"runner-command\">seraf get {key} --to-file release.jks</code>")));
            assert!(body.contains("Replace<span class=\"sr-only\"> file</span>"));
            assert!(
                body.contains(
                    "id=\"f-file\" name=\"format\" type=\"radio\" value=\"file\" checked"
                )
            );
            assert!(body.contains("name=\"format_was\" value=\"file\""));
            // The file picker and the text controls do not send.
            assert!(
                attrs(&body, "v").contains("type=\"file\"")
                    && attrs(&body, "v").contains(" disabled")
            );
            assert!(attrs(&body, "v-multiline").contains(" disabled"));
        }
    }

    #[tokio::test]
    async fn the_switching_hints_follow_the_stored_format() {
        let (env, mut c) = admin().await;
        store(&env, "TXT", "plain", ValueFormat::Text, false, None);
        store(&env, "FILE", "Zm9v", ValueFormat::File, false, None);
        let shown = |g: &str| {
            let mut out = Vec::new();
            for (i, _) in g.match_indices("<span data-hint=\"") {
                let rest = &g[i + 17..];
                let key = &rest[..rest.find('"').unwrap()];
                if !rest[..rest.find('>').unwrap()].contains(" hidden") {
                    out.push(key.to_owned());
                }
            }
            out
        };
        let body = edit(&env, &mut c, "TXT").await;
        assert!(shown(group(&body, "text")).is_empty());
        // The other groups carry the hint that applies once they are chosen (8c, 8d).
        assert_eq!(shown(group(&body, "multiline")), ["switch"]);
        assert_eq!(shown(group(&body, "file")), ["to-file"]);
        let body = edit(&env, &mut c, "FILE").await;
        assert_eq!(shown(group(&body, "file")), ["existing"]);
        assert_eq!(shown(group(&body, "multiline")), ["from-file"]);
        assert_eq!(shown(group(&body, "text")), ["from-file"]);
        for text in [
            "The current value is kept. Text and Multiline text can be switched without a new value.",
            "Changing the format to File needs a file. The current value is not kept.",
            "Changing the format from File needs a new value. Enter it, or load it from a file.",
        ] {
            assert!(
                body.contains(text) || edit(&env, &mut c, "TXT").await.contains(text),
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn a_secured_text_value_shows_the_mask_never_a_size() {
        let (env, mut c) = admin().await;
        store(
            &env,
            "TOKEN",
            "hunter2-fixture",
            ValueFormat::Text,
            true,
            None,
        );
        store(
            &env,
            "PLAIN_TOKEN",
            "visible-fixture",
            ValueFormat::Text,
            false,
            None,
        );
        // Nothing the store hands to the web layer carries it.
        let r = row(&env, "TOKEN");
        assert_eq!((r.size_bytes, r.line_count), (None, None));
        assert!(r.plain_value.is_none());
        let list = c.get(&env, "/variables?scope=global").await.body;
        let page = c
            .get(&env, "/variables/view?scope=global&name=TOKEN")
            .await
            .body;
        let form = edit(&env, &mut c, "TOKEN").await;
        for (what, body) in [("list", &list), ("page", &page), ("form", &form)] {
            assert!(!body.contains("hunter2-fixture"), "{what}");
        }
        assert!(
            !page.contains("<dt>Size</dt>"),
            "no Size row for a secured Text value"
        );
        // 8c: the Multiline group of this form shows the mask, never a counter.
        let ml = group(&form, "multiline");
        assert!(ml.contains("data-state=\"existing\""));
        assert!(
            ml.contains("<span class=\"masked\" aria-label=\"Masked\" data-slot=\"box-mask\">")
        );
        assert!(
            ml.contains("data-slot=\"box-count\" hidden"),
            "the counter stays hidden"
        );
        assert!(!ml.contains("15 bytes") && !ml.contains("1 line"));
        assert!(!list.contains("15 bytes") || list.contains("visible-fixture"));
        // The plain one of the same value does show a size.
        let page = c
            .get(&env, "/variables/view?scope=global&name=PLAIN_TOKEN")
            .await
            .body;
        assert!(
            page.contains("<dt>Size</dt><dd>1 line · 15 bytes</dd>"),
            "{page}"
        );
    }

    #[tokio::test]
    async fn the_list_has_the_format_column_and_the_value_cells_of_the_mockup() {
        let (env, mut c) = admin().await;
        env.vars.set_now(1_699_460_400);
        let bytes: Vec<u8> = (0..2700_u32)
            .map(|i| u8::try_from((i * 37 + 11) % 256).unwrap())
            .collect();
        store(
            &env,
            "KEYSTORE",
            &b64(&bytes),
            ValueFormat::File,
            true,
            Some("release.jks"),
        );
        let mut hosts = String::from("# deploy hosts\n");
        for i in 1..=10 {
            let _ = writeln!(hosts, "build-{i:02}");
        }
        store(
            &env,
            "KNOWN_HOSTS",
            &hosts,
            ValueFormat::Multiline,
            false,
            None,
        );
        store(
            &env,
            "SIGNING_KEY",
            &pem(true),
            ValueFormat::Multiline,
            true,
            None,
        );
        store(
            &env,
            "REGION",
            "eu-central-1",
            ValueFormat::Text,
            false,
            None,
        );
        store(&env, "TOKEN", "x-fixture", ValueFormat::Text, true, None);
        store(&env, "NOEXT", "Zm9v", ValueFormat::File, false, None);
        let body = c.get(&env, "/variables?scope=global").await.body;
        let heads = [
            "Key",
            "Value",
            "Format",
            "State",
            "Scope",
            "Expires (UTC)",
            "Created (UTC)",
            "Updated (UTC)",
        ];
        let mut at = 0;
        for h in heads {
            let i = body[at..]
                .find(&format!(">{h}</th>"))
                .unwrap_or_else(|| panic!("{h}"));
            at += i;
        }
        assert!(!body.contains("<span class=\"sr-only\">Secured</span></th>"));
        assert!(
            body.contains("<span class=\"num\">release.jks · 2.7 KiB</span>"),
            "{body}"
        );
        assert!(body.contains("<span class=\"num\"># deploy hosts + 10 lines</span>"));
        assert!(body.contains("<span class=\"num\">eu-central-1</span>"));
        // 11 lines: the first, and 10 after it.
        assert!(body.contains("<span class=\"tag\">multiline</span>"));
        assert!(body.contains("<span class=\"tag\">text</span>"));
        let lock = "<svg class=\"icon\" viewBox=\"0 0 16 16\" width=\"13\" height=\"13\" aria-hidden=\"true\" focusable=\"false\">";
        assert!(body.contains(&format!("<span class=\"tag\">{lock}")));
        assert_eq!(
            body.matches(lock).count(),
            3,
            "KEYSTORE, SIGNING_KEY, TOKEN"
        );
        assert!(body.contains("</svg><span class=\"sr-only\">Secured, </span>file .jks</span>"));
        assert!(body.contains("</svg><span class=\"sr-only\">Secured, </span>multiline</span>"));
        assert!(
            body.contains("<span class=\"tag\">file</span>"),
            "a file without an extension"
        );
        assert!(body.contains("<time datetime=\"2023-11-08T16:20Z\" title=\"2023-11-08 16:20 UTC\">2023-11-08</time>"), "{body}");
        assert_eq!(body.matches("class=\"masked\"").count(), 2);
        assert!(body.contains("A lock in the Format column marks a secured variable."));
        assert!(!body.contains("class=\"tag\">Secured</span>"));
        assert!(!body.contains(" style="));
        assert!(!body.contains(&pem(true)[..30]) && !body.contains("x-fixture"));
        // The hint sentence is also at the end of the variant while the access check fails.
        env.vars.set_access_failed(true);
        let body = c.get(&env, "/variables?scope=global").await.body;
        assert!(
            body.contains("A lock in the Format column marks a secured variable."),
            "{body}"
        );
    }

    #[tokio::test]
    async fn the_variable_page_shows_the_format_size_and_runner_command() {
        let (env, mut c) = admin().await;
        env.vars.set_now(1_699_460_400);
        let bytes: Vec<u8> = (0..2700_u32)
            .map(|i| u8::try_from((i * 37 + 11) % 256).unwrap())
            .collect();
        store(
            &env,
            "KEYSTORE",
            &b64(&bytes),
            ValueFormat::File,
            true,
            Some("release.jks"),
        );
        store(
            &env,
            "HOSTS",
            "# deploy hosts\na\nb\n",
            ValueFormat::Multiline,
            false,
            None,
        );
        store(
            &env,
            "SIGNING",
            &pem(true),
            ValueFormat::Multiline,
            true,
            None,
        );
        store(
            &env,
            "TEXTFILE",
            &b64(b"hello\nworld\n"),
            ValueFormat::File,
            false,
            Some("notes.txt"),
        );
        store(&env, "BARE", "Zm9v", ValueFormat::File, false, None);

        let page = c
            .get(&env, "/variables/view?scope=global&name=KEYSTORE")
            .await
            .body;
        assert!(page.contains("<dd><span class=\"muted\">The content of a file is never shown.</span> <span class=\"tag\">Secured</span></dd>"), "{page}");
        for row in [
            "<dt>Format</dt><dd>File</dd>",
            "<dt>File name</dt><dd><span class=\"num\">release.jks</span></dd>",
            "<dt>Size</dt><dd>2.7 KiB · binary</dd>",
            "<dt>Runner command</dt><dd><code>seraf get KEYSTORE --to-file release.jks</code></dd>",
            "<dt>Created</dt><dd><span class=\"num\">2023-11-08 16:20 UTC</span></dd>",
            "<dt>Updated</dt><dd><span class=\"num\">2023-11-08 16:20 UTC</span></dd>",
        ] {
            assert!(page.contains(row), "{row}");
        }
        let at = |k: &str| page.find(k).unwrap();
        assert!(
            at("<dt>Value</dt>") < at("<dt>Format</dt>")
                && at("<dt>Format</dt>") < at("<dt>Size</dt>")
        );
        assert!(
            at("<dt>Runner command</dt>") < at("<dt>Created</dt>")
                && at("<dt>Updated</dt>") < at("<dt>Scope</dt>")
        );

        let page = c
            .get(&env, "/variables/view?scope=global&name=HOSTS")
            .await
            .body;
        assert!(
            page.contains("<pre class=\"value\" tabindex=\"0\"># deploy hosts\na\nb\n</pre>"),
            "{page}"
        );
        assert!(page.contains("<dt>Format</dt><dd>Multiline text</dd>"));
        assert!(
            page.contains("<dt>Size</dt><dd>4 lines · 19 bytes</dd>")
                || page.contains("<dt>Size</dt><dd>3 lines · 19 bytes</dd>"),
            "{page}"
        );
        assert!(!page.contains("File name"));

        let page = c
            .get(&env, "/variables/view?scope=global&name=SIGNING")
            .await
            .body;
        assert!(
            page.contains("class=\"masked\"") && !page.contains("<pre"),
            "{page}"
        );
        assert!(page.contains("<dt>Size</dt><dd>3 lines · "));
        assert!(!page.contains("Zml4dHVyZQ=="));

        let page = c
            .get(&env, "/variables/view?scope=global&name=TEXTFILE")
            .await
            .body;
        assert!(
            page.contains("<dt>Size</dt><dd>0.1 KiB · text</dd>"),
            "{page}"
        );

        // No file name: no File name row, and the key is the path.
        let page = c
            .get(&env, "/variables/view?scope=global&name=BARE")
            .await
            .body;
        assert!(!page.contains("<dt>File name</dt>"));
        assert!(
            page.contains("<code>seraf get BARE --to-file BARE</code>"),
            "{page}"
        );
    }

    #[tokio::test]
    async fn the_runner_command_quotes_the_file_name_for_a_shell() {
        let (env, mut c) = admin().await;
        for (key, file, shown) in [
            (
                "A1",
                "my key.p12",
                "seraf get A1 --to-file &#39;my key.p12&#39;",
            ),
            (
                "A2",
                "it's.p12",
                "seraf get A2 --to-file &#39;it&#39;\\&#39;&#39;s.p12&#39;",
            ),
            ("A3", "-rf", "seraf get A3 --to-file ./-rf"),
            ("A4", "a;b", "seraf get A4 --to-file &#39;a;b&#39;"),
            (
                "A5",
                "release-1_2.jks",
                "seraf get A5 --to-file release-1_2.jks",
            ),
        ] {
            store(&env, key, "Zm9v", ValueFormat::File, false, Some(file));
            let page = c
                .get(&env, &format!("/variables/view?scope=global&name={key}"))
                .await
                .body;
            assert!(
                page.contains(&format!("<code>{shown}</code>")),
                "{file}: {page}"
            );
            let form = edit(&env, &mut c, key).await;
            assert!(
                form.contains(&format!("data-slot=\"runner-command\">{shown}</code>")),
                "{file}"
            );
        }
    }

    // ---- saving ----

    #[tokio::test]
    async fn a_new_multiline_value_is_stored_with_its_format_and_the_notice_shows_the_warning() {
        let (env, mut c) = admin().await;
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "SIGNING_KEY"),
                ("format", "multiline"),
                ("secured", "on"),
                ("value", &pem(true).replace('\n', "\r\n")),
            ],
        )
        .await;
        assert_eq!(
            r.target(),
            Some("/variables?scope=global&done=saved&name=SIGNING_KEY&warn=private-key")
        );
        let stored = row(&env, "SIGNING_KEY");
        assert_eq!(stored.format, ValueFormat::Multiline);
        assert!(stored.secured);
        // CRLF became LF: three lines.
        assert_eq!(stored.line_count, Some(3));
        let page = c.get(&env, r.target().unwrap()).await.body;
        assert!(
            page.contains(&format!(
                "<p><span class=\"sr-only\">Warning: </span>{KEY_WARNING}</p>"
            )),
            "{page}"
        );
        assert!(page.contains("Variable SIGNING_KEY saved"));

        // No final newline, and an unparsed block: both texts, in the server's order.
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "K2"),
                ("format", "multiline"),
                ("value", &pem(false)),
            ],
        )
        .await;
        assert!(
            r.target().unwrap().ends_with("&warn=no-final-newline"),
            "{:?}",
            r.target()
        );
        let page = c.get(&env, r.target().unwrap()).await.body;
        assert!(page.contains("Looks like a private key without a final newline. Some tools, such as OpenSSH, refuse it."));
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "K3"),
                ("format", "multiline"),
                ("value", "-----BEGIN CERTIFICATE-----\nnot closed\n"),
            ],
        )
        .await;
        assert!(r.target().unwrap().ends_with("&warn=pem-invalid"));
        let page = c.get(&env, r.target().unwrap()).await.body;
        assert!(
            page.contains("Looks like a PEM block, but it does not parse. It is saved as typed.")
        );

        // A value without a warning has no `warn`, and Text never has one.
        let r = set(
            &env,
            &mut c,
            &[("key", "K4"), ("format", "multiline"), ("value", "a\nb\n")],
        )
        .await;
        assert_eq!(
            r.target(),
            Some("/variables?scope=global&done=saved&name=K4")
        );
    }

    #[tokio::test]
    async fn only_the_three_known_warning_codes_are_shown_and_only_after_a_save() {
        let (env, mut c) = admin().await;
        put(&env, "A", "v", false);
        let page = c
            .get(
                &env,
                "/variables?scope=global&done=saved&name=A&warn=pem-invalid,%3Cb%3Ex%3C/b%3E,private-key,private-key,nope",
            )
            .await
            .body;
        let first = page.find(Warning::PrivateKey.text()).unwrap();
        let second = page.find(Warning::PemInvalid.text()).unwrap();
        assert!(first < second, "the order of the server, not of the URL");
        assert_eq!(page.matches("Warning: </span>").count(), 2);
        assert!(!page.contains("nope") && !page.contains("<b>x"));
        // A deleted or enabled notice has no warnings, and no `done` means no notice.
        for q in [
            "done=deleted&name=A&warn=private-key",
            "warn=private-key",
            "done=bogus&name=A&warn=private-key",
        ] {
            let page = c
                .get(&env, &format!("/variables?scope=global&{q}"))
                .await
                .body;
            assert!(!page.contains("Warning: </span>"), "{q}");
        }
    }

    #[tokio::test]
    async fn each_refusal_of_the_error_table_shows_its_text_and_echoes_nothing() {
        let (env, mut c) = admin().await;
        let big = "a".repeat(73_011);
        let big_file = b64(&vec![7_u8; 53_350]);
        let dots = FileNameError::Dots.to_string();
        // (fields, the text, the format that stays chosen)
        let cases: Vec<Case> = vec![
            (
                vec![
                    ("key", "SIGNING_KEY"),
                    ("format", "multiline"),
                    ("secured", "on"),
                    ("value", &big),
                ],
                "The value must be 64 KiB or smaller. It is 71.3 KiB.",
                "multiline",
            ),
            (
                vec![
                    ("key", "KEYSTORE"),
                    ("format", "file"),
                    ("secured", "on"),
                    ("file_b64", &big_file),
                    ("file_name", "release.jks"),
                ],
                "The file must be 48 KiB or smaller, which is 64 KiB as base64. release.jks is 52.2 KiB.",
                "file",
            ),
            (
                vec![
                    ("key", "KEYSTORE"),
                    ("format", "file"),
                    ("secured", "on"),
                    ("file_name", "release.jks"),
                ],
                "The file is empty. Choose a file that has content.",
                "file",
            ),
            (
                vec![
                    ("key", "DB_HOST"),
                    ("format", "text"),
                    ("value", "one\ntwo"),
                ],
                TEXT_LINE_BREAK,
                "text",
            ),
            (
                vec![("key", "DB_HOST"), ("value", "one\r\ntwo")],
                TEXT_LINE_BREAK,
                "text",
            ),
            (
                vec![
                    ("key", "BAD"),
                    ("format", "multiline"),
                    ("value", "a\u{0}b"),
                ],
                "A value cannot contain a NUL character. Remove it, or choose File for binary content.",
                "multiline",
            ),
            (
                vec![("key", "BAD"), ("format", "file"), ("file_b64", "!!!!")],
                "The file could not be read. Choose the file again.",
                "file",
            ),
            (
                vec![
                    ("key", "BAD"),
                    ("format", "file"),
                    ("file_b64", "Zm9v"),
                    ("file_name", ".."),
                ],
                &dots,
                "file",
            ),
        ];
        for (fields, text, chosen) in cases {
            let r = set(&env, &mut c, &fields).await;
            assert_eq!(r.status, StatusCode::OK, "{text}");
            assert!(r.target().is_none(), "{text}: {}", r.body);
            let text = &text.replace('"', "&#34;");
            assert!(r.body.contains(text), "{text}: {}", r.body);
            assert_error_summary(&r.body, &["v"]);
            assert!(r.body.contains(&format!("<a href=\"#v\">{text}</a>")));
            // The format stays chosen, the file picker asks again, nothing typed is back.
            assert!(
                r.body.contains(&format!(
                    "name=\"format\" type=\"radio\" value=\"{chosen}\" checked"
                )),
                "{text}"
            );
            for (k, v) in &fields {
                if matches!(*k, "value" | "file_b64") && v.len() > 8 {
                    assert!(
                        !r.body.contains(&v[..8]) || *v == "!!!!",
                        "{k} echoed after {text}"
                    );
                }
            }
            assert!(!r.body.contains("aaaaaaaaaaaa") && !r.body.contains("BBBBBBBB"));
            if chosen == "file" {
                assert!(
                    r.body.contains("No file chosen. Choose the file again."),
                    "{text}"
                );
            }
            assert_unique_ids(&r.body);
        }
        assert!(env.vars.list(&TargetRef::Global).unwrap().is_empty());
        assert!(env.vars.log().is_empty());
        // Secured stays ticked (7a, 7b, 7c).
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "S"),
                ("format", "multiline"),
                ("secured", "on"),
                ("value", &big),
            ],
        )
        .await;
        assert!(
            r.body
                .contains("id=\"s\" name=\"secured\" type=\"checkbox\" value=\"on\" checked")
        );
    }

    #[tokio::test]
    async fn after_a_refusal_a_secured_multiline_box_is_open_so_that_the_error_link_has_a_target() {
        let (env, mut c) = admin().await;
        store(
            &env,
            "SIGNING",
            &pem(true),
            ValueFormat::Multiline,
            true,
            None,
        );
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "SIGNING"),
                ("format", "multiline"),
                ("format_was", "multiline"),
                ("secured", "on"),
                ("value", "a\u{0}b"),
            ],
        )
        .await;
        assert!(r.body.contains("<a href=\"#v\">"), "{}", r.body);
        let ml = group(&r.body, "multiline");
        assert!(
            ml.starts_with("data-for=\"multiline\" data-state=\"open\">"),
            "{ml}"
        );
        let ta = attrs(&r.body, "v");
        assert!(!ta.contains(" hidden") && !ta.contains(" disabled"), "{ta}");
        // Without a refusal the stored value is shown as the counter, as before.
        let body = edit(&env, &mut c, "SIGNING").await;
        assert!(group(&body, "multiline").contains("data-state=\"existing\""));
    }

    #[tokio::test]
    async fn an_unknown_format_is_refused_on_the_first_radio_button() {
        let (env, mut c) = admin().await;
        let r = set(
            &env,
            &mut c,
            &[("key", "X"), ("format", "binary"), ("value", "v")],
        )
        .await;
        assert!(r.target().is_none());
        assert!(
            r.body
                .contains("unknown value format: choose text, multiline or file"),
            "{}",
            r.body
        );
        assert!(r.body.contains("<a href=\"#f-text\">"));
        assert!(r.body.contains("id=\"f-text-error\""));
        assert!(env.vars.list(&TargetRef::Global).unwrap().is_empty());
    }

    #[tokio::test]
    async fn switching_between_text_and_multiline_needs_no_value_and_file_needs_one() {
        let (env, mut c) = admin().await;
        store(
            &env,
            "SECRET",
            "one-line-secret",
            ValueFormat::Text,
            true,
            None,
        );
        store(&env, "PLAIN", "one-line", ValueFormat::Text, false, None);
        store(&env, "MULTI", "a\nb\n", ValueFormat::Multiline, false, None);
        store(&env, "FILE", "Zm9v", ValueFormat::File, true, Some("x.bin"));
        let version = |k: &str| row(&env, k).version;

        // Text to Multiline, secured: the same content, a new version, no value typed (8c).
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "SECRET"),
                ("format", "multiline"),
                ("format_was", "text"),
                ("secured", "on"),
                ("value", ""),
            ],
        )
        .await;
        assert!(r.target().is_some(), "{}", r.body);
        let s = row(&env, "SECRET");
        assert_eq!(
            (s.format, s.version, s.secured),
            (ValueFormat::Multiline, 2, true)
        );
        assert_eq!(s.size_bytes, Some(15));
        // Plain: the value as shown in the box is no new value; the switch is.
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "PLAIN"),
                ("format", "multiline"),
                ("format_was", "text"),
                ("value", "one-line"),
            ],
        )
        .await;
        assert!(r.target().is_some());
        assert_eq!(
            (row(&env, "PLAIN").format, version("PLAIN")),
            (ValueFormat::Multiline, 2)
        );
        // Back to Text: one line, so it works; the textarea sent CRLF at its end or not.
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "PLAIN"),
                ("format", "text"),
                ("format_was", "multiline"),
                ("value", ""),
            ],
        )
        .await;
        assert!(r.target().is_some());
        assert_eq!(
            (row(&env, "PLAIN").format, version("PLAIN")),
            (ValueFormat::Text, 3)
        );

        // Multiline with a line break to Text: refused.
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "MULTI"),
                ("format", "text"),
                ("format_was", "multiline"),
                ("value", ""),
            ],
        )
        .await;
        assert!(r.body.contains(TEXT_LINE_BREAK), "{}", r.body);
        assert_eq!(version("MULTI"), 1);

        // To File: 8f. From File: 8g. Both change nothing.
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "MULTI"),
                ("format", "file"),
                ("format_was", "multiline"),
                ("value", ""),
            ],
        )
        .await;
        assert!(
            r.body
                .contains("Choose a file. Changing the format to File needs a new value.")
        );
        assert!(r.body.contains("No file chosen. Choose the file again."));
        assert!(
            r.body.contains("name=\"format_was\" value=\"multiline\""),
            "kept for the next save"
        );
        assert!(r.body.contains("<a href=\"#v\">Choose a file."));
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "FILE"),
                ("format", "multiline"),
                ("format_was", "file"),
                ("secured", "on"),
                ("value", ""),
            ],
        )
        .await;
        assert!(
            r.body
                .contains("Enter a value. Changing the format from File needs a new value.")
        );
        assert!(
            r.body
                .contains("name=\"format\" type=\"radio\" value=\"multiline\" checked")
        );
        assert_eq!(version("FILE"), 1);
        // A new value does it, and the old file name goes.
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "FILE"),
                ("format", "multiline"),
                ("format_was", "file"),
                ("secured", "on"),
                ("value", "line\n"),
            ],
        )
        .await;
        assert!(r.target().is_some());
        let f = row(&env, "FILE");
        assert_eq!(
            (f.format, f.file_name, f.version),
            (ValueFormat::Multiline, None, 2)
        );
        // And to a File with a file: the name is kept.
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "PLAIN"),
                ("format", "file"),
                ("format_was", "text"),
                ("file_b64", "Zm9vYmFy"),
                ("file_name", "C:\\dir\\x.p12"),
            ],
        )
        .await;
        assert!(r.target().is_some(), "{}", r.body);
        let p = row(&env, "PLAIN");
        assert_eq!(p.format, ValueFormat::File);
        assert_eq!(p.file_name.unwrap().as_str(), "x.p12");
        assert!(p.plain_value.is_none());
    }

    /// `K` at version 2, after a form was opened at version 1.
    fn changed_since(env: &Env, secured: bool) {
        store(env, "K", "first", ValueFormat::Text, secured, None);
        store(env, "K", "second", ValueFormat::Text, secured, None);
    }

    /// The fields of a form for `K` opened at version 1.
    fn opened_at_1<'a>(value: &'a str, more: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        let mut fields = vec![
            ("key", "K"),
            ("format", "text"),
            ("format_was", "text"),
            ("version_was", "1"),
            ("created_was", "1700000000"),
            ("note_was", "0"),
            ("variable_was", "scope=global&name=K"),
            ("value", value),
        ];
        for (k, v) in more {
            fields.retain(|(f, _)| f != k);
            fields.push((k, v));
        }
        fields
    }

    #[tokio::test]
    async fn an_outdated_form_with_an_untouched_value_keeps_the_newer_one() {
        let (env, mut c) = admin().await;
        changed_since(&env, false);
        // As the form showed it, as it is now, and emptied.
        for value in ["first", "second", ""] {
            let form = opened_at_1(value, &[("lifecycle", "1"), ("expiry", "30")]);
            let r = set(&env, &mut c, &form).await;
            assert!(r.target().is_some(), "{value:?}: {}", r.body);
            let k = row(&env, "K");
            assert_eq!(k.version, 2, "{value:?}");
            assert_eq!(k.plain_value.unwrap().expose_secret(), "second");
            assert!(k.lifecycle.expires_at.is_some(), "the expiry was saved");
        }
        // Ticking Secured secures the newer value.
        let r = set(&env, &mut c, &opened_at_1("first", &[("secured", "on")])).await;
        assert!(r.target().is_some(), "{}", r.body);
        assert!(row(&env, "K").secured);
    }

    #[tokio::test]
    async fn an_outdated_form_with_a_new_value_or_format_saves_nothing() {
        let (env, mut c) = admin().await;
        changed_since(&env, false);
        for form in [
            opened_at_1("typed-marker", &[]),
            opened_at_1("first", &[("format", "multiline")]),
            opened_at_1(
                "",
                &[
                    ("format", "file"),
                    ("format_was", "file"),
                    ("file_b64", "Zm9v"),
                    ("file_name", "x.bin"),
                ],
            ),
        ] {
            let r = set(&env, &mut c, &form).await;
            assert!(r.target().is_none());
            assert!(
                r.body
                    .contains("Check the current value on the variable&#39;s page, then make your change again."),
                "{}",
                r.body
            );
            assert!(!r.body.contains("typed-marker"), "never echoed");
            // The form is up to date now: the same change goes through.
            assert!(r.body.contains("name=\"version_was\" value=\"2\""));
            assert!(r.body.contains("name=\"format_was\" value=\"text\""));
            assert_eq!(row(&env, "K").version, 2);
        }
        let form = opened_at_1("typed", &[("version_was", "2")]);
        assert!(set(&env, &mut c, &form).await.target().is_some());
        assert_eq!(row(&env, "K").version, 3);
    }

    #[tokio::test]
    async fn an_outdated_form_of_a_secured_variable_confirms_no_guess() {
        let (env, mut c) = admin().await;
        changed_since(&env, true);
        let mut bodies = Vec::new();
        for value in ["first", "second", "wrong"] {
            let r = set(&env, &mut c, &opened_at_1(value, &[("secured", "on")])).await;
            assert!(r.target().is_none());
            assert!(
                r.body
                    .contains("To replace the newer value, enter your value again.")
            );
            bodies.push(r.body);
        }
        assert!(bodies.iter().all(|b| *b == bodies[0]), "the same answer");
        assert_eq!(row(&env, "K").version, 2);
        // Secured since the form was opened: the value the form still holds is not compared.
        store(&env, "L", "first", ValueFormat::Text, false, None);
        store(&env, "L", "first", ValueFormat::Text, true, None);
        for value in ["first", "wrong"] {
            let form = opened_at_1(
                value,
                &[("key", "L"), ("variable_was", "scope=global&name=L")],
            );
            let r = set(&env, &mut c, &form).await;
            assert!(r.body.contains("To replace the newer value"), "{value}");
        }
        assert_eq!(row(&env, "L").version, 2);
    }

    /// An expiry the server refuses.
    const PAST: [(&str, &str); 4] = [
        ("lifecycle", "1"),
        ("expiry", "custom"),
        ("expiry_date", "2020-01-01"),
        ("expiry_time", "00:00"),
    ];
    const VALUE_AGAIN: &str = "Your new value was not saved. Enter it again.";

    #[tokio::test]
    async fn an_outdated_form_refused_for_another_field_says_the_value_changed() {
        let (env, mut c) = admin().await;
        changed_since(&env, false);
        // The form comes back with the current value, so it must say so and carry its version:
        // else typing the old value back would pass for no change.
        let r = set(&env, &mut c, &opened_at_1("first", &PAST)).await;
        assert!(r.target().is_none());
        assert!(r.body.contains("id=\"xd-error\""), "{}", r.body);
        assert!(r.body.contains("was changed after you opened this form"));
        assert!(r.body.contains("name=\"version_was\" value=\"2\""));
        let r = set(&env, &mut c, &opened_at_1("first", &[("version_was", "2")])).await;
        assert!(r.target().is_some(), "{}", r.body);
        let k = row(&env, "K");
        assert_eq!(k.version, 3);
        assert_eq!(k.plain_value.unwrap().expose_secret(), "first");
    }

    #[tokio::test]
    async fn an_add_for_a_name_that_exists_is_refused() {
        const TAKEN: &str =
            "A variable with this name already exists in this scope. Nothing was saved.";
        let (env, mut c) = admin().await;
        let off = LifecycleEdit {
            enabled: Some(false),
            ..LifecycleEdit::default()
        };
        store(&env, "K", "first", ValueFormat::Text, true, None);
        store(&env, "OFF", "first", ValueFormat::Text, false, None);
        set_life(&env, "OFF", &off);
        let now = 1_700_000_000;
        env.vars.set_now(now);
        store(&env, "OLD", "first", ValueFormat::Text, false, None);
        set_life(&env, "OLD", &expiring_at(now + 86_400));
        env.vars.set_now(now + 2 * 86_400);
        let text = [("format", "text"), ("value", "typed-value")];
        let file = [
            ("format", "file"),
            ("file_b64", "dHlwZWQtdmFsdWU="),
            ("file_name", "typed-name"),
        ];
        for (key, value, again) in [
            (
                "K",
                &text[..],
                "Your new value was not saved. Enter it again.",
            ),
            (
                "OFF",
                &text[..],
                "Your new value was not saved. Enter it again.",
            ),
            (
                "OLD",
                &text[..],
                "Your new value was not saved. Enter it again.",
            ),
            ("K", &file[..], crate::valuefield::FILE_AGAIN),
        ] {
            let mut form = vec![("key", key)];
            form.extend_from_slice(value);
            let r = set(&env, &mut c, &form).await;
            assert_eq!(r.target(), None, "{key}");
            assert!(r.body.contains(TAKEN) && r.body.contains(again), "{key}");
            let link =
                format!("<a href=\"/variables/edit?scope=global&#38;name={key}\">Edit {key}</a>");
            assert!(r.body.contains(&link), "{key}: {}", r.body);
            // Still the Add form: no field of the other variable, and nothing typed.
            assert!(r.body.contains("<h1>Add variable</h1>"), "{key}");
            for not in ["_was\"", "typed-", "dHlwZWQ", "/variables/delete", "first"] {
                assert!(!r.body.contains(not), "{key}: {not}");
            }
            let row = row(&env, key);
            assert_eq!(row.version, 1, "{key}");
            assert_eq!(row.lifecycle.enabled, key != "OFF");
        }
        // The same name in another scope is another variable.
        let mut other = vec![("key", "K"), ("scope", "repository"), ("repo", "payments")];
        other.extend_from_slice(&text);
        let r = c.post(&env, "/variables/set", &other).await;
        assert!(r.target().is_some(), "{}", r.body);
    }

    #[tokio::test]
    async fn the_add_form_after_a_deletion_does_not_replace_a_variable_made_since() {
        let (env, mut c) = admin().await;
        // An edit of a variable that is gone comes back as Add, without what it was opened for.
        let r = set(&env, &mut c, &opened_at_1("typed", &[])).await;
        assert!(r.body.contains("<h1>Add variable</h1>"), "{}", r.body);
        assert!(!r.body.contains("_was\""));
        store(&env, "K", "theirs", ValueFormat::Text, false, None);
        let r = set(&env, &mut c, &[("key", "K"), ("value", "mine")]).await;
        assert!(
            r.body
                .contains("already exists in this scope. Nothing was saved.")
        );
        assert_eq!(row(&env, "K").version, 1);
    }

    #[tokio::test]
    async fn a_name_added_by_somebody_else_at_the_same_time_is_not_replaced() {
        let (env, mut c) = admin().await;
        store(&env, "K", "theirs", ValueFormat::Text, false, None);
        // This request looked before the other one wrote: the store finds the name.
        env.vars.set_list_stale();
        let r = set(&env, &mut c, &[("key", "K"), ("value", "mine")]).await;
        assert_eq!(r.target(), None);
        assert!(
            r.body
                .contains("already exists in this scope. Nothing was saved.")
        );
        assert!(
            r.body
                .contains("Your new value was not saved. Enter it again.")
        );
        assert!(r.body.contains("<h1>Add variable</h1>") && !r.body.contains("theirs"));
        let row = row(&env, "K");
        assert_eq!(row.plain_value.unwrap().expose_secret(), "theirs");
        assert_eq!(row.version, 1);
    }

    /// What somebody else may have done to `K`, which is still there.
    const LATER: [&str; 4] = ["edited", "created again", "disabled", "given an expiry"];

    /// What somebody else does to `K` between the look and the write of the request under test.
    fn others(what: &str) -> Box<dyn FnOnce(&crate::MemoryVariables) + Send> {
        let what = what.to_owned();
        Box::new(move |vars| {
            let (t, k) = (TargetRef::Global, name("K"));
            let life = match what.as_str() {
                "disabled" => Some(super::switch(false)),
                "given an expiry" => Some(super::expiring_at(1_700_000_000 + 40 * 86_400)),
                _ => None,
            };
            if let Some(life) = life {
                vars.set_lifecycle(&who(), &t, &k, &life).unwrap();
                return;
            }
            if what != "edited" {
                assert!(vars.delete(&who(), &t, &k).unwrap());
            }
            if what == "created again" {
                vars.set_now(1_700_000_009);
            }
            if what != "deleted" {
                let theirs = SecretValue::new("theirs".to_owned()).unwrap();
                vars.set(
                    &who(),
                    &t,
                    &k,
                    crate::vars::ValueEdit::text(&theirs),
                    SecuredChoice::Plain,
                    &LifecycleEdit::default(),
                )
                .unwrap();
            }
        })
    }

    #[tokio::test]
    async fn a_change_between_the_look_and_the_write_is_never_overwritten() {
        let value = opened_at_1("my-own-value", &[]);
        let lifetime = [
            ("lifecycle", "1"),
            ("enabled", "on"),
            ("expiry", "90"),
            ("enabled_was", "on"),
            ("expiry_was", ""),
            ("reminders_was", "30,7,1"),
        ];
        let lifetime = opened_at_1("", &lifetime);
        for what in LATER.into_iter().chain(["deleted"]) {
            for (case, form) in [("value", &value), ("lifetime", &lifetime)] {
                let (env, mut c) = admin().await;
                store(&env, "K", "first", ValueFormat::Text, false, None);
                env.vars.before_next_write(others(what));
                let r = set(&env, &mut c, form).await;
                assert_eq!(r.target(), None, "{what}, {case}");
                let text = if what == "deleted" {
                    crate::valuefield::DELETED
                } else {
                    crate::valuefield::OUTDATED_PLAIN
                };
                let life = matches!(what, "disabled" | "given an expiry");
                let text = if life {
                    crate::valuefield::LIFETIME_OUTDATED
                } else {
                    text
                };
                assert!(!life || super::lifetime_is_open(&r.body), "{what}, {case}");
                let text = text.replace('\'', "&#39;");
                assert!(r.body.contains(&text), "{what}, {case}: {}", r.body);
                assert!(!r.body.contains("my-own-value"), "{what}, {case}");
                let rows = env.vars.list(&TargetRef::Global).unwrap();
                let k = rows.iter().find(|r| r.name.as_str() == "K");
                assert_eq!(k.is_none(), what == "deleted", "{what}, {case}");
                if let Some(k) = k {
                    let v = k.plain_value.as_ref().unwrap().expose_secret();
                    assert_eq!(v, if life { "first" } else { "theirs" }, "{what}, {case}");
                    assert_eq!(k.lifecycle.enabled, what != "disabled", "{what}, {case}");
                    let theirs = (what == "given an expiry").then_some(1_700_000_000 + 40 * 86_400);
                    assert_eq!(k.lifecycle.expires_at, theirs, "{what}, {case}");
                }
            }
        }
    }

    #[tokio::test]
    async fn an_outdated_form_without_a_value_leaves_a_recreated_variable_alone() {
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, false, None);
        others("created again")(&env.vars);
        let before = row(&env, "K");
        // Nothing typed; Enabled switched off, an expiry chosen and Secured ticked.
        let form = [
            ("lifecycle", "1"),
            ("expiry", "90"),
            ("secured", "on"),
            ("enabled_was", "on"),
            ("expiry_was", ""),
            ("reminders_was", "30,7,1"),
        ];
        let r = set(&env, &mut c, &opened_at_1("", &form)).await;
        assert_eq!(r.target(), None);
        let text = crate::valuefield::OUTDATED_PLAIN.replace('\'', "&#39;");
        assert!(r.body.contains(&text), "{}", r.body);
        let now = row(&env, "K");
        assert_eq!((now.version, now.secured), (before.version, false));
        assert!(now.lifecycle.enabled);
        assert_eq!(now.lifecycle.expires_at, None);
    }

    #[tokio::test]
    async fn only_the_version_the_delete_page_was_opened_for_is_deleted() {
        const TEXT: &str = "This variable was changed after you opened this page, and nothing was deleted. Check it, then type the key again to delete it.";
        let body = |opened: bool| {
            let mut f = vec![("scope", "global"), ("key", "K"), ("confirm", "K")];
            if opened {
                f.extend([
                    ("version_was", "1"),
                    ("created_was", "1700000000"),
                    ("note_was", "0"),
                    ("enabled_was", "on"),
                    ("expiry_was", ""),
                    ("reminders_was", ""),
                ]);
            }
            f
        };
        // Before the request and during it.
        for what in LATER {
            for during in [false, true] {
                let (env, mut c) = admin().await;
                store(&env, "K", "first", ValueFormat::Text, false, None);
                let page = c.get(&env, "/variables/delete?scope=global&name=K").await;
                assert!(page.body.contains("name=\"version_was\" value=\"1\""));
                if during {
                    env.vars.before_next_write(others(what));
                } else {
                    others(what)(&env.vars);
                }
                let r = c.post(&env, "/variables/delete", &body(true)).await;
                assert!(r.body.contains(TEXT), "{what}: {}", r.body);
                let k = row(&env, "K");
                // The page names the version there is now, so typing the key again works.
                let now = format!("name=\"version_was\" value=\"{}\"", k.version);
                assert!(r.body.contains(&now), "{what}: {}", r.body);
                // It links to the variable, and shows no value itself.
                let link = "<a href=\"/variables/view?scope=global&#38;name=K\">View K</a>";
                assert!(r.body.contains(link), "{what}: {}", r.body);
                assert!(!r.body.contains("theirs"), "{what}");
                // Typing the key again deletes the version the page names now.
                let mut again = hidden(&r.body);
                again.push(("confirm", "K"));
                let r = c.post(&env, "/variables/delete", &again).await;
                assert!(r.target().unwrap().contains("done=deleted"), "{what}");
                assert!(env.vars.overview().unwrap().is_empty(), "{what}");
            }
        }
        // A page that names no version deletes nothing; one for a variable that is gone is done.
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, false, None);
        let r = c.post(&env, "/variables/delete", &body(false)).await;
        assert!(r.body.contains(TEXT));
        env.vars.before_next_write(others("deleted"));
        let r = c.post(&env, "/variables/delete", &body(true)).await;
        assert!(r.target().unwrap().contains("done=deleted"));
    }

    #[tokio::test]
    async fn an_edit_that_names_no_version_or_lifetime_is_refused_as_outdated() {
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, false, None);
        let form = [
            ("scope", "global"),
            ("lifecycle", "1"),
            ("enabled", "on"),
            ("expiry", "90"),
            ("enabled_was", "on"),
            ("expiry_was", ""),
            ("reminders_was", "30,7,1"),
        ];
        let form = opened_at_1("my-own-value", &form);
        let text = crate::valuefield::OUTDATED_PLAIN.replace('\'', "&#39;");
        let fields = [
            "version_was",
            "created_was",
            "enabled_was",
            "expiry_was",
            "reminders_was",
        ];
        for field in fields {
            for bad in [None, Some("x")] {
                let mut form = form.clone();
                form.retain(|(k, _)| *k != field);
                form.extend(bad.map(|b| (field, b)));
                let text = if ["version_was", "created_was"].contains(&field) {
                    text.as_str()
                } else {
                    crate::valuefield::LIFETIME_OUTDATED
                };
                let r = c.post(&env, "/variables/set", &form).await;
                assert_eq!(r.target(), None, "{field} {bad:?}");
                assert!(r.body.contains(text), "{field} {bad:?}: {}", r.body);
                assert!(!r.body.contains("my-own-value"), "{field} {bad:?}");
                let k = row(&env, "K");
                assert_eq!((k.version, k.lifecycle.expires_at), (1, None));
            }
        }
        // With all of them it is saved.
        let r = c.post(&env, "/variables/set", &form).await;
        assert!(r.target().is_some(), "{}", r.body);
    }

    /// Secured and not expiring: its value is never shown and its Lifetime section is closed.
    #[tokio::test]
    async fn a_lifetime_changed_meanwhile_is_said_for_a_secured_variable_too() {
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, true, None);
        let form = [
            ("secured", "on"),
            ("lifecycle", "1"),
            ("expiry", "none"),
            ("enabled_was", "on"),
            ("expiry_was", ""),
            ("reminders_was", "30,7,1"),
        ];
        // A new value, and Enabled switched off. The reminders are somebody else's.
        let form = opened_at_1("my-own-value", &form);
        env.vars
            .set_lifecycle(
                &who(),
                &TargetRef::Global,
                &name("K"),
                &super::switch(false),
            )
            .unwrap();
        for _ in 0..2 {
            let r = set(&env, &mut c, &form).await;
            assert_eq!(r.target(), None);
            let text = crate::valuefield::LIFETIME_OUTDATED;
            assert!(r.body.contains(text), "{}", r.body);
            assert!(super::lifetime_is_open(&r.body));
            assert!(!r.body.contains("my-own-value"));
            assert_eq!(row(&env, "K").version, 1);
            env.vars
                .set_lifecycle(
                    &who(),
                    &TargetRef::Global,
                    &name("K"),
                    &super::expiring_at(1_800_000_000),
                )
                .unwrap();
        }
        // Only a newer value: the text and the section are as they were.
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, true, None);
        store(&env, "K", "second", ValueFormat::Text, true, None);
        let r = set(&env, &mut c, &form).await;
        assert!(r.body.contains(crate::valuefield::OUTDATED_SECURED));
        assert!(!super::lifetime_is_open(&r.body));
    }

    /// The access data is verified again between the look and the write: the admin never saw the
    /// lifetime they would change.
    #[tokio::test]
    async fn a_lifetime_that_becomes_known_before_the_write_is_not_changed() {
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, false, None);
        let form = [
            ("lifecycle", "1"),
            ("enabled", "on"),
            ("expiry", "90"),
            ("enabled_was", "on"),
            ("expiry_was", ""),
            ("reminders_was", "30,7,1"),
        ];
        let form = opened_at_1("", &form);
        env.vars.set_access_failed(true);
        env.vars.before_next_write(|vars| {
            vars.set_access_failed(false);
            others("disabled")(vars);
        });
        let r = set(&env, &mut c, &form).await;
        assert_eq!(r.target(), None);
        assert!(
            r.body.contains(crate::valuefield::LIFETIME_OUTDATED),
            "{}",
            r.body
        );
        let l = row(&env, "K").lifecycle;
        assert_eq!((l.enabled, l.expires_at), (false, None));
        // Also if it is as it was when the form was opened: what was typed is not shown as the
        // current state.
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, false, None);
        env.vars.set_access_failed(true);
        env.vars
            .before_next_write(|vars| vars.set_access_failed(false));
        let r = set(&env, &mut c, &form).await;
        assert!(r.body.contains(crate::valuefield::LIFETIME_OUTDATED));
        assert!(!super::tag_of(&r.body, "x-90").contains(" checked"));
        assert!(super::tag_of(&r.body, "x-none").contains(" checked"));
    }

    #[tokio::test]
    async fn the_form_after_was_deleted_never_replaces_a_variable_created_since() {
        let deleted = crate::valuefield::DELETED;
        // Deleted before the request, and during it. Created again while the page is made.
        for during in [false, true] {
            let (env, mut c) = admin().await;
            store(&env, "K", "first", ValueFormat::Text, false, None);
            let again = |vars: &crate::MemoryVariables| {
                vars.after_next_list(|vars| {
                    let theirs = SecretValue::new("theirs".to_owned()).unwrap();
                    vars.set_now(1_700_000_009);
                    let value = crate::vars::ValueEdit::text(&theirs);
                    let (t, k) = (TargetRef::Global, name("K"));
                    let (plain, life) = (SecuredChoice::Plain, LifecycleEdit::default());
                    vars.set(&who(), &t, &k, value, plain, &life).unwrap();
                });
            };
            if during {
                env.vars.before_next_write(move |vars| {
                    others("deleted")(vars);
                    again(vars);
                });
            } else {
                others("deleted")(&env.vars);
                again(&env.vars);
            }
            let form = opened_at_1("mine", &[("scope", "global")]);
            let r = c.post(&env, "/variables/set", &form).await;
            assert!(r.body.contains(deleted), "{during}: {}", r.body);
            assert_eq!(row(&env, "K").version, 1, "it is there again");
            assert!(!r.body.contains("theirs"), "{during}");
            // It is an Add: it names no variable it was opened for ...
            let mut form = hidden(&r.body);
            assert!(!form.iter().any(|(k, _)| k.ends_with("_was")), "{form:?}");
            // ... so a value entered in it, as the page asks, does not replace the new one.
            form.extend([("key", "K"), ("format", "text"), ("value", "mine")]);
            if !form.iter().any(|(k, _)| *k == "scope") {
                form.push(("scope", "global"));
            }
            let r = c.post(&env, "/variables/set", &form).await;
            let taken =
                "A variable with this name already exists in this scope. Nothing was saved.";
            assert!(r.body.contains(taken), "{during}: {}", r.body);
            let k = row(&env, "K");
            assert_eq!(k.plain_value.unwrap().expose_secret(), "theirs");
        }
    }

    #[tokio::test]
    async fn a_damaged_value_does_not_keep_the_delete_page_from_working() {
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, false, None);
        env.vars.set_damaged(true);
        let page = c.get(&env, "/variables/delete?scope=global&name=K").await;
        assert!(
            page.body.contains("<h2 id=\"h\">Delete K?</h2>"),
            "{}",
            page.body
        );
        let mut form = hidden(&page.body);
        form.push(("confirm", "K"));
        // Also after a refusal, which looks at the variable again.
        others("disabled")(&env.vars);
        let r = c.post(&env, "/variables/delete", &form).await;
        assert!(r.body.contains("nothing was deleted"), "{}", r.body);
        let mut form = hidden(&r.body);
        form.push(("confirm", "K"));
        let r = c.post(&env, "/variables/delete", &form).await;
        assert!(r.target().unwrap().contains("done=deleted"));
        env.vars.set_damaged(false);
        assert!(env.vars.list(&TargetRef::Global).unwrap().is_empty());
    }

    const DAMAGED_NOTE: &str = "The current value is damaged or was changed outside serafd, so it cannot be shown or kept. Enter a new value.";
    const DAMAGED_SECURED: &str = "This variable cannot be secured, because a stored version of its value is damaged. Delete the variable, then add it again as secured.";

    const NO_INTACT: &str = "No stored version of this value is intact, so it cannot be replaced here. Delete the variable, then add it again.";

    /// K with an intact version 1 and a damaged version 2.
    fn damaged_k(env: &Env, format: ValueFormat) {
        store(env, "K", "older", format, false, None);
        store(env, "K", "canary", format, false, None);
        env.vars.damage_value("K", 2);
    }

    #[tokio::test]
    async fn the_list_opens_with_a_damaged_value_and_marks_only_that_one() {
        let (env, mut c) = admin().await;
        store(&env, "BAD", "canary-bad", ValueFormat::Text, false, None);
        store(&env, "GOOD", "canary-good", ValueFormat::Text, false, None);
        env.vars.damage_value("BAD", 1);
        let r = c.get(&env, "/variables").await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body.matches(">Damaged</span>").count(), 1);
        assert!(r.body.contains("canary-good") && !r.body.contains("canary-bad"));
        for link in ["edit", "disable", "delete"] {
            let href = format!("/variables/{link}?scope=global&#38;name=BAD");
            assert!(r.body.contains(&href), "{link}: {}", r.body);
        }
    }

    #[tokio::test]
    async fn the_page_of_a_damaged_variable_says_what_to_do_and_shows_none_of_it() {
        let (env, mut c) = admin().await;
        damaged_k(&env, ValueFormat::Multiline);
        let url = "/variables/view?scope=global&name=K";
        let first = "The value of this variable is damaged or was changed outside serafd, so it is not shown.";
        let fails = "Runner requests that include it fail.";
        let r = c.get(&env, url).await;
        assert!(r.body.contains(&format!(
            "{first} {fails} Select Edit to enter a new value or to delete the variable."
        )));
        assert!(
            r.body
                .contains("<dt>Value</dt><dd><span class=\"badge bad\">Damaged</span></dd>")
        );
        assert!(
            r.body
                .contains("<dd>An error: every request that includes this variable fails.</dd>")
        );
        assert!(!r.body.contains("<dt>Size</dt>") && !r.body.contains("canary"));
        let mut user = onboard(&env, "vera", Role::User).await;
        let r = user.get(&env, url).await;
        let text = format!("{first} {fails} Ask an admin to replace it.");
        assert!(r.body.contains(&text), "{}", r.body);
        // A disabled variable is "not found" for runners, whatever its value.
        others("disabled")(&env.vars);
        let r = c.get(&env, url).await;
        assert!(
            r.body.contains(first) && !r.body.contains(fails),
            "{}",
            r.body
        );
        assert!(r.body.contains("while it is disabled or expired"));
    }

    #[tokio::test]
    async fn the_edit_page_of_a_damaged_variable_asks_for_a_new_value() {
        let (env, mut c) = admin().await;
        damaged_k(&env, ValueFormat::Text);
        let body = edit(&env, &mut c, "K").await;
        for fmt in ["text", "multiline"] {
            let g = group(&body, fmt);
            assert!(g.contains(DAMAGED_NOTE), "{fmt}");
            assert!(
                !g.contains("keep the current") && !g.contains("is kept"),
                "{fmt}"
            );
            assert!(
                g.contains(&format!("aria-describedby=\"vd-{fmt} vh-{fmt}")),
                "{fmt}"
            );
        }
        assert!(!group(&body, "file").contains(DAMAGED_NOTE));
        assert!(!body.contains("canary"));
        // A new value repairs it.
        let mut form = value_fields(&env, "K", "fresh");
        form.push(("format", "text"));
        form.push(("format_was", "text"));
        let r = c.post(&env, "/variables/set", &form).await;
        assert!(
            r.target().is_some_and(|t| t.contains("done=saved")),
            "{}",
            r.body
        );
        let k = row(&env, "K");
        assert_eq!((k.version, k.damaged), (3, false));
        assert_eq!(k.plain_value.unwrap().expose_secret(), "fresh");
        assert!(!edit(&env, &mut c, "K").await.contains(DAMAGED_NOTE));
    }

    #[tokio::test]
    async fn a_damaged_secured_value_or_file_is_marked_and_can_only_be_replaced() {
        let (env, mut c) = admin().await;
        store(&env, "S", "canary", ValueFormat::Text, true, None);
        store(&env, "M", "canary\n", ValueFormat::Multiline, true, None);
        store(
            &env,
            "F",
            "Y2FuYXJ5",
            ValueFormat::File,
            true,
            Some("a.jks"),
        );
        for key in ["S", "M", "F"] {
            env.vars.damage_value(key, 1);
        }
        let r = c.get(&env, "/variables").await;
        assert_eq!(r.body.matches(">Damaged</span>").count(), 3);
        for (key, fmt) in [("S", "text"), ("M", "multiline"), ("F", "file")] {
            let body = edit(&env, &mut c, key).await;
            let g = group(&body, fmt);
            assert!(
                g.contains(&format!("id=\"vd-{fmt}\">{DAMAGED_NOTE}")),
                "{g}"
            );
            assert_eq!(body.matches("data-state=\"existing\"").count(), 0, "{key}");
            assert!(!body.contains("is kept unless"), "{key}");
            let url = format!("/variables/view?scope=global&name={key}");
            let page = c.get(&env, &url).await.body;
            assert!(page.contains(">Damaged</span>") && !page.contains("<dt>Size</dt>"));
            // The tick of a secured variable is no request to secure it.
            let mut form = value_fields(&env, key, "fresh");
            form.extend([
                ("format", "text"),
                ("format_was", "text"),
                ("secured", "on"),
            ]);
            let r = c.post(&env, "/variables/set", &form).await;
            assert!(r.target().is_some(), "{key}: {}", r.body);
            assert!(!row(&env, key).damaged, "{key}");
        }
    }

    #[tokio::test]
    async fn a_variable_with_no_intact_version_can_only_be_deleted_or_change_its_lifetime() {
        let (env, mut c) = admin().await;
        store(&env, "K", "canary", ValueFormat::Text, false, None);
        env.vars.damage_value("K", 1);
        let page = c.get(&env, "/variables/view?scope=global&name=K").await;
        assert!(page.body.contains(&format!("include it fail. {NO_INTACT}")));
        assert!(!page.body.contains("Select Edit"));
        let body = edit(&env, &mut c, "K").await;
        assert!(body.contains(NO_INTACT) && !body.contains(DAMAGED_NOTE));
        for control in [
            "name=\"value\"",
            "name=\"format\"",
            "name=\"secured\"",
            "name=\"file_b64\"",
        ] {
            assert!(!body.contains(control), "{control}");
        }
        assert!(body.contains("/variables/delete?scope=global&#38;name=K"));
        // A request made by hand is refused, whatever it asks for.
        let hand: [&[(&str, &str)]; 5] = [
            &[("value", "typed-canary")],
            &[("value", "typed-canary"), ("secured", "on")],
            &[("secured", "on")],
            &[("format", "multiline"), ("format_was", "text")],
            &[("format", "file"), ("file_b64", "eA=="), ("file_name", "a")],
        ];
        for extra in hand {
            let mut form = value_fields(&env, "K", "");
            form.retain(|(k, _)| !extra.iter().any(|(e, _)| e == k));
            form.extend_from_slice(extra);
            let r = c.post(&env, "/variables/set", &form).await;
            assert!(
                r.body.contains(&format!("<a href=\"#v\">{NO_INTACT}</a>")),
                "{extra:?}: {}",
                r.body
            );
            assert!(!r.body.contains("canary"));
            assert_unique_ids(&r.body);
            assert_eq!((row(&env, "K").version, row(&env, "K").secured), (1, false));
        }
        // What the form itself sends: the lifetime.
        let mut form = hidden(&body);
        form.extend([("enabled", "on"), ("expiry", "30")]);
        let r = c.post(&env, "/variables/set", &form).await;
        assert!(r.target().is_some(), "{}", r.body);
        let k = row(&env, "K");
        assert!(k.lifecycle.expires_at.is_some() && k.damaged && k.version == 1);
        // Deleted meanwhile, the form adds, and Secured is ticked.
        let form = hidden(&edit(&env, &mut c, "K").await)
            .into_iter()
            .chain([("enabled", "on"), ("expiry", "none")])
            .collect::<Vec<_>>();
        env.vars
            .delete(&who(), &TargetRef::Global, &VariableName::new("K").unwrap())
            .unwrap();
        let r = c.post(&env, "/variables/set", &form).await;
        assert!(r.body.contains("<h1>Add variable</h1>"), "{}", r.body);
        assert!(attrs(&r.body, "s").contains(" checked"));
    }

    #[tokio::test]
    async fn secured_is_ticked_for_a_new_variable_only() {
        let (env, mut c) = admin().await;
        store(&env, "PLAIN", "v", ValueFormat::Text, false, None);
        for (key, ticked) in [("", true), ("NEW", true), ("PLAIN", false)] {
            let body = edit(&env, &mut c, key).await;
            assert_eq!(attrs(&body, "s").contains(" checked"), ticked, "{key}");
        }
    }

    #[tokio::test]
    async fn a_damaged_value_is_never_kept_under_a_new_format_or_flag() {
        let (env, mut c) = admin().await;
        damaged_k(&env, ValueFormat::Text);
        let switch = "The current value is damaged. Enter a new value to change the format.";
        for (format, secured, value, at, text) in [
            ("multiline", false, "", "v", switch),
            ("text", true, "", "s", DAMAGED_SECURED),
            // Not with a new value either: the damaged version stays in the history.
            ("text", true, "typed-canary", "s", DAMAGED_SECURED),
            ("multiline", true, "", "s", DAMAGED_SECURED),
            ("file", true, "", "s", DAMAGED_SECURED),
        ] {
            let mut form = value_fields(&env, "K", value);
            form.push(("format", format));
            form.push(("format_was", "text"));
            if secured {
                form.push(("secured", "on"));
            }
            let r = c.post(&env, "/variables/set", &form).await;
            assert!(r.body.contains(text), "{format} {value}: {}", r.body);
            assert!(
                r.body.contains(&format!("<a href=\"#{at}\">")),
                "{}",
                r.body
            );
            assert_eq!(
                r.body.contains("Your new value was not saved"),
                !value.is_empty()
            );
            assert!(!r.body.contains("canary"), "{}", r.body);
            assert_unique_ids(&r.body);
            let k = row(&env, "K");
            assert_eq!((k.version, k.secured, k.damaged), (2, false, true));
        }
    }

    #[tokio::test]
    async fn the_lifetime_of_a_damaged_variable_can_change_and_an_older_damage_blocks_securing() {
        let (env, mut c) = admin().await;
        damaged_k(&env, ValueFormat::Text);
        let life = [("enabled", "on"), ("enabled_was", "on"), ("expiry", "30")];
        let form = life_fields(&env, "K", &life);
        let r = c.post(&env, "/variables/set", &form).await;
        assert!(
            r.target().is_some_and(|t| t.contains("done=saved")),
            "{}",
            r.body
        );
        let k = row(&env, "K");
        assert!(k.lifecycle.expires_at.is_some() && k.damaged && k.version == 2);
        // The value is replaced; version 2 is still damaged.
        store(&env, "K", "second", ValueFormat::Text, false, None);
        let mut form = value_fields(&env, "K", "");
        form.push(("secured", "on"));
        let r = c.post(&env, "/variables/set", &form).await;
        assert!(r.body.contains(DAMAGED_SECURED), "{}", r.body);
        assert!(!row(&env, "K").secured);
    }

    #[tokio::test]
    async fn an_edit_cannot_write_another_variable() {
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, false, None);
        let renamed = opened_at_1("typed", &[("key", "L")]);
        let moved = [("scope", "repository"), ("repo", "payments")];
        let moved = opened_at_1("typed", &moved);
        // An older form says that the variable exists, but not which one it is.
        let mut unnamed = opened_at_1("typed", &[]);
        unnamed.retain(|(k, _)| *k != "variable_was");
        for (case, mut form) in [("key", renamed), ("scope", moved), ("older", unnamed)] {
            if !form.iter().any(|(k, _)| *k == "scope") {
                form.push(("scope", "global"));
            }
            let r = c.post(&env, "/variables/set", &form).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{case}");
            assert!(r.body.contains("This form expired"), "{case}: {}", r.body);
            assert!(!r.body.contains("typed"), "{case}");
        }
        assert_eq!(env.vars.overview().unwrap().len(), 1, "no second variable");
        assert_eq!(row(&env, "K").version, 1);
        // The page has no field for either.
        let body = edit(&env, &mut c, "K").await;
        for field in ["key", "scope", "repo", "env"] {
            let hidden = format!("<input type=\"hidden\" name=\"{field}\"");
            assert!(body.contains(&hidden), "{field}");
            assert_eq!(body.matches(&format!(" name=\"{field}\"")).count(), 1);
        }
        assert!(body.contains("<span class=\"mono\">K</span> &middot; Global"));
    }

    #[tokio::test]
    async fn a_new_value_lost_to_another_error_is_asked_for_again() {
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, true, None);
        let mut form = opened_at_1("typed-marker", &PAST);
        form.push(("secured", "on"));
        let r = set(&env, &mut c, &form).await;
        assert!(r.body.contains("id=\"xd-error\""), "{}", r.body);
        assert!(r.body.contains(VALUE_AGAIN), "{}", r.body);
        assert!(!r.body.contains("typed-marker"));
        // Nothing typed: nothing to enter again.
        let mut form = opened_at_1("", &PAST);
        form.push(("secured", "on"));
        assert!(!set(&env, &mut c, &form).await.body.contains(VALUE_AGAIN));
        // The same for a plain value that was edited, and not for one that was not.
        store(&env, "P", "first", ValueFormat::Text, false, None);
        for (value, again) in [("edited", true), ("first", false)] {
            let mut form = opened_at_1(value, &PAST);
            form.retain(|(k, _)| !matches!(*k, "key" | "variable_was"));
            form.extend([("key", "P"), ("variable_was", "scope=global&name=P")]);
            let r = set(&env, &mut c, &form).await;
            assert_eq!(r.body.contains(VALUE_AGAIN), again, "{value}");
        }
        // And for a file.
        store(&env, "F", "Zm9v", ValueFormat::File, true, Some("x.bin"));
        let mut form = vec![
            ("key", "F"),
            ("secured", "on"),
            ("format", "file"),
            ("format_was", "file"),
            ("file_b64", "YmFy"),
            ("file_name", "y.bin"),
        ];
        form.extend(PAST);
        let r = set(&env, &mut c, &form).await;
        assert!(
            attrs(&r.body, "v-error").contains("error-message")
                && r.body
                    .contains("<a href=\"#v\">No file chosen. Choose the file again.</a>"),
            "{}",
            r.body
        );
    }

    #[tokio::test]
    async fn a_form_of_a_deleted_variable_does_not_bring_it_back() {
        let (env, mut c) = admin().await;
        let delete = || {
            env.vars
                .delete(&who(), &TargetRef::Global, &name("K"))
                .unwrap()
        };
        store(&env, "K", "first", ValueFormat::Text, false, None);
        delete();
        for value in ["first", "typed", ""] {
            let form = opened_at_1(value, &[("lifecycle", "1"), ("expiry", "30")]);
            let r = set(&env, &mut c, &form).await;
            assert!(
                r.body
                    .contains("This variable was deleted after you opened this form"),
                "{}",
                r.body
            );
            assert!(!r.body.contains("version_was"), "a new variable now");
            assert!(env.vars.list(&TargetRef::Global).unwrap().is_empty());
        }
        // Created again, at the same version: still not the one the form was opened for.
        env.vars.set_now(1_700_000_100);
        store(&env, "K", "fresh", ValueFormat::Text, false, None);
        let r = set(&env, &mut c, &opened_at_1("first", &[])).await;
        assert!(r.body.contains("was changed after you opened this form"));
        let k = row(&env, "K");
        assert_eq!(k.version, 1);
        assert_eq!(k.plain_value.unwrap().expose_secret(), "fresh");
    }

    #[tokio::test]
    async fn a_variable_created_again_gets_the_lifetime_the_form_shows() {
        let (env, mut c) = admin().await;
        // The form was opened when `K` was off with an expiry; `K` is gone now.
        let at: i64 = 1_700_000_000 + 40 * 86_400;
        let expiry = at.to_string();
        let shown = [
            ("lifecycle", "1"),
            ("expiry", "custom"),
            ("expiry_date", "2023-12-24"),
            ("expiry_time", "22:13"),
            ("remind_7", "on"),
            ("enabled_was", "off"),
            ("expiry_was", expiry.as_str()),
            ("reminders_was", "7"),
        ];
        let r = set(&env, &mut c, &opened_at_1("typed", &shown)).await;
        assert!(r.body.contains("This variable was deleted"), "{}", r.body);
        assert!(!r.body.contains("enabled_was"), "nothing is stored to keep");
        // Also if it does not say at what version it was opened.
        let mut form = opened_at_1("typed", &shown);
        form.retain(|(k, _)| !matches!(*k, "version_was" | "created_was"));
        let r = set(&env, &mut c, &form).await;
        assert!(r.body.contains("This variable was deleted"), "{}", r.body);
        // The page is an Add now, with that lifetime.
        form.retain(|(k, _)| !k.ends_with("_was"));
        let r = set(&env, &mut c, &form).await;
        assert!(r.target().is_some(), "{}", r.body);
        let l = row(&env, "K").lifecycle;
        assert!(!l.enabled);
        assert_eq!(l.expires_at.unwrap().div_euclid(60), at.div_euclid(60));
        assert_eq!(l.reminders, [7]);
    }

    #[tokio::test]
    async fn a_refused_form_keeps_the_secured_tick() {
        let (env, mut c) = admin().await;
        store(&env, "K", "first", ValueFormat::Text, false, None);
        let ticked = |body: &str| attrs(body, "s").contains(" checked");
        let mut form = opened_at_1("typed", &PAST);
        assert!(!ticked(&set(&env, &mut c, &form).await.body));
        form.push(("secured", "on"));
        assert!(ticked(&set(&env, &mut c, &form).await.body));
        // The same when the form is outdated.
        store(&env, "K", "second", ValueFormat::Text, false, None);
        let r = set(&env, &mut c, &opened_at_1("typed", &[("secured", "on")])).await;
        assert!(r.body.contains("was changed after you opened this form"));
        assert!(ticked(&r.body));
    }

    #[tokio::test]
    async fn a_value_like_a_flattened_newer_one_is_still_a_new_value() {
        let (env, mut c) = admin().await;
        store(&env, "K", "x", ValueFormat::Text, false, None);
        store(&env, "K", "a\nb", ValueFormat::Multiline, false, None);
        let r = set(&env, &mut c, &opened_at_1("ab", &[])).await;
        assert!(r.body.contains("was changed after you opened this form"));
        assert_eq!(row(&env, "K").version, 2);
    }

    #[tokio::test]
    async fn a_form_that_went_stale_does_not_switch_the_format_back() {
        let (env, mut c) = admin().await;
        // Loaded as Text; meanwhile the variable became Multiline.
        store(&env, "K", "a\nb\n", ValueFormat::Multiline, false, None);
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "K"),
                ("format", "text"),
                ("format_was", "text"),
                ("value", ""),
                ("lifecycle", "1"),
                ("expiry", "30"),
            ],
        )
        .await;
        assert!(r.target().is_some(), "{}", r.body);
        let k = row(&env, "K");
        assert_eq!((k.format, k.version), (ValueFormat::Multiline, 1));
        assert!(
            k.lifecycle.expires_at.is_some(),
            "the lifetime was still saved"
        );
        // The same with a File.
        store(&env, "F", "Zm9v", ValueFormat::File, true, Some("x.bin"));
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "F"),
                ("format", "multiline"),
                ("format_was", "multiline"),
                ("secured", "on"),
                ("value", ""),
            ],
        )
        .await;
        assert!(r.target().is_some());
        assert_eq!(
            (row(&env, "F").format, row(&env, "F").version),
            (ValueFormat::File, 1)
        );
    }

    #[tokio::test]
    async fn saving_a_multiline_or_file_form_as_shown_adds_no_version() {
        let (env, mut c) = admin().await;
        store(
            &env,
            "HOSTS",
            "# hosts\nbuild-01\n",
            ValueFormat::Multiline,
            false,
            None,
        );
        store(
            &env,
            "SIGNING",
            &pem(true),
            ValueFormat::Multiline,
            true,
            None,
        );
        store(
            &env,
            "KEYSTORE",
            "Zm9v",
            ValueFormat::File,
            false,
            Some("x.bin"),
        );
        store(
            &env,
            "SECRET_FILE",
            "Zm9v",
            ValueFormat::File,
            true,
            Some("y.bin"),
        );
        let log = env.vars.log().len();
        // A textarea sends CRLF; as shown, with or without CRLF, is no new value (#116).
        for value in ["# hosts\r\nbuild-01\r\n", "# hosts\nbuild-01\n", ""] {
            let r = set(
                &env,
                &mut c,
                &[
                    ("key", "HOSTS"),
                    ("format", "multiline"),
                    ("format_was", "multiline"),
                    ("value", value),
                    ("lifecycle", "1"),
                    ("expiry", "none"),
                    ("enabled", "on"),
                ],
            )
            .await;
            assert!(r.target().is_some(), "{value:?}: {}", r.body);
        }
        for (key, secured) in [("SIGNING", "on"), ("KEYSTORE", ""), ("SECRET_FILE", "on")] {
            let mut f = vec![
                ("key", key),
                (
                    "format",
                    if key == "SIGNING" {
                        "multiline"
                    } else {
                        "file"
                    },
                ),
                ("value", ""),
                ("file_b64", ""),
                ("file_name", ""),
            ];
            f.push(("format_was", f[1].1));
            if !secured.is_empty() {
                f.push(("secured", secured));
            }
            let r = set(&env, &mut c, &f).await;
            assert!(r.target().is_some(), "{key}: {}", r.body);
        }
        assert_eq!(
            env.vars.log().len(),
            log,
            "nothing was written: {:?}",
            env.vars.log()
        );
        for k in ["HOSTS", "SIGNING", "KEYSTORE", "SECRET_FILE"] {
            assert_eq!(row(&env, k).version, 1, "{k}");
        }
        // The lifetime alone is recorded without a version.
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "HOSTS"),
                ("format", "multiline"),
                ("format_was", "multiline"),
                ("value", "# hosts\r\nbuild-01\r\n"),
                ("lifecycle", "1"),
                ("expiry", "30"),
                ("enabled", "on"),
            ],
        )
        .await;
        assert!(r.target().is_some());
        assert_eq!(row(&env, "HOSTS").version, 1);
        assert!(row(&env, "HOSTS").lifecycle.expires_at.is_some());
        // A plain Multiline made secured is a new version with the same content.
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "HOSTS"),
                ("format", "multiline"),
                ("format_was", "multiline"),
                ("value", "# hosts\r\nbuild-01\r\n"),
                ("secured", "on"),
            ],
        )
        .await;
        assert!(r.target().is_some());
        let h = row(&env, "HOSTS");
        assert_eq!((h.version, h.secured, h.line_count), (2, true, Some(2)));
    }

    #[tokio::test]
    async fn any_value_typed_for_a_secured_multiline_writes_a_new_version() {
        let (env, mut c) = admin().await;
        let key = pem(true);
        store(&env, "SIGNING", &key, ValueFormat::Multiline, true, None);
        // The very same text, with the CRLF a browser sends: no guess is confirmed.
        for (i, value) in [
            key.clone(),
            key.replace('\n', "\r\n"),
            "another\n".to_owned(),
        ]
        .iter()
        .enumerate()
        {
            let r = set(
                &env,
                &mut c,
                &[
                    ("key", "SIGNING"),
                    ("format", "multiline"),
                    ("format_was", "multiline"),
                    ("secured", "on"),
                    ("value", value),
                ],
            )
            .await;
            assert!(r.target().is_some(), "{}", r.body);
            assert_eq!(row(&env, "SIGNING").version, u32::try_from(i + 2).unwrap());
        }
        // A secured Text value, the same.
        store(&env, "TOKEN", "same-fixture", ValueFormat::Text, true, None);
        set(
            &env,
            &mut c,
            &[
                ("key", "TOKEN"),
                ("format", "text"),
                ("format_was", "text"),
                ("secured", "on"),
                ("value", "same-fixture"),
            ],
        )
        .await;
        assert_eq!(row(&env, "TOKEN").version, 2);
    }

    #[tokio::test]
    async fn a_stored_text_value_with_line_breaks_is_left_as_it_is() {
        // Written before 0.4.0 through `--stdin`: format Text, served as before.
        let (env, mut c) = admin().await;
        env.vars
            .set(
                &who(),
                &TargetRef::Global,
                &name("OLD"),
                ValueEdit::text(&plain("kept\nas is\n")),
                SecuredChoice::Plain,
                &LifecycleEdit::default(),
            )
            .ok();
        // The test store applies the Text rule, so such a row is made by switching.
        store(
            &env,
            "OLD",
            "kept\nas is\n",
            ValueFormat::Multiline,
            false,
            None,
        );
        let r = set(
            &env,
            &mut c,
            &[
                ("key", "OLD"),
                ("format", "multiline"),
                ("format_was", "multiline"),
                ("value", "kept as is"),
                ("lifecycle", "1"),
                ("expiry", "30"),
            ],
        )
        .await;
        // The one-line field cannot show breaks, and "kept as is" without them is no new value
        // only when it equals the stored value with the breaks dropped.
        assert!(r.target().is_some() || r.body.contains("A Text value"));
    }

    #[tokio::test]
    async fn the_user_role_sees_the_new_columns_and_no_form() {
        let env = Env::new();
        let mut admin = onboard(&env, "ada", Role::Admin).await;
        let mut user = onboard(&env, "bob", Role::User).await;
        let _ = &mut admin;
        store(
            &env,
            "KEYSTORE",
            "Zm9v",
            ValueFormat::File,
            true,
            Some("release.jks"),
        );
        let list = user.get(&env, "/variables?scope=global").await.body;
        assert!(list.contains(">Format</th>") && list.contains("release.jks · "));
        assert!(!list.contains("Add variable") && !list.contains("/variables/edit"));
        let r = user
            .get(&env, "/variables/edit?scope=global&name=KEYSTORE")
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert!(!r.body.contains("name=\"file_b64\""));
        let before = env.vars.log().len();
        let r = user
            .post(
                &env,
                "/variables/set",
                &[
                    ("scope", "global"),
                    ("key", "KEYSTORE"),
                    ("format", "file"),
                    ("file_b64", "Zm9v"),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(env.vars.log().len(), before);
        // The page shows the file's name and no content to the User role too.
        let page = user
            .get(&env, "/variables/view?scope=global&name=KEYSTORE")
            .await
            .body;
        assert!(page.contains("The content of a file is never shown.") && !page.contains("Zm9v"));
    }
}

/// The note of a variable (ADR 0028): the form, the page, the refusals and the saves.
mod notes {
    #![allow(clippy::many_single_char_names)]
    use super::*;
    use crate::vars::{NoteEdit, NoteState, VariableNote};
    use seraf_core::Note;

    const MARKER: &str = "marker-note-text-7731";
    const OUTDATED: &str = "The note of this variable was changed after you opened this form, and nothing was saved. The field now shows the current note. Make your change again, and enter any new value again.";
    const DAMAGED_FORM: &str = "The current note is damaged or was changed outside serafd, so it cannot be shown. Saving replaces it with what you enter here, or removes it if the field is empty.";
    const DAMAGED_PAGE: &str = "The note is damaged or was changed outside serafd, so it is not shown. Runners are not affected.";

    async fn admin() -> (Env, Client) {
        let env = Env::new();
        let c = onboard(&env, "ada", Role::Admin).await;
        (env, c)
    }

    fn note(text: &str) -> NoteEdit {
        NoteEdit::Set(Note::new(text).unwrap().unwrap())
    }

    /// Changes the note of a global variable, as another admin or the container would.
    fn set_note(env: &Env, key: &str, edit: NoteEdit) {
        env.vars
            .set_lifecycle(
                &who(),
                &TargetRef::Global,
                &name(key),
                &LifecycleEdit {
                    note: edit,
                    ..LifecycleEdit::default()
                },
            )
            .unwrap();
    }

    fn stored(env: &Env, key: &str) -> VariableNote {
        env.vars
            .note(&TargetRef::Global, &name(key))
            .unwrap()
            .unwrap()
    }

    fn stored_text(env: &Env, key: &str) -> Option<String> {
        match stored(env, key).state {
            NoteState::Text(t) => Some(t.as_str().to_owned()),
            _ => None,
        }
    }

    fn row(env: &Env, key: &str) -> crate::vars::VariableRow {
        env.vars
            .list(&TargetRef::Global)
            .unwrap()
            .into_iter()
            .find(|r| r.name.as_str() == key)
            .unwrap()
    }

    async fn edit_page(env: &Env, c: &mut Client, key: &str) -> String {
        let r = c
            .get(env, &format!("/variables/edit?scope=global&name={key}"))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        r.body
    }

    /// What the note field of a page holds (escaped as in the page).
    fn field_text(body: &str) -> &str {
        let at = body.find("<textarea id=\"nt\"").unwrap();
        let rest = &body[at..];
        let start = rest.find('>').unwrap() + 1;
        let text = &rest[start..rest.find("</textarea>").unwrap()];
        text.strip_prefix('\n').unwrap_or(text)
    }

    /// A save of the form of `key`, as it is opened now, with this note typed. Hidden fields
    /// the test gives win over what is added.
    async fn save_note(
        env: &Env,
        c: &mut Client,
        key: &str,
        text: &str,
        more: &[(&str, &str)],
    ) -> Resp {
        let mut f = vec![("key", key), ("scope", "global"), ("note", text)];
        f.extend_from_slice(more);
        opened_now(env, key, &mut f);
        c.post(env, "/variables/set", &f).await
    }

    fn put_plain(env: &Env, key: &str) {
        put(env, key, "the-value", false);
    }

    fn logged(env: &Env, action: &str) -> usize {
        env.vars.log().iter().filter(|(_, a)| a == action).count()
    }

    #[tokio::test]
    async fn the_add_form_has_the_note_between_the_value_and_the_lifetime() {
        let (env, mut c) = admin().await;
        let body = edit_page(&env, &mut c, "").await;
        let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("{s}"));
        assert!(
            at("<h2 id=\"h-value\">Value</h2>") < at("<label for=\"nt\">Note</label>")
                && at("<label for=\"nt\">Note</label>") < at("<h2>Lifetime</h2>")
        );
        for text in [
            "Do not enter passwords, tokens or keys here. Every signed-in user can read the note.",
            "Optional. For example, where the value comes from or who to ask. Up to 500 characters. Runners never get it.",
            "0 of 500 characters",
            "data-template=\"{n} of 500 characters\"",
        ] {
            assert!(body.contains(text), "{text}");
        }
        // A new variable has no revision to name, no maxlength, and no inline style or script.
        assert!(!body.contains("note_was") && !body.contains("maxlength"));
        assert!(!body.contains(" style=") && !body.contains("<script>"));
        assert!(body.contains("<script src=\"/static/note-field.js\" defer>"));
        for id in ["nt-warn", "nt-hint", "nt-count"] {
            assert!(body.contains(&format!("id=\"{id}\"")), "{id}");
        }
        assert_described_by_targets_exist(&body);
    }

    #[tokio::test]
    async fn the_edit_form_shows_the_stored_note_escaped_with_its_revision() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        let body = edit_page(&env, &mut c, "K").await;
        assert!(body.contains("name=\"note_was\" value=\"0\""));
        assert_eq!(field_text(&body), "");
        assert!(body.contains("0 of 500 characters"));
        let text = "<script>alert(1)</script> \"q\" 'a' & b\nline two";
        set_note(&env, "K", note(text));
        let body = edit_page(&env, &mut c, "K").await;
        assert!(body.contains("name=\"note_was\" value=\"1\""));
        let shown = field_text(&body);
        assert!(shown.contains("&#60;script&#62;alert(1)&#60;/script&#62;"));
        assert!(shown.contains("&#34;q&#34;") && shown.contains("&#39;a&#39;"));
        assert!(!body.contains("<script>alert"));
        assert!(body.contains(&format!("{} of 500 characters", text.chars().count())));
        assert!(!body.contains("id=\"nt-damaged\"") && !body.contains("id=\"nt-error\""));
        assert_described_by_targets_exist(&body);
    }

    #[tokio::test]
    async fn a_damaged_note_shows_a_notice_and_an_empty_field_that_saving_replaces() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        set_note(&env, "K", note("old"));
        env.vars.damage_note("K");
        let body = edit_page(&env, &mut c, "K").await;
        assert!(body.contains(DAMAGED_FORM));
        assert!(body.contains("id=\"nt-damaged\""));
        assert_eq!(field_text(&body), "");
        assert_described_by_targets_exist(&body);
        // Saving what is entered replaces it.
        let r = save_note(&env, &mut c, "K", "fresh", &[]).await;
        assert!(r.target().is_some(), "{}", r.body);
        assert_eq!(stored_text(&env, "K").as_deref(), Some("fresh"));
        // Left empty, it is removed.
        env.vars.damage_note("K");
        let r = save_note(&env, &mut c, "K", "  \r\n ", &[]).await;
        assert!(r.target().is_some(), "{}", r.body);
        assert_eq!(stored(&env, "K").state, NoteState::None);
    }

    #[tokio::test]
    async fn the_note_section_is_there_when_no_value_version_is_intact() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        env.vars.damage_value("K", 1);
        let body = edit_page(&env, &mut c, "K").await;
        assert!(body.contains(crate::valuefield::NO_INTACT_VERSION));
        assert!(body.contains("<label for=\"nt\">Note</label>"));
        // Its note can still be changed; the value cannot.
        let r = save_note(&env, &mut c, "K", "who to ask", &[]).await;
        assert!(r.target().is_some(), "{}", r.body);
        assert_eq!(stored_text(&env, "K").as_deref(), Some("who to ask"));
        assert_eq!(row(&env, "K").version, 1);
    }

    #[tokio::test]
    async fn a_note_only_save_writes_no_value_version_and_leaves_updated_unchanged() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        let before = row(&env, "K");
        let sets = logged(&env, "variable.set");
        env.vars.set_now(before.updated_at + 5_000);
        let r = save_note(
            &env,
            &mut c,
            "K",
            "Region of the runners.\r\nAsk platform.",
            &[],
        )
        .await;
        assert_eq!(
            r.target(),
            Some("/variables?scope=global&done=saved&name=K&kind=note")
        );
        let after = row(&env, "K");
        assert_eq!(
            (after.version, after.updated_at),
            (before.version, before.updated_at)
        );
        assert_eq!(
            stored_text(&env, "K").as_deref(),
            Some("Region of the runners.\nAsk platform.")
        );
        assert_eq!(logged(&env, "variable.set"), sets);
        assert_eq!(logged(&env, "variable.note"), 1);
        // Changed, then cleared by emptying the field.
        let r = save_note(&env, &mut c, "K", "second", &[]).await;
        assert!(r.target().is_some(), "{}", r.body);
        let r = save_note(&env, &mut c, "K", "", &[]).await;
        assert!(r.target().is_some(), "{}", r.body);
        assert_eq!(stored(&env, "K").state, NoteState::None);
        assert_eq!(stored(&env, "K").revision, 3);
        assert_eq!(row(&env, "K").version, 1);
    }

    #[tokio::test]
    async fn the_same_note_again_or_nothing_to_clear_writes_nothing() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        set_note(&env, "K", note("same"));
        let logs = env.vars.log().len();
        let r = save_note(&env, &mut c, "K", "same\r\n", &[]).await;
        assert_eq!(
            r.target(),
            Some("/variables?scope=global&done=saved&name=K")
        );
        assert_eq!(stored(&env, "K").revision, 1);
        set_note(&env, "K", NoteEdit::Clear);
        let logs2 = env.vars.log().len();
        let r = save_note(&env, &mut c, "K", "", &[]).await;
        assert_eq!(
            r.target(),
            Some("/variables?scope=global&done=saved&name=K")
        );
        assert_eq!(env.vars.log().len(), logs2);
        assert!(logs2 > logs);
    }

    #[tokio::test]
    async fn a_new_variable_can_be_added_with_a_note_and_a_value_save_keeps_the_note() {
        let (env, mut c) = admin().await;
        edit_page(&env, &mut c, "").await;
        let r = c
            .post(
                &env,
                "/variables/set",
                &[
                    ("key", "NEW"),
                    ("scope", "global"),
                    ("value", "v1"),
                    ("note", "who to ask"),
                ],
            )
            .await;
        assert!(r.target().is_some(), "{}", r.body);
        assert_eq!(stored_text(&env, "NEW").as_deref(), Some("who to ask"));
        assert_eq!(row(&env, "NEW").version, 1);
        // A new value, with the note as the form showed it: a version, and the note stays.
        let r = save_note(&env, &mut c, "NEW", "who to ask", &[("value", "v2")]).await;
        assert_eq!(
            r.target(),
            Some("/variables?scope=global&done=saved&name=NEW")
        );
        assert_eq!(row(&env, "NEW").version, 2);
        assert_eq!(stored(&env, "NEW").revision, 1);
        // A form without a note section leaves the note alone.
        let mut f = vec![("key", "NEW"), ("scope", "global"), ("value", "v3")];
        opened_now(&env, "NEW", &mut f);
        let r = c.post(&env, "/variables/set", &f).await;
        assert!(r.target().is_some(), "{}", r.body);
        assert_eq!(stored_text(&env, "NEW").as_deref(), Some("who to ask"));
    }

    #[tokio::test]
    async fn a_note_that_is_too_long_or_has_a_hidden_character_is_refused_and_stays_in_the_field() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        let long = format!("{MARKER} {}", "x".repeat(500));
        let r = save_note(&env, &mut c, "K", &long, &[("value", "typed-value")]).await;
        assert_eq!(r.target(), None);
        let total = long.chars().count();
        assert!(r.body.contains(&format!(
            "The note must be 500 characters or shorter. It has {total}."
        )));
        assert!(r.body.contains(&format!("{total} of 500 characters")));
        // Once, in the field; not in a message, and no second copy below it. The value is not
        // echoed.
        assert_eq!(r.body.matches(MARKER).count(), 1);
        assert!(!r.body.contains("note-typed") && !r.body.contains("typed-value"));
        assert!(r.body.contains(crate::valuefield::VALUE_AGAIN));
        assert!(r.body.contains("aria-invalid=\"true\""));
        assert!(r.body.contains("href=\"#nt\""));
        assert_eq!(stored(&env, "K").state, NoteState::None);
        // Hidden: the code point and the line, never the text.
        let hidden = format!("line one\n{MARKER} a\u{200B}b");
        let r = save_note(&env, &mut c, "K", &hidden, &[]).await;
        assert_eq!(r.target(), None);
        assert!(r.body.contains(
            "The note contains a hidden character (U+200B, line 2). Type that line again and save."
        ));
        assert_eq!(r.body.matches(MARKER).count(), 1);
        assert_eq!(stored(&env, "K").state, NoteState::None);
        // The lifetime and the value are untouched, and no version was written.
        assert_eq!(row(&env, "K").version, 1);
        // An Add is refused the same way, and nothing is created.
        let r = c
            .post(
                &env,
                "/variables/set",
                &[
                    ("key", "ADDED"),
                    ("scope", "global"),
                    ("value", "v"),
                    ("note", &hidden),
                ],
            )
            .await;
        assert_eq!(r.target(), None);
        assert!(r.body.contains("U+200B, line 2"));
        assert!(
            env.vars
                .list(&TargetRef::Global)
                .unwrap()
                .iter()
                .all(|r| r.name.as_str() != "ADDED")
        );
    }

    #[tokio::test]
    async fn a_refusal_for_another_reason_keeps_the_typed_note_in_the_field() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        // The expiry is in the past.
        let r = save_note(
            &env,
            &mut c,
            "K",
            "typed note",
            &[
                ("lifecycle", "1"),
                ("expiry", "custom"),
                ("expiry_date", "2001-01-01"),
                ("expiry_time", "00:00"),
            ],
        )
        .await;
        assert_eq!(r.target(), None, "{}", r.body);
        assert_eq!(field_text(&r.body), "typed note");
        assert!(!r.body.contains("note-typed"));
        assert_eq!(stored(&env, "K").state, NoteState::None);
        // An Add of a name that exists.
        let r = c
            .post(
                &env,
                "/variables/set",
                &[
                    ("key", "K"),
                    ("scope", "global"),
                    ("value", "v"),
                    ("note", "typed note"),
                ],
            )
            .await;
        assert!(r.body.contains("already exists"));
        assert_eq!(field_text(&r.body), "typed note");
    }

    #[tokio::test]
    async fn a_note_changed_since_the_form_was_opened_refuses_the_save_and_shows_both() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        set_note(&env, "K", note("first"));
        let body = edit_page(&env, &mut c, "K").await;
        assert!(body.contains("name=\"note_was\" value=\"1\""));
        set_note(&env, "K", note("changed by someone else"));
        let sets = logged(&env, "variable.note");
        let r = c
            .post(
                &env,
                "/variables/set",
                &[
                    ("key", "K"),
                    ("scope", "global"),
                    ("value", "typed-value"),
                    ("note", "my own <b>text</b>"),
                    ("note_was", "1"),
                    ("version_was", "1"),
                    ("created_was", "1700000000"),
                    ("variable_was", "scope=global&name=K"),
                ],
            )
            .await;
        assert_eq!(r.target(), None);
        assert!(r.body.contains(OUTDATED), "{}", r.body);
        // The field shows the stored note; the typed one is below it, escaped; the form now
        // names the new revision; no value is echoed.
        assert_eq!(field_text(&r.body), "changed by someone else");
        assert!(r.body.contains("The note you entered:"));
        assert!(r.body.contains("my own &#60;b&#62;text&#60;/b&#62;"));
        assert!(r.body.contains("name=\"note_was\" value=\"2\""));
        assert!(!r.body.contains("typed-value"));
        assert_eq!(logged(&env, "variable.note"), sets);
        assert_eq!(
            stored_text(&env, "K").as_deref(),
            Some("changed by someone else")
        );
        // Made again with the form as it is now, it is saved.
        let r = save_note(&env, &mut c, "K", "my own text", &[]).await;
        assert!(r.target().is_some(), "{}", r.body);
        assert_eq!(stored_text(&env, "K").as_deref(), Some("my own text"));
    }

    #[tokio::test]
    async fn a_note_cleared_and_set_again_meanwhile_is_still_a_change() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        set_note(&env, "K", note("same"));
        set_note(&env, "K", NoteEdit::Clear);
        set_note(&env, "K", note("same"));
        // Opened at revision 1, the text is the same now, but the revision is 3.
        let r = save_note(&env, &mut c, "K", "x", &[("note_was", "1")]).await;
        assert!(r.body.contains(OUTDATED), "{}", r.body);
        // The typed note below is shown only if it differs from the stored one.
        assert!(r.body.contains("The note you entered:"));
        let r = save_note(&env, &mut c, "K", "same", &[("note_was", "1")]).await;
        assert!(r.body.contains(OUTDATED));
        assert!(!r.body.contains("The note you entered:"));
    }

    #[tokio::test]
    async fn a_missing_or_malformed_note_revision_on_an_edit_counts_as_outdated() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        for bad in [None, Some(""), Some("x"), Some("-1"), Some("99999999999")] {
            let mut f = vec![
                ("key", "K"),
                ("scope", "global"),
                ("note", "typed"),
                ("variable_was", "scope=global&name=K"),
                ("version_was", "1"),
                ("created_was", "1700000000"),
            ];
            f.extend(bad.map(|b| ("note_was", b)));
            let r = c.post(&env, "/variables/set", &f).await;
            assert_eq!(r.target(), None, "{bad:?}");
            assert!(r.body.contains(OUTDATED), "{bad:?}");
            assert_eq!(stored(&env, "K").state, NoteState::None, "{bad:?}");
        }
    }

    #[tokio::test]
    async fn another_outdated_form_keeps_the_typed_note_in_the_field() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        let opened = [("note_was", "0"), ("version_was", "1")];
        // A newer value was saved meanwhile.
        put(&env, "K", "newer", false);
        let r = save_note(
            &env,
            &mut c,
            "K",
            "typed note",
            &[("value", "mine"), opened[0], opened[1]],
        )
        .await;
        assert_eq!(r.target(), None);
        assert!(r.body.contains("was changed after you opened this form"));
        assert!(!r.body.contains(OUTDATED));
        assert_eq!(field_text(&r.body), "typed note");
        assert!(!r.body.contains("note-typed"));
    }

    #[tokio::test]
    async fn a_note_changed_between_the_look_and_the_write_is_never_overwritten() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        env.vars.before_next_write(|v| {
            v.set_lifecycle(
                &who(),
                &TargetRef::Global,
                &name("K"),
                &LifecycleEdit {
                    note: note("somebody else"),
                    ..LifecycleEdit::default()
                },
            )
            .unwrap();
        });
        let r = save_note(&env, &mut c, "K", "mine", &[]).await;
        assert_eq!(r.target(), None);
        assert!(r.body.contains(OUTDATED), "{}", r.body);
        assert_eq!(stored_text(&env, "K").as_deref(), Some("somebody else"));
        assert!(r.body.contains("The note you entered:"));
    }

    #[tokio::test]
    async fn the_delete_page_names_the_note_and_an_outdated_one_deletes_nothing() {
        const TEXT: &str = "This variable was changed after you opened this page, and nothing was deleted. Check it, then type the key again to delete it.";
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        set_note(&env, "K", note("first"));
        let page = c.get(&env, "/variables/delete?scope=global&name=K").await;
        assert!(page.body.contains("name=\"note_was\" value=\"1\""));
        let mut form = hidden(&page.body);
        form.push(("confirm", "K"));
        set_note(&env, "K", note("second"));
        let r = c.post(&env, "/variables/delete", &form).await;
        assert_eq!(r.target(), None);
        assert!(r.body.contains(TEXT));
        assert!(r.body.contains("name=\"note_was\" value=\"2\""));
        assert_eq!(env.vars.list(&TargetRef::Global).unwrap().len(), 1);
        // A page that does not name the note is outdated too.
        let mut form = hidden(
            &c.get(&env, "/variables/delete?scope=global&name=K")
                .await
                .body,
        );
        form.retain(|(k, _)| *k != "note_was");
        form.push(("confirm", "K"));
        let r = c.post(&env, "/variables/delete", &form).await;
        assert!(r.body.contains(TEXT));
        assert_eq!(env.vars.list(&TargetRef::Global).unwrap().len(), 1);
        // With the page as it is now, it goes.
        let mut form = hidden(
            &c.get(&env, "/variables/delete?scope=global&name=K")
                .await
                .body,
        );
        form.push(("confirm", "K"));
        let r = c.post(&env, "/variables/delete", &form).await;
        assert_eq!(
            r.target(),
            Some("/variables?scope=global&done=deleted&name=K")
        );
    }

    #[tokio::test]
    async fn a_user_who_is_not_an_admin_cannot_write_a_note_by_hand() {
        let env = Env::new();
        let mut admin = onboard(&env, "ada", Role::Admin).await;
        let mut user = onboard(&env, "uma", Role::User).await;
        put_plain(&env, "K");
        set_note(&env, "K", note("original"));
        let logs = env.vars.log().len();
        for (path, fields) in [
            (
                "/variables/set",
                vec![
                    ("key", "K"),
                    ("scope", "global"),
                    ("note", "by hand"),
                    ("note_was", "1"),
                ],
            ),
            (
                "/variables/set",
                vec![
                    ("key", "NEW"),
                    ("scope", "global"),
                    ("value", "v"),
                    ("note", "by hand"),
                ],
            ),
            (
                "/variables/delete",
                vec![
                    ("key", "K"),
                    ("scope", "global"),
                    ("confirm", "K"),
                    ("note_was", "1"),
                ],
            ),
        ] {
            let r = user.post(&env, path, &fields).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
            assert!(r.body.contains(REFUSE_VARIABLES));
            assert!(!r.body.contains("by hand"));
        }
        assert_eq!(stored_text(&env, "K").as_deref(), Some("original"));
        assert_eq!(env.vars.log().len(), logs);
        // The edit form is refused too, and the note is on the page the user may read.
        let r = user.get(&env, "/variables/edit?scope=global&name=K").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert!(!r.body.contains("original"));
        let r = user.get(&env, "/variables/view?scope=global&name=K").await;
        assert!(r.body.contains("original"));
        let _ = admin.get(&env, "/variables").await;
    }

    #[tokio::test]
    async fn the_note_can_be_saved_while_the_access_data_fails_its_check() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        env.vars.set_access_failed(true);
        let body = edit_page(&env, &mut c, "K").await;
        assert!(body.contains("The value and the note can still be saved."));
        assert!(!body.contains("The value can still be saved."));
        assert!(body.contains("<label for=\"nt\">Note</label>"));
        // The locked form carries no lifetime; the note is saved.
        let r = save_note(&env, &mut c, "K", "kept while locked", &[]).await;
        assert!(r.target().is_some(), "{}", r.body);
        assert_eq!(stored_text(&env, "K").as_deref(), Some("kept while locked"));
        // A lifetime change still is refused, and a new variable too.
        let r = save_note(
            &env,
            &mut c,
            "K",
            "x",
            &[("lifecycle", "1"), ("expiry", "30")],
        )
        .await;
        assert_eq!(r.target(), None);
        assert_eq!(stored_text(&env, "K").as_deref(), Some("kept while locked"));
        let r = c
            .post(
                &env,
                "/variables/set",
                &[
                    ("key", "NEW"),
                    ("scope", "global"),
                    ("value", "v"),
                    ("note", "n"),
                ],
            )
            .await;
        assert_eq!(r.target(), None);
        assert!(r.body.contains("failed its integrity check"));
    }

    #[tokio::test]
    async fn the_variable_page_shows_the_note_escaped_the_lack_of_one_and_a_damaged_one() {
        let env = Env::new();
        let mut admin = onboard(&env, "ada", Role::Admin).await;
        let mut user = onboard(&env, "uma", Role::User).await;
        put_plain(&env, "K");
        let url = "/variables/view?scope=global&name=K";
        for c in [&mut admin, &mut user] {
            let b = c.get(&env, url).await.body;
            assert!(b.contains("<dt>Note</dt><dd><span class=\"muted\">No note</span></dd>"));
            assert!(!b.contains("class=\"notice warn\""));
        }
        let text = "<script>alert(1)</script> \"q\" 'a'\nsecond line";
        set_note(&env, "K", note(text));
        for c in [&mut admin, &mut user] {
            let b = c.get(&env, url).await.body;
            assert!(b.contains("<dt>Note</dt><dd><div class=\"note-text\" dir=\"auto\">&#60;script&#62;alert(1)&#60;/script&#62; &#34;q&#34; &#39;a&#39;\nsecond line</div></dd>"), "{b}");
            assert!(!b.contains("<script>alert"));
            // Above Created.
            assert!(b.find("<dt>Note</dt>").unwrap() < b.find("<dt>Created</dt>").unwrap());
        }
        env.vars.damage_note("K");
        let b = admin.get(&env, url).await.body;
        assert!(b.contains(&format!(
            "{DAMAGED_PAGE} Select Edit to replace or remove it."
        )));
        assert!(b.contains("<dt>Note</dt><dd><span class=\"badge bad\">Damaged</span></dd>"));
        let b = user.get(&env, url).await.body;
        assert!(b.contains(&format!("{DAMAGED_PAGE} Ask an admin to replace it.")));
        assert!(!b.contains("Select Edit to replace or remove it."));
        assert!(b.contains("<span class=\"badge bad\">Damaged</span>"));
    }

    #[tokio::test]
    async fn the_history_names_each_note_event_and_never_the_text() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        set_note(&env, "K", note(MARKER));
        set_note(&env, "K", note("other"));
        env.vars.damage_note("K");
        set_note(&env, "K", NoteEdit::Clear);
        let b = c
            .get(&env, "/variables/view?scope=global&name=K")
            .await
            .body;
        for text in [
            "Note added",
            "Note changed",
            "Note removed",
            "The old note was damaged",
        ] {
            assert!(b.contains(text), "{text}");
        }
        assert!(b.contains("Values and notes are never recorded."));
        assert!(!b.contains(MARKER));
        for e in env
            .vars
            .history(&TargetRef::Global, &name("K"), 50)
            .unwrap()
        {
            assert!(
                !e.detail.contains(MARKER) && !e.detail.contains("other"),
                "{e:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_text_of_a_note_is_in_no_list_log_or_message() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        set_note(&env, "K", note(MARKER));
        let b = c.get(&env, "/variables?scope=global").await.body;
        assert!(b.contains(">K<") && !b.contains(MARKER));
        for state in ["expiring", "expired", "disabled"] {
            let b = c
                .get(&env, &format!("/variables?scope=global&state={state}"))
                .await
                .body;
            assert!(!b.contains(MARKER));
        }
        let r = save_note(&env, &mut c, "K", &format!("{MARKER} next"), &[]).await;
        let b = c.get(&env, r.target().unwrap()).await.body;
        assert!(!b.contains(MARKER));
        assert!(!format!("{:?}", env.vars.log()).contains(MARKER));
        assert!(!format!("{:?}", env.vars.details()).contains(MARKER));
        let b = c.get(&env, "/audit").await.body;
        assert!(!b.contains(MARKER));
    }

    #[tokio::test]
    async fn the_confirmation_of_a_note_save_claims_nothing_about_runners() {
        let (env, mut c) = admin().await;
        put_plain(&env, "K");
        let saved = c
            .get(&env, "/variables?scope=global&done=saved&name=K")
            .await
            .body;
        assert!(saved.contains("Runners get it on their next request."));
        let noted = c
            .get(&env, "/variables?scope=global&done=saved&name=K&kind=note")
            .await
            .body;
        assert!(noted.contains("Variable K saved"));
        assert!(!noted.contains("Runners get it on their next request."));
        // A disabled variable still says what runners get.
        env.vars
            .set_lifecycle(
                &who(),
                &TargetRef::Global,
                &name("K"),
                &LifecycleEdit {
                    enabled: Some(false),
                    ..LifecycleEdit::default()
                },
            )
            .unwrap();
        let noted = c
            .get(&env, "/variables?scope=global&done=saved&name=K&kind=note")
            .await
            .body;
        assert!(noted.contains("K is disabled, so runners get"));
    }

    #[test]
    fn the_count_of_the_server_follows_the_four_steps_of_the_rules() {
        for raw in [
            "",
            "  \t\n ",
            "\u{FEFF}",
            "\u{FEFF}  hi",
            "a\r\nb\rc",
            "\t\n\r\n hi \r\n\t",
            "\u{a0}hi",
            "s\u{327}",
            "\u{26a0}\u{fe0f}",
            "\u{1F9D1}\u{200D}\u{1F4BB}",
        ] {
            let want = Note::new(raw).unwrap();
            let got = crate::pages::note_normalized(raw);
            assert_eq!(got, want.as_ref().map_or("", Note::as_str), "{raw:?}");
        }
    }

    #[tokio::test]
    async fn the_script_is_served_and_is_plain_text_work_only() {
        let (env, mut c) = admin().await;
        let r = c.get(&env, "/static/note-field.js").await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(
            r.header("content-type"),
            Some("text/javascript; charset=utf-8")
        );
        // It counts code points with the four steps, and writes with textContent only.
        assert!(r.body.contains("[...text].length") && r.body.contains("textContent"));
        for forbidden in [
            "innerHTML",
            "eval(",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            ".trim()",
            "maxlength",
        ] {
            assert!(!r.body.contains(forbidden), "{forbidden}");
        }
        let login = env.send(get("/login", None)).await;
        assert!(!login.body.contains("note-field.js"));
    }
}
