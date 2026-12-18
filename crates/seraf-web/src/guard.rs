//! Middleware: limits, security headers, Host, method, Origin, session loading, CSRF and
//! per-route access. The access table is the single place that says who may reach a route.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use seraf_auth::audit::{Actor, AuditOutcome, AuditRecord, Detail, action};
use seraf_auth::service::Freshness;
use seraf_auth::{Authed, Permission, RequestContext, SessionEnd, Stage};

use crate::cookie;
use crate::pages::{self, ErrCtx};
use crate::peer::PeerInfo;
use crate::state::AppState;

/// The exact Content-Security-Policy of ADR 0020.
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";

/// Request body limit.
pub const BODY_LIMIT: usize = 256 * 1024;
/// Concurrent requests.
pub const CONCURRENCY: usize = 64;
/// Time one request may take.
#[cfg(not(test))]
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Short in tests, so that the timeout case can run.
#[cfg(test)]
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// Who may reach a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Anyone (the handler redirects signed-in users).
    Public,
    /// Any session, at any stage.
    AnySession,
    /// A session at the given setup step.
    Setup(SetupStep),
    /// A full session, any role.
    FullSession,
    /// A full session whose role holds the permission.
    Perm(Permission),
}

/// A step of the first sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupStep {
    /// New password.
    Password,
    /// TOTP key.
    Totp,
    /// Recovery codes.
    Codes,
}

/// Every route with its method and access. A route that is not here is refused (500).
pub const ACCESS: &[(&str, &str, Access)] = &[
    ("/", "GET", Access::FullSession),
    ("/login", "GET", Access::Public),
    ("/login", "POST", Access::Public),
    ("/login/recovery", "GET", Access::Public),
    ("/login/recovery", "POST", Access::Public),
    ("/logout", "POST", Access::AnySession),
    ("/static/{name}", "GET", Access::Public),
    ("/setup/password", "GET", Access::Setup(SetupStep::Password)),
    (
        "/setup/password",
        "POST",
        Access::Setup(SetupStep::Password),
    ),
    ("/setup/totp", "GET", Access::Setup(SetupStep::Totp)),
    ("/setup/totp", "POST", Access::Setup(SetupStep::Totp)),
    ("/setup/totp/cancel", "POST", Access::Setup(SetupStep::Totp)),
    ("/setup/totp/qr.svg", "GET", Access::Setup(SetupStep::Totp)),
    (
        "/setup/recovery-codes",
        "GET",
        Access::Setup(SetupStep::Codes),
    ),
    (
        "/setup/recovery-codes/generate",
        "POST",
        Access::Setup(SetupStep::Codes),
    ),
    (
        "/setup/recovery-codes/confirm",
        "POST",
        Access::Setup(SetupStep::Codes),
    ),
    ("/variables", "GET", Access::Perm(Permission::VariablesRead)),
    (
        "/variables/edit",
        "GET",
        Access::Perm(Permission::VariablesWrite),
    ),
    (
        "/variables/view",
        "GET",
        Access::Perm(Permission::VariablesRead),
    ),
    (
        "/variables/set",
        "POST",
        Access::Perm(Permission::VariablesWrite),
    ),
    (
        "/variables/enable",
        "POST",
        Access::Perm(Permission::VariablesWrite),
    ),
    (
        "/variables/disable",
        "GET",
        Access::Perm(Permission::VariablesWrite),
    ),
    (
        "/variables/disable",
        "POST",
        Access::Perm(Permission::VariablesWrite),
    ),
    (
        "/variables/delete",
        "GET",
        Access::Perm(Permission::VariablesWrite),
    ),
    (
        "/variables/delete",
        "POST",
        Access::Perm(Permission::VariablesWrite),
    ),
    ("/account", "GET", Access::FullSession),
    ("/account/password", "POST", Access::FullSession),
    ("/account/recovery-codes", "POST", Access::FullSession),
    ("/account/totp", "POST", Access::FullSession),
    (
        "/account/sessions/revoke-others",
        "POST",
        Access::FullSession,
    ),
    ("/audit", "GET", Access::Perm(Permission::AuditRead)),
    ("/runners", "GET", Access::Perm(Permission::RunnersRead)),
    (
        "/runners/tokens/new",
        "GET",
        Access::Perm(Permission::RunnersWrite),
    ),
    (
        "/runners/tokens",
        "POST",
        Access::Perm(Permission::RunnersWrite),
    ),
    (
        "/runners/revoke",
        "GET",
        Access::Perm(Permission::RunnersWrite),
    ),
    (
        "/runners/revoke",
        "POST",
        Access::Perm(Permission::RunnersWrite),
    ),
    ("/settings", "GET", Access::Perm(Permission::Settings)),
    (
        "/settings/webhook",
        "POST",
        Access::Perm(Permission::Settings),
    ),
    (
        "/settings/webhook/rotate",
        "POST",
        Access::Perm(Permission::Settings),
    ),
    (
        "/settings/webhook/test",
        "POST",
        Access::Perm(Permission::Settings),
    ),
];

/// HEAD is answered like GET.
fn lookup(path: &str, method: &Method) -> Option<Access> {
    let m = if *method == Method::HEAD {
        "GET"
    } else {
        method.as_str()
    };
    ACCESS
        .iter()
        .find(|(p, am, _)| *p == path && *am == m)
        .map(|(_, _, a)| *a)
}

/// Where a session at `stage` belongs.
pub const fn stage_path(stage: Stage) -> &'static str {
    match stage {
        Stage::SetupPassword => "/setup/password",
        Stage::SetupTotp | Stage::ReenrollTotp { .. } => "/setup/totp",
        Stage::RecoveryCodes => "/setup/recovery-codes",
        Stage::Full => "/variables",
    }
}

const fn step_of(stage: Stage) -> Option<SetupStep> {
    match stage {
        Stage::SetupPassword => Some(SetupStep::Password),
        Stage::SetupTotp | Stage::ReenrollTotp { .. } => Some(SetupStep::Totp),
        Stage::RecoveryCodes => Some(SetupStep::Codes),
        Stage::Full => None,
    }
}

/// Facts about the request, added by the session loader.
#[derive(Clone)]
pub struct ReqInfo {
    pub ctx: Arc<RequestContext>,
    pub htmx: bool,
}

/// The session of the request, if any.
#[derive(Clone)]
pub struct Sess {
    pub authed: Option<Authed>,
    pub ended: Option<SessionEnd>,
}

pub fn is_htmx(h: &HeaderMap) -> bool {
    h.get("hx-request").is_some_and(|v| v == "true")
}

fn set_hv(h: &mut HeaderMap, name: &'static str, v: &'static str) {
    h.insert(HeaderName::from_static(name), HeaderValue::from_static(v));
}

/// Security headers on every response, errors included.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    set_hv(h, "content-security-policy", CSP);
    set_hv(h, "x-frame-options", "DENY");
    set_hv(h, "x-content-type-options", "nosniff");
    set_hv(h, "referrer-policy", "same-origin");
    set_hv(h, "cross-origin-opener-policy", "same-origin");
    set_hv(h, "cross-origin-resource-policy", "same-origin");
    set_hv(h, "permissions-policy", PERMISSIONS_POLICY);
    if !h.contains_key(header::CACHE_CONTROL) {
        set_hv(h, "cache-control", "no-store");
    }
    resp
}

/// 503 after [`REQUEST_TIMEOUT`].
pub async fn timeout(req: Request, next: Next) -> Response {
    let headers = req.headers().clone();
    if let Ok(r) = tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        r
    } else {
        pages::plain_error(
            StatusCode::SERVICE_UNAVAILABLE,
            &headers,
            "Took too long",
            "The request took too long. Try again.",
        )
    }
}

/// Whether `h` is `localhost`, `127.0.0.1`, `[::1]` or `*.localhost`, with an optional port.
pub fn host_ok(h: &str) -> bool {
    let (name, port) = if let Some(rest) = h.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        if inner != "::1" {
            return false;
        }
        ("[::1]", after.strip_prefix(':'))
    } else if let Some((n, p)) = h.rsplit_once(':') {
        (n, Some(p))
    } else {
        (h, None)
    };
    if let Some(p) = port
        && !((1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let name = name.to_ascii_lowercase();
    name == "localhost"
        || name == "127.0.0.1"
        || name == "[::1]"
        || (name.len() > ".localhost".len()
            && name.ends_with(".localhost")
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'))
}

fn effective_host(req: &Request) -> Option<String> {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let header_host = match (hosts.next(), hosts.next()) {
        (Some(h), None) => Some(h.to_str().ok()?.to_owned()),
        (None, None) => None,
        _ => return None,
    };
    let uri_host = req.uri().authority().map(|a| a.as_str().to_owned());
    match (header_host, uri_host) {
        (Some(h), Some(u)) => (h.eq_ignore_ascii_case(&u) || host_ok(&u)).then_some(h),
        (Some(h), None) => Some(h),
        (None, Some(u)) => Some(u),
        (None, None) => None,
    }
}

/// DNS-rebinding defense: 400 unless the Host is a local name.
pub async fn host_guard(req: Request, next: Next) -> Response {
    let ok = effective_host(&req).is_some_and(|h| host_ok(&h))
        && req.uri().authority().is_none_or(|a| host_ok(a.as_str()));
    if ok {
        next.run(req).await
    } else {
        pages::plain_error(
            StatusCode::BAD_REQUEST,
            req.headers(),
            "Address not allowed",
            "This address is not allowed. Open the UI with `seraf ui`, at http://seraf.localhost or http://127.0.0.1 and the tunnel's port.",
        )
    }
}

/// Only GET, HEAD and POST.
pub async fn method_guard(req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::POST) {
        next.run(req).await
    } else {
        let mut r = pages::plain_error(
            StatusCode::METHOD_NOT_ALLOWED,
            req.headers(),
            "Method not allowed",
            "This page accepts only GET and POST. Go back and use the page's own buttons.",
        );
        set_hv(r.headers_mut(), "allow", "GET, HEAD, POST");
        r
    }
}

/// While the store is not open: the sealed page, and every session ends.
pub async fn sealed_guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let htmx = is_htmx(req.headers());
    if req.uri().path().starts_with("/static/") {
        return next.run(req).await;
    }
    let vars = st.vars.clone();
    let status = pages::blocking(move || vars.status()).await;
    match status {
        Ok(crate::vars::StoreStatus::Unsealed) => next.run(req).await,
        Ok(s) => {
            let auth = st.auth.clone();
            let _ = pages::blocking(move || auth.on_sealed()).await;
            pages::sealed_for(s, htmx)
        }
        Err(r) => r,
    }
}

fn user_agent(h: &HeaderMap) -> Option<String> {
    h.get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Loads the session (not for static files) and the request context.
pub async fn session_loader(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let htmx = is_htmx(req.headers());
    let uid = req
        .extensions()
        .get::<axum::extract::ConnectInfo<PeerInfo>>()
        .and_then(|c| c.0.uid);
    let tokens: Vec<zeroize::Zeroizing<String>> = cookie::presented(req.headers())
        .into_iter()
        .map(zeroize::Zeroizing::new)
        .collect();
    let ctx = RequestContext {
        peer_uid: uid,
        user_agent: user_agent(req.headers()),
        presented_tokens: tokens.clone(),
    };
    let freshness = if req
        .headers()
        .get("sec-fetch-site")
        .is_some_and(|v| matches!(v.as_bytes(), b"same-site" | b"cross-site"))
    {
        Freshness::NoRefresh
    } else {
        Freshness::Refresh
    };
    let is_static = req.uri().path().starts_with("/static/");
    let mut sess = Sess {
        authed: None,
        ended: None,
    };
    if !is_static && !tokens.is_empty() {
        let auth = st.auth.clone();
        let c = ctx.clone();
        let r = pages::blocking(move || {
            let refs: Vec<&str> = tokens.iter().map(|t| t.as_str()).collect();
            auth.authenticate(&c, &refs, freshness)
        })
        .await;
        match r {
            Err(resp) => return resp,
            Ok(Ok(a)) => sess.authed = Some(a),
            Ok(Err(seraf_auth::AuthError::SessionInvalid(end))) => sess.ended = Some(end),
            Ok(Err(seraf_auth::AuthError::Sealed)) => {
                return pages::sealed_page(crate::vars::StoreStatus::Sealed);
            }
            Ok(Err(_)) => return pages::internal(&ErrCtx::new(htmx, None)),
        }
    }
    let had_stale = sess.authed.is_none() && sess.ended.is_some();
    req.extensions_mut().insert(ReqInfo {
        ctx: Arc::new(ctx),
        htmx,
    });
    req.extensions_mut().insert(sess);
    let mut resp = next.run(req).await;
    if had_stale
        && !resp.headers().contains_key(header::SET_COOKIE)
        && let Ok(v) = HeaderValue::from_str(&cookie::clear())
    {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

/// Records a refusal. Best effort.
pub async fn audit_denied(st: &AppState, info: &ReqInfo, a: Option<&Authed>, reason: &'static str) {
    let actor = a.map_or(Actor::Anonymous, |a| Actor::User(a.user.username.clone()));
    let mut d = Detail::new().peer(info.ctx.peer_uid);
    if let Some(a) = a {
        d = d.session(&a.session.id);
    }
    let rec = AuditRecord {
        at: st.clock.now(),
        actor,
        action: action::REQUEST_DENIED,
        outcome: AuditOutcome::Denied,
        detail: d.kv("reason", reason).build(),
    };
    let sink = st.audit.clone();
    let _ = pages::blocking(move || sink.record(&rec)).await;
}

fn form_content_type(h: &HeaderMap) -> bool {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| {
            t.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

fn origin_ok(h: &HeaderMap, host: &str) -> bool {
    h.get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o.eq_ignore_ascii_case(&format!("http://{host}")))
}

/// Checks of every POST: Origin, Sec-Fetch-Site, `HX-Request`, and the CSRF token when a
/// session is present.
pub async fn post_guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if *req.method() != Method::POST {
        return next.run(req).await;
    }
    let (Some(info), Some(sess)) = (
        req.extensions().get::<ReqInfo>().cloned(),
        req.extensions().get::<Sess>().cloned(),
    ) else {
        return pages::internal(&ErrCtx::new(false, None));
    };
    let h = req.headers();
    let host = effective_host(&req).unwrap_or_default();
    let fetch_ok = h
        .get("sec-fetch-site")
        .is_none_or(|v| v.as_bytes() == b"same-origin");
    let mut reason = None;
    if !origin_ok(h, &host) || !fetch_ok {
        reason = Some("origin");
    } else if !info.htmx {
        reason = Some("not_htmx");
    } else if let Some(a) = &sess.authed {
        let submitted = h
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !st.auth.check_csrf(a, submitted) {
            reason = Some("csrf");
        }
    }
    if reason.is_none() && !form_content_type(h) {
        return pages::plain_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            h,
            "Not supported",
            "This page accepts only form submissions. Reload the page and submit its form again.",
        );
    }
    if let Some(reason) = reason {
        if sess.authed.is_some() {
            audit_denied(&st, &info, sess.authed.as_ref(), reason).await;
        }
        let cx = ErrCtx::new(info.htmx, sess.authed.as_ref());
        return if reason == "not_htmx" {
            pages::script_needed(&cx)
        } else {
            pages::form_expired(&cx)
        };
    }
    next.run(req).await
}

/// Per-route access from [`ACCESS`]. Default deny.
pub async fn authorize(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let (Some(info), Some(sess)) = (
        req.extensions().get::<ReqInfo>().cloned(),
        req.extensions().get::<Sess>().cloned(),
    ) else {
        return pages::internal(&ErrCtx::new(false, None));
    };
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    let Some(access) = path.and_then(|p| lookup(p, req.method())) else {
        // A known path with another method is a plain 405. Only a route that is in no
        // table row at all is a bug.
        if path.is_some_and(|p| ACCESS.iter().any(|(ap, _, _)| *ap == p)) {
            let mut r = pages::plain_error(
                StatusCode::METHOD_NOT_ALLOWED,
                req.headers(),
                "Method not allowed",
                "This page does not accept that request. Go back and use the page's own buttons.",
            );
            set_hv(r.headers_mut(), "allow", "GET, HEAD, POST");
            return r;
        }
        tracing::warn!(route = ?path, "route without an access entry");
        return pages::internal(&ErrCtx::new(info.htmx, sess.authed.as_ref()));
    };
    let a = sess.authed.as_ref();
    let to_login = || pages::redirect_login(info.htmx, sess.ended);
    match access {
        Access::Public => next.run(req).await,
        Access::AnySession => {
            if a.is_some() {
                next.run(req).await
            } else {
                to_login()
            }
        }
        Access::Setup(step) => match a {
            None => to_login(),
            Some(a) if step_of(a.session.stage) == Some(step) => next.run(req).await,
            Some(a) => pages::redirect(info.htmx, stage_path(a.session.stage)),
        },
        Access::FullSession | Access::Perm(_) => {
            let Some(a) = a else { return to_login() };
            if a.session.stage != Stage::Full {
                return pages::redirect(info.htmx, stage_path(a.session.stage));
            }
            if let Access::Perm(p) = access
                && let Err(e) = st.auth.require(a, p)
            {
                let seraf_auth::AuthError::Forbidden { permission, role } = e else {
                    return pages::internal(&ErrCtx::new(info.htmx, Some(a)));
                };
                audit_denied(&st, &info, Some(a), "permission").await;
                return pages::forbidden(&ErrCtx::new(info.htmx, Some(a)), permission, role);
            }
            next.run(req).await
        }
    }
}
