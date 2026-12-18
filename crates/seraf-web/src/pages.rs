//! Handlers, and the helpers that build responses.
//!
#![allow(clippy::many_single_char_names)]
//! Logs never carry bodies, cookies or headers. Forms are posted by htmx: a success answers
//! `HX-Redirect`, a refusal answers a `<main>` fragment that htmx swaps in.

use askama::Template;
use askama::filters::Safe;
use axum::Router;
use axum::extract::{Extension as Ex, Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use seraf_auth::audit::{Actor as AuditActor, AuditOutcome, AuditRecord, Detail, action};
use seraf_auth::password::PasswordPolicyError;
use seraf_auth::permission::{Permission, allows};
use seraf_auth::{
    AuthError, Authed, Issued, LoginForm, RecoveryLoginForm, Role, SessionEnd, Stage,
};
use seraf_core::{EnvironmentName, IdentityName, RepositorySlug, SecretValue, VariableName};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::assets;
use crate::cookie;
use crate::guard::{ReqInfo, Sess, stage_path};
use crate::runners::{
    RunnerKind, RunnerRow, RunnerScope, RunnerStatus, RunnerStoreError, TTL_CHOICES, TokenFor,
    short_serial,
};
use crate::state::AppState;
use crate::time::{fmt_date, fmt_ts, parse_date};
use crate::vars::{SecuredChoice, StoreStatus, TargetRef, VarStoreError, VariableRow};
use crate::views::{
    Account, AccountCodes, Audit, AuditRow, Base, Chrome, Confirmation, DeleteConfirm, ErrorPage,
    Errors, Link, Login, LoginRecovery, NameOpt, Notice, Opt, RunnerRevokeConfirm, RunnerTokenForm,
    RunnerTokenShown, RunnerView, Runners, ScopeOpt, Sealed, SetupCodes, SetupPassword, SetupTotp,
    Tab, UserBar, VarRow, VariableEdit, Variables,
};

// ---- response helpers -------------------------------------------------------

/// What an error page needs to know about the request.
pub struct ErrCtx {
    pub htmx: bool,
    pub authed: Option<Authed>,
    /// Whether the page that htmx swaps into has the sidebar. `None`: decided by the session.
    pub in_shell: Option<bool>,
}

impl ErrCtx {
    pub fn new(htmx: bool, authed: Option<&Authed>) -> Self {
        Self {
            htmx,
            authed: authed.cloned(),
            in_shell: None,
        }
    }

    /// For errors raised before the session is loaded: `HX-Current-URL` tells which page the
    /// request came from. The sign-in and setup pages have no sidebar; the rest do.
    pub fn from_headers(h: &HeaderMap) -> Self {
        let htmx = crate::guard::is_htmx(h);
        let in_shell = htmx
            .then(|| {
                h.get("hx-current-url")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|u| u.split_once("://"))
                    .map(|(_, rest)| rest.find('/').map_or("/", |i| &rest[i..]))
                    .map(|path| !(path.starts_with("/login") || path.starts_with("/setup")))
            })
            .flatten();
        Self {
            htmx,
            authed: None,
            in_shell,
        }
    }
}

/// Runs synchronous work on a blocking thread. A join failure is a 500.
pub async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Response> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| internal(&ErrCtx::new(false, None)))
}

fn html(status: StatusCode, body: String) -> Response {
    let mut r = (status, body).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r
}

fn render<T: Template>(t: &T) -> String {
    t.render()
        .unwrap_or_else(|_| "<p>Something went wrong.</p>".to_owned())
}

fn bare_chrome(a: Option<&Authed>, title: &'static str) -> Chrome {
    Chrome {
        title,
        csrf: a.map(|a| a.session.csrf.encode()),
        user: None,
    }
}

fn app_chrome(a: &Authed, title: &'static str, active: &'static str) -> Chrome {
    Chrome {
        title,
        csrf: Some(a.session.csrf.encode()),
        user: Some(UserBar {
            name: a.user.username.to_string(),
            role: a.user.role.as_str(),
            active,
            audit: allows(a.user.role, Permission::AuditRead),
            runners: allows(a.user.role, Permission::RunnersRead),
        }),
    }
}

/// A whole page.
fn page(status: StatusCode, chrome: Chrome, main: &impl Template) -> Response {
    let base = Base {
        chrome,
        main: Safe(render(main)),
    };
    html(status, render(&base))
}

/// Only the `<main>` element, for htmx to swap.
fn fragment(status: StatusCode, main: &impl Template) -> Response {
    html(status, render(main))
}

fn error_response(
    status: StatusCode,
    cx: &ErrCtx,
    heading: &'static str,
    notice: Notice,
    link: Option<Link>,
) -> Response {
    let full = cx
        .authed
        .as_ref()
        .filter(|a| a.session.stage == Stage::Full);
    let in_shell = cx.in_shell.unwrap_or(full.is_some());
    let ep = ErrorPage {
        centered: !in_shell,
        heading,
        notice: Some(notice),
        link,
    };
    if cx.htmx {
        return fragment(status, &ep);
    }
    let chrome = full.map_or_else(
        || bare_chrome(cx.authed.as_ref(), heading),
        |a| app_chrome(a, heading, "variables"),
    );
    page(status, chrome, &ep)
}

pub fn plain_error(
    status: StatusCode,
    headers: &HeaderMap,
    heading: &'static str,
    msg: &str,
) -> Response {
    error_response(
        status,
        &ErrCtx::from_headers(headers),
        heading,
        Notice::text(msg),
        Some(Link {
            href: "/".to_owned(),
            label: "Back to start",
        }),
    )
}

pub fn internal(cx: &ErrCtx) -> Response {
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        cx,
        "Something went wrong",
        Notice::text(
            "Something went wrong on the server. Try again. If it keeps happening, check the server log.",
        ),
        Some(Link {
            href: "/".to_owned(),
            label: "Back to start",
        }),
    )
}

/// A POST without `HX-Request`: the page's script did not send it (scripts off, or another
/// client). Not an expired form, so it says what to do instead.
pub fn script_needed(cx: &ErrCtx) -> Response {
    error_response(
        StatusCode::FORBIDDEN,
        cx,
        "Script needed",
        Notice::text(
            "This form is sent by the page's script, and this request came without it. \
             Turn on JavaScript for this page, reload it and submit again.",
        ),
        Some(Link {
            href: "/".to_owned(),
            label: "Reload",
        }),
    )
}

pub fn form_expired(cx: &ErrCtx) -> Response {
    error_response(
        StatusCode::FORBIDDEN,
        cx,
        "Form expired",
        Notice::text(
            "This form expired or came from another page. Reload the page and submit again.",
        ),
        Some(Link {
            href: if cx.htmx { "" } else { "/" }.to_owned(),
            label: "Reload",
        }),
    )
}

/// The refusal text of ADR 0025: who may do it, and what to do.
pub(crate) fn forbidden_text(perm: Permission, role: Role) -> String {
    match perm {
        Permission::VariablesWrite => format!(
            "Only admins can change variables. Your role ({}) is read-only. Ask an admin.",
            role.as_str()
        ),
        Permission::AuditRead => "Only admins can read the audit log. Ask an admin.".to_owned(),
        Permission::RunnersRead | Permission::RunnersWrite => {
            "Only admins can see and manage runners. Ask an admin.".to_owned()
        }
        _ => "Only admins can do this. Ask an admin.".to_owned(),
    }
}

pub fn forbidden(cx: &ErrCtx, perm: Permission, role: Role) -> Response {
    error_response(
        StatusCode::FORBIDDEN,
        cx,
        "Not allowed",
        Notice::text(forbidden_text(perm, role)),
        Some(Link {
            href: "/variables".to_owned(),
            label: "Back to Variables",
        }),
    )
}

pub fn sealed_page(s: StoreStatus) -> Response {
    sealed_full(s)
}

/// An htmx request is sent to `/`, which shows the sealed page in full.
pub fn sealed_for(s: StoreStatus, htmx: bool) -> Response {
    if htmx {
        redirect(true, "/")
    } else {
        sealed_full(s)
    }
}

fn sealed_full(s: StoreStatus) -> Response {
    let sealed = if s == StoreStatus::Uninitialized {
        Sealed {
            heading: "Seraf is not set up.",
            lead: "Create the store first. Run",
            cmd: "docker exec -it serafd /serafd init",
        }
    } else {
        Sealed {
            heading: "Seraf is sealed.",
            lead: "Run",
            cmd: "docker exec -it serafd /serafd unseal",
        }
    };
    page(
        StatusCode::SERVICE_UNAVAILABLE,
        bare_chrome(None, "Sealed"),
        &sealed,
    )
}

/// A redirect that works for plain requests and for htmx.
pub fn redirect(htmx: bool, to: &str) -> Response {
    if htmx {
        let mut r = StatusCode::OK.into_response();
        if let Ok(v) = HeaderValue::from_str(to) {
            r.headers_mut().insert("hx-redirect", v);
        }
        r
    } else {
        let mut r = StatusCode::SEE_OTHER.into_response();
        if let Ok(v) = HeaderValue::from_str(to) {
            r.headers_mut().insert(header::LOCATION, v);
        }
        r
    }
}

pub fn redirect_login(htmx: bool, ended: Option<SessionEnd>) -> Response {
    let to = match ended {
        Some(SessionEnd::Idle) => "/login?ended=idle",
        Some(SessionEnd::Expired) => "/login?ended=expired",
        Some(SessionEnd::Revoked) => "/login?ended=revoked",
        _ => "/login",
    };
    redirect(htmx, to)
}

fn with_cookie(mut r: Response, value: &str) -> Response {
    if let Ok(v) = HeaderValue::from_str(value) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    r
}

/// A new session: set the cookie and send the browser to the page of its stage.
fn issued_redirect(i: &Issued, to: Option<&str>) -> Response {
    with_cookie(
        redirect(true, to.unwrap_or_else(|| stage_path(i.session.stage))),
        &cookie::set(i.token.as_str()),
    )
}

fn ended_notice(end: SessionEnd) -> Option<Notice> {
    match end {
        SessionEnd::Idle => Some(Notice::text(
            "Your session expired after 30 minutes without activity. Sign in again.",
        )),
        SessionEnd::Expired => Some(Notice::text(
            "Your session expired after 8 hours. Sign in again.",
        )),
        SessionEnd::Revoked => Some(Notice::text(
            "You were signed out because your password or role changed.",
        )),
        _ => None,
    }
}

/// Turns an error that a handler does not handle itself into a response.
fn auth_failure(e: &AuthError, cx: &ErrCtx) -> Response {
    match e {
        AuthError::SessionInvalid(end) => redirect_login(cx.htmx, Some(*end)),
        AuthError::Sealed => sealed_page(StoreStatus::Sealed),
        AuthError::WrongStage(s) => redirect(cx.htmx, stage_path(*s)),
        AuthError::Forbidden { permission, role } => forbidden(cx, *permission, *role),
        AuthError::Busy => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            cx,
            "Busy",
            Notice::text("The server is busy. Try again shortly."),
            None,
        ),
        other => {
            tracing::warn!(error = %other, "request failed");
            internal(&ErrCtx {
                htmx: cx.htmx,
                authed: cx.authed.clone(),
                in_shell: cx.in_shell,
            })
        }
    }
}

const MSG_LOGIN: &str = "Invalid username, password or code. Check them and try again.";

fn retry_notice(secs: u32) -> Notice {
    let m = secs.div_ceil(60).max(1);
    let unit = if m == 1 { "minute" } else { "minutes" };
    Notice::text(format!("Too many attempts. Try again in {m} {unit}."))
}

fn password_message(e: PasswordPolicyError) -> String {
    match e {
        PasswordPolicyError::Empty => "Enter a password.".to_owned(),
        PasswordPolicyError::TooLong => {
            "The password is too long. Use at most 1024 bytes.".to_owned()
        }
        PasswordPolicyError::ControlCharacter => {
            "The password must not contain control characters.".to_owned()
        }
        PasswordPolicyError::TooShort { min } => {
            format!("The password must be at least {min} characters.")
        }
        PasswordPolicyError::SameAsUsername => "The password must not be your username.".to_owned(),
        PasswordPolicyError::SameAsTemporary => {
            "Choose a password different from the temporary password.".to_owned()
        }
        PasswordPolicyError::SameAsCurrent => {
            "The new password must differ from the current one.".to_owned()
        }
        PasswordPolicyError::Mismatch => {
            "The two passwords do not match. Type them again.".to_owned()
        }
        _ => "That password was not accepted.".to_owned(),
    }
}

/// The field a password refusal belongs to: the confirmation when the two differ, else the
/// new password. `new` and `confirm` are the ids of the two inputs.
fn password_field(
    e: PasswordPolicyError,
    new: &'static str,
    confirm: &'static str,
) -> &'static str {
    if matches!(e, PasswordPolicyError::Mismatch) {
        confirm
    } else {
        new
    }
}

// Copies of secrets that are NOT zeroized, and cannot be from here:
// - the request body bytes held by hyper/axum, and the decoded strings inside
//   `serde_urlencoded`, before the fields reach `Zeroizing<String>`;
// - the rendered HTML of the TOTP setup page (key and `otpauth://` URI), of the recovery-code
//   page and of the account's new codes, and the template data (`String`s) behind them;
// - the response body buffers in hyper, and the browser's own copies.
// Secured variable values are never rendered. The ADR accepts that the server's memory is
// out of scope (SECURITY.md); these copies are kept short-lived and never logged.

/// Deserializes a secret form field straight into a zeroizing string.
fn zs<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

// ---- routes ------------------------------------------------------------------

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(root))
        .route("/login", get(login_get).post(login_post))
        .route("/login/recovery", get(recovery_get).post(recovery_post))
        .route("/logout", post(logout_post))
        .route("/static/{name}", get(static_file))
        .route(
            "/setup/password",
            get(setup_password_get).post(setup_password_post),
        )
        .route("/setup/totp", get(setup_totp_get).post(setup_totp_post))
        .route("/setup/totp/cancel", post(setup_totp_cancel))
        .route("/setup/totp/qr.svg", get(qr_svg))
        .route("/setup/recovery-codes", get(codes_get))
        .route("/setup/recovery-codes/generate", post(codes_generate))
        .route("/setup/recovery-codes/confirm", post(codes_confirm))
        .route("/variables", get(variables_get))
        .route("/variables/edit", get(variable_edit_get))
        .route("/variables/set", post(variable_set))
        .route("/variables/delete", get(delete_get).post(delete_post))
        .route("/account", get(account_get))
        .route("/account/password", post(account_password))
        .route("/account/recovery-codes", post(account_codes))
        .route("/account/totp", post(account_totp))
        .route("/account/sessions/revoke-others", post(account_revoke))
        .route("/audit", get(audit_get))
        .route("/runners", get(runners_get))
        .route("/runners/tokens/new", get(token_new_get))
        .route("/runners/tokens", post(token_create_post))
        .route("/runners/revoke", get(revoke_get).post(revoke_post))
}

/// The paths of [`routes`], for the test that every route has an access entry.
#[cfg(test)]
pub const PATHS: &[&str] = &[
    "/",
    "/login",
    "/login/recovery",
    "/logout",
    "/static/{name}",
    "/setup/password",
    "/setup/totp",
    "/setup/totp/cancel",
    "/setup/totp/qr.svg",
    "/setup/recovery-codes",
    "/setup/recovery-codes/generate",
    "/setup/recovery-codes/confirm",
    "/variables",
    "/variables/edit",
    "/variables/set",
    "/variables/delete",
    "/account",
    "/account/password",
    "/account/recovery-codes",
    "/account/totp",
    "/account/sessions/revoke-others",
    "/audit",
    "/runners",
    "/runners/tokens/new",
    "/runners/tokens",
    "/runners/revoke",
];

pub async fn not_found(Ex(info): Ex<ReqInfo>, Ex(sess): Ex<Sess>) -> Response {
    error_response(
        StatusCode::NOT_FOUND,
        &ErrCtx::new(info.htmx, sess.authed.as_ref()),
        "Page not found",
        Notice::text("There is no such page. Go back to the start."),
        Some(Link {
            href: "/".to_owned(),
            label: "Back to start",
        }),
    )
}

async fn root() -> Response {
    redirect(false, "/variables")
}

async fn static_file(Path(name): Path<String>, headers: HeaderMap) -> Response {
    assets::serve(&name, &headers)
}

fn cx_of(info: &ReqInfo, sess: &Sess) -> ErrCtx {
    ErrCtx::new(info.htmx, sess.authed.as_ref())
}

fn need(sess: &Sess, info: &ReqInfo) -> Result<Authed, Response> {
    sess.authed
        .clone()
        .ok_or_else(|| redirect_login(info.htmx, sess.ended))
}

// ---- sign-in -----------------------------------------------------------------

#[derive(Deserialize)]
struct EndedQuery {
    ended: Option<String>,
}

async fn login_get(
    Ex(sess): Ex<Sess>,
    Ex(info): Ex<ReqInfo>,
    Query(q): Query<EndedQuery>,
) -> Response {
    if let Some(a) = &sess.authed {
        return redirect(info.htmx, stage_path(a.session.stage));
    }
    let end = match q.ended.as_deref() {
        Some("idle") => Some(SessionEnd::Idle),
        Some("expired") => Some(SessionEnd::Expired),
        Some("revoked") => Some(SessionEnd::Revoked),
        _ => sess.ended,
    };
    page(
        StatusCode::OK,
        bare_chrome(None, "Sign in"),
        &Login {
            notice: end.and_then(ended_notice),
            errors: Errors::default(),
            disabled: false,
        },
    )
}

#[derive(Deserialize)]
struct LoginBody {
    #[serde(default)]
    username: String,
    #[serde(default, deserialize_with = "zs")]
    password: Zeroizing<String>,
    #[serde(default)]
    totp: String,
}

/// A refused sign-in, shared by both sign-in forms: a message for the page, or the generic
/// field error (ADR 0020: it never says which of username, password or code was wrong, so the
/// summary links to the username field only).
struct LoginRefusal {
    notice: Option<Notice>,
    errors: Errors,
    disabled: bool,
}

fn login_refusal(e: &AuthError) -> Option<LoginRefusal> {
    let notice = |n: Notice, disabled: bool| LoginRefusal {
        notice: Some(n),
        errors: Errors::default(),
        disabled,
    };
    Some(match e {
        AuthError::InvalidCredentials => LoginRefusal {
            notice: None,
            errors: Errors::one("u", MSG_LOGIN),
            disabled: false,
        },
        AuthError::RetryAfter(s) => notice(retry_notice(*s), true),
        AuthError::Busy => notice(
            Notice::text("The server is busy. Try again shortly."),
            false,
        ),
        AuthError::AccountDisabled => notice(
            Notice::with_cmd(
                "This account is disabled. Ask an admin to run",
                "serafd user enable <name>",
                ".",
            ),
            false,
        ),
        AuthError::TemporaryPasswordExpired => notice(
            Notice::with_cmd(
                "Your temporary password has expired. Ask an admin to run",
                "serafd user reset <name>",
                ".",
            ),
            false,
        ),
        AuthError::TemporaryPasswordUsed => notice(
            Notice::with_cmd(
                "This temporary password was already used. Ask an admin to run",
                "serafd user reset <name>",
                ".",
            ),
            false,
        ),
        AuthError::SessionInvalid(_) => {
            notice(Notice::text("Your session ended. Sign in again."), false)
        }
        _ => return None,
    })
}

async fn login_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<LoginBody>,
) -> Result<Response, Response> {
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let form = LoginForm {
        username: f.username,
        password: f.password,
        code: f.totp,
    };
    let r = blocking(move || auth.login(&ctx, &form)).await?;
    match r {
        Ok(issued) => Ok(issued_redirect(&issued, None)),
        Err(e) => {
            if let Some(r) = login_refusal(&e) {
                Ok(fragment(
                    StatusCode::OK,
                    &Login {
                        notice: r.notice,
                        errors: r.errors,
                        disabled: r.disabled,
                    },
                ))
            } else {
                Err(auth_failure(&e, &cx_of(&info, &sess)))
            }
        }
    }
}

async fn recovery_get(Ex(sess): Ex<Sess>, Ex(info): Ex<ReqInfo>) -> Response {
    if let Some(a) = &sess.authed {
        return redirect(info.htmx, stage_path(a.session.stage));
    }
    page(
        StatusCode::OK,
        bare_chrome(None, "Recovery code"),
        &LoginRecovery {
            notice: None,
            errors: Errors::default(),
            disabled: false,
        },
    )
}

#[derive(Deserialize)]
struct RecoveryBody {
    #[serde(default)]
    username: String,
    #[serde(default, deserialize_with = "zs")]
    password: Zeroizing<String>,
    #[serde(default, deserialize_with = "zs")]
    recovery_code: Zeroizing<String>,
}

async fn recovery_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<RecoveryBody>,
) -> Result<Response, Response> {
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let form = RecoveryLoginForm {
        username: f.username,
        password: f.password,
        recovery_code: f.recovery_code,
    };
    let r = blocking(move || auth.login_recovery(&ctx, &form)).await?;
    match r {
        Ok(issued) => Ok(issued_redirect(&issued, None)),
        Err(e) => {
            if let Some(r) = login_refusal(&e) {
                Ok(fragment(
                    StatusCode::OK,
                    &LoginRecovery {
                        notice: r.notice,
                        errors: r.errors,
                        disabled: r.disabled,
                    },
                ))
            } else {
                Err(auth_failure(&e, &cx_of(&info, &sess)))
            }
        }
    }
}

async fn logout_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    blocking(move || auth.logout(&ctx, &a))
        .await?
        .map_err(|e| auth_failure(&e, &cx_of(&info, &sess)))?;
    let mut r = with_cookie(redirect(true, "/login"), &cookie::clear());
    r.headers_mut()
        .insert("clear-site-data", HeaderValue::from_static("\"cache\""));
    Ok(r)
}

// ---- first sign-in ----------------------------------------------------------

async fn setup_password_get(
    Ex(sess): Ex<Sess>,
    Ex(info): Ex<ReqInfo>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    Ok(page(
        StatusCode::OK,
        bare_chrome(Some(&a), "Set password"),
        &SetupPassword {
            notice: None,
            errors: Errors::default(),
        },
    ))
}

#[derive(Deserialize)]
struct NewPasswordBody {
    #[serde(default, deserialize_with = "zs")]
    new_password: Zeroizing<String>,
    #[serde(default, deserialize_with = "zs")]
    confirm_password: Zeroizing<String>,
}

async fn setup_password_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<NewPasswordBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let (new, confirm) = (f.new_password, f.confirm_password);
    let r = blocking(move || auth.setup_password(&ctx, &a, &new, &confirm)).await?;
    match r {
        Ok(issued) => Ok(issued_redirect(&issued, None)),
        Err(AuthError::Password(e)) => Ok(fragment(
            StatusCode::OK,
            &SetupPassword {
                notice: None,
                errors: Errors::one(password_field(e, "b", "c"), password_message(e)),
            },
        )),
        Err(e) => Err(auth_failure(&e, &cx_of(&info, &sess))),
    }
}

async fn totp_page(
    st: &AppState,
    a: &Authed,
    errors: Errors,
    as_fragment: bool,
) -> Result<Response, Response> {
    let auth = st.auth.clone();
    let a2 = a.clone();
    let e = blocking(move || auth.pending_totp(&a2))
        .await?
        .map_err(|e| auth_failure(&e, &ErrCtx::new(as_fragment, Some(a))))?;
    let view = SetupTotp {
        notice: None,
        errors,
        key: e.key_grouped.to_string(),
        uri: e.uri.to_string(),
        can_cancel: a.session.stage == (Stage::ReenrollTotp { forced: false }),
        forced_or_setup: a.session.stage == Stage::SetupTotp,
    };
    Ok(if as_fragment {
        fragment(StatusCode::OK, &view)
    } else {
        page(StatusCode::OK, bare_chrome(Some(a), "Two-factor"), &view)
    })
}

async fn setup_totp_get(
    State(st): State<AppState>,
    Ex(sess): Ex<Sess>,
    Ex(info): Ex<ReqInfo>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    totp_page(&st, &a, Errors::default(), false).await
}

#[derive(Deserialize)]
struct CodeBody {
    #[serde(default)]
    totp: String,
}

async fn setup_totp_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<CodeBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let a2 = a.clone();
    let r = blocking(move || auth.confirm_totp(&ctx, &a2, &f.totp)).await?;
    match r {
        Ok((issued, codes)) => {
            let view = SetupCodes {
                notice: None,
                errors: Errors::default(),
                done: Some(Confirmation {
                    title: "Two-factor key saved".to_owned(),
                    body: "Next, save the new recovery codes below.",
                    link: None,
                }),
                codes: codes.iter().map(|c| c.to_string()).collect(),
                csrf: issued.session.csrf.encode(),
            };
            Ok(with_cookie(
                fragment(StatusCode::OK, &view),
                &cookie::set(issued.token.as_str()),
            ))
        }
        Err(AuthError::WrongCode) => {
            totp_page(
                &st,
                &a,
                Errors::one(
                    "c",
                    "That code was not correct. Enter the current code from your app.",
                ),
                true,
            )
            .await
        }
        Err(e) => Err(auth_failure(&e, &cx_of(&info, &sess))),
    }
}

async fn setup_totp_cancel(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let r = blocking(move || auth.cancel_reenrollment(&ctx, &a)).await?;
    match r {
        Ok(issued) => Ok(issued_redirect(&issued, Some("/account"))),
        Err(e) => Err(auth_failure(&e, &cx_of(&info, &sess))),
    }
}

async fn qr_svg(
    State(st): State<AppState>,
    Ex(sess): Ex<Sess>,
    Ex(info): Ex<ReqInfo>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let e = blocking(move || auth.pending_totp(&a))
        .await?
        .map_err(|e| auth_failure(&e, &cx_of(&info, &sess)))?;
    let code = qrcode::QrCode::new(e.uri.as_bytes()).map_err(|_| internal(&cx_of(&info, &sess)))?;
    let svg = code
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(144, 144)
        .quiet_zone(true)
        .build();
    let mut r = (StatusCode::OK, svg).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

async fn codes_get(Ex(sess): Ex<Sess>, Ex(info): Ex<ReqInfo>) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    Ok(page(
        StatusCode::OK,
        bare_chrome(Some(&a), "Recovery codes"),
        &SetupCodes {
            notice: None,
            errors: Errors::default(),
            done: None,
            codes: Vec::new(),
            csrf: a.session.csrf.encode(),
        },
    ))
}

async fn codes_generate(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let a2 = a.clone();
    let codes = blocking(move || auth.issue_setup_codes(&ctx, &a2))
        .await?
        .map_err(|e| auth_failure(&e, &cx_of(&info, &sess)))?;
    Ok(fragment(
        StatusCode::OK,
        &SetupCodes {
            notice: None,
            errors: Errors::default(),
            done: None,
            codes: codes.iter().map(|c| c.to_string()).collect(),
            csrf: a.session.csrf.encode(),
        },
    ))
}

#[derive(Deserialize)]
struct SavedBody {
    saved: Option<String>,
}

async fn codes_confirm(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<SavedBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    if f.saved.is_none() {
        return Ok(fragment(
            StatusCode::OK,
            &SetupCodes {
                notice: None,
                errors: Errors::one(
                    "s",
                    "Tick the box to confirm that you saved the codes. If you did not, make a new set first.",
                ),
                done: None,
                codes: Vec::new(),
                csrf: a.session.csrf.encode(),
            },
        ));
    }
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let r = blocking(move || auth.confirm_codes_saved(&ctx, &a)).await?;
    match r {
        Ok(issued) => Ok(issued_redirect(&issued, Some("/variables"))),
        Err(e) => Err(auth_failure(&e, &cx_of(&info, &sess))),
    }
}

// ---- variables -------------------------------------------------------------

fn scope_name(t: &TargetRef) -> &'static str {
    match t {
        TargetRef::Global => "global",
        TargetRef::Repository(_) => "repository",
        TargetRef::Environment(..) => "environment",
    }
}

fn scope_label(t: &TargetRef) -> String {
    match t {
        TargetRef::Global => "Global".to_owned(),
        TargetRef::Repository(r) => format!("Repository: {r}"),
        TargetRef::Environment(r, e) => format!("{r} / {e}"),
    }
}

fn target_parts(t: &TargetRef) -> (String, String) {
    match t {
        TargetRef::Global => (String::new(), String::new()),
        TargetRef::Repository(r) => (r.to_string(), String::new()),
        TargetRef::Environment(r, e) => (r.to_string(), e.to_string()),
    }
}

/// `scope=..&repo=..&env=..`. Only validated identifiers go in, so nothing needs encoding.
fn target_qs(t: &TargetRef) -> String {
    let (r, e) = target_parts(t);
    let mut s = format!("scope={}", scope_name(t));
    if !r.is_empty() {
        s.push_str("&repo=");
        s.push_str(&r);
    }
    if !e.is_empty() {
        s.push_str("&env=");
        s.push_str(&e);
    }
    s
}

const MSG_REPO: &str = "Enter a valid repository name: letters, digits, dot, underscore or dash.";
const MSG_ENV: &str = "Enter a valid environment name: letters, digits, dot, underscore or dash.";

/// The target of a scope, repository and environment. A refusal names the input to blame
/// (the ids of the edit form) and the message.
fn parse_target_field(
    scope: &str,
    repo: &str,
    env: &str,
) -> Result<TargetRef, (&'static str, &'static str)> {
    match scope {
        "" | "global" => Ok(TargetRef::Global),
        "repository" => RepositorySlug::new(repo.trim())
            .map(TargetRef::Repository)
            .map_err(|_| ("r", MSG_REPO)),
        "environment" => {
            let r = RepositorySlug::new(repo.trim()).map_err(|_| ("r", MSG_REPO))?;
            let e = EnvironmentName::new(env.trim()).map_err(|_| ("e", MSG_ENV))?;
            Ok(TargetRef::Environment(r, e))
        }
        _ => Err(("sc", "Choose a scope: global, repository or environment.")),
    }
}

fn parse_target(scope: &str, repo: &str, env: &str) -> Result<TargetRef, &'static str> {
    parse_target_field(scope, repo, env).map_err(|(_, m)| m)
}

fn store_error(e: VarStoreError, cx: &ErrCtx) -> Response {
    match e {
        VarStoreError::Sealed => sealed_page(StoreStatus::Sealed),
        _ => internal(&ErrCtx {
            htmx: cx.htmx,
            authed: cx.authed.clone(),
            in_shell: cx.in_shell,
        }),
    }
}

#[derive(Deserialize, Default)]
struct VarsQuery {
    scope: Option<String>,
    repo: Option<String>,
    env: Option<String>,
    q: Option<String>,
    /// `saved` or `deleted`, with `name`: set by the redirect after a change.
    done: Option<String>,
    name: Option<String>,
}

/// The confirmation panel after a change. The name is checked, never shown raw.
fn var_confirmation(q: &VarsQuery, add_href: &str) -> Option<Confirmation> {
    let name = VariableName::new(q.name.as_deref()?).ok()?;
    let (verb, body, label) = match q.done.as_deref()? {
        "saved" => (
            "saved",
            "Runners get it on their next request.",
            "Add another variable",
        ),
        "deleted" => (
            "deleted",
            "Runners can no longer read it.",
            "Add a variable",
        ),
        _ => return None,
    };
    Some(Confirmation {
        title: format!("Variable {} {verb}", name.as_str()),
        body,
        link: Some(Link {
            href: add_href.to_owned(),
            label,
        }),
    })
}

fn var_row(t: &TargetRef, r: &VariableRow) -> VarRow {
    let qs = target_qs(t);
    VarRow {
        name: r.name.to_string(),
        value: if r.secured {
            None
        } else {
            r.plain_value.as_ref().map(|v| v.expose_secret().to_owned())
        },
        secured: r.secured,
        scope_label: scope_label(t),
        updated: fmt_date(r.updated_at),
        edit_href: format!("/variables/edit?{qs}&name={}", r.name),
        delete_href: format!("/variables/delete?{qs}&name={}", r.name),
    }
}

#[allow(clippy::too_many_lines)]
async fn variables_get(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<VarsQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let vars = st.vars.clone();
    let targets = blocking(move || vars.targets())
        .await?
        .map_err(|e| store_error(e, &cx))?;
    let scope = q.scope.as_deref().unwrap_or("global");
    let want_repo = matches!(scope, "repository" | "environment");
    let want_env = scope == "environment";
    let repo_name = q
        .repo
        .clone()
        .filter(|r| !r.is_empty())
        .or_else(|| targets.first().map(|t| t.slug.to_string()))
        .unwrap_or_default();
    let envs_of: Vec<String> = targets
        .iter()
        .find(|t| t.slug.as_str() == repo_name)
        .map(|t| t.environments.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    let env_name = q
        .env
        .clone()
        .filter(|e| !e.is_empty())
        .or_else(|| envs_of.first().cloned())
        .unwrap_or_default();
    let target = parse_target(scope, &repo_name, &env_name).ok();
    let shown_scope: &'static str = match scope {
        "repository" => "repository",
        "environment" => "environment",
        _ => "global",
    };
    let needle = q.q.clone().unwrap_or_default();
    let mut rows = Vec::new();
    if let Some(t) = &target {
        let vars = st.vars.clone();
        let t2 = t.clone();
        let list = blocking(move || vars.list(&t2))
            .await?
            .map_err(|e| store_error(e, &cx))?;
        let n = needle.to_ascii_lowercase();
        rows = list
            .iter()
            .filter(|r| n.is_empty() || r.name.as_str().to_ascii_lowercase().contains(&n))
            .map(|r| var_row(t, r))
            .collect();
    }
    // Links are built from validated identifiers, never from the raw query.
    let repo_safe = RepositorySlug::new(repo_name.as_str()).ok();
    let env_safe = EnvironmentName::new(env_name.as_str()).ok();
    let tab = |label: &'static str, s: &'static str| Tab {
        selected: shown_scope == s,
        href: match (s, &repo_safe, &env_safe) {
            ("repository", Some(r), _) | ("environment", Some(r), None) => {
                format!("/variables?scope={s}&repo={r}")
            }
            ("environment", Some(r), Some(e)) => {
                format!("/variables?scope={s}&repo={r}&env={e}")
            }
            _ => format!("/variables?scope={s}"),
        },
        label,
    };
    let add_href = target.as_ref().map_or_else(
        || "/variables/edit".to_owned(),
        |t| format!("/variables/edit?{}", target_qs(t)),
    );
    let view = Variables {
        notice: None,
        done: var_confirmation(&q, &add_href),
        can_write: allows(a.user.role, Permission::VariablesWrite),
        add_href,
        scope: shown_scope,
        tabs: vec![
            tab("Global", "global"),
            tab("Repository", "repository"),
            tab("Environment", "environment"),
        ],
        show_repo: want_repo,
        show_env: want_env,
        repos: targets
            .iter()
            .map(|t| Opt {
                name: t.slug.to_string(),
                selected: t.slug.as_str() == repo_name,
            })
            .collect(),
        envs: envs_of
            .iter()
            .map(|e| Opt {
                name: e.clone(),
                selected: *e == env_name,
            })
            .collect(),
        q: needle,
        rows,
    };
    Ok(page(
        StatusCode::OK,
        app_chrome(&a, "Variables", "variables"),
        &view,
    ))
}

#[derive(Deserialize, Default)]
struct EditQuery {
    scope: Option<String>,
    repo: Option<String>,
    env: Option<String>,
    name: Option<String>,
}

fn scope_opts(selected: &str) -> Vec<ScopeOpt> {
    [
        ("global", "Global"),
        ("repository", "Repository"),
        ("environment", "Environment"),
    ]
    .into_iter()
    .map(|(value, label)| ScopeOpt {
        value,
        label,
        selected: value == selected,
    })
    .collect()
}

/// The edit form. A plain variable's value is shown; a secured one never is.
#[allow(clippy::too_many_arguments)]
async fn edit_view(
    st: &AppState,
    cx: &ErrCtx,
    scope: &str,
    repo: &str,
    env: &str,
    name: Option<&str>,
    errors: Errors,
    secured_default: bool,
) -> Result<VariableEdit, Response> {
    let target = parse_target(scope, repo, env).ok();
    let mut existing = false;
    let mut secured = secured_default;
    let mut value = String::new();
    if let (Some(t), Some(n)) = (&target, name)
        && let Ok(n) = VariableName::new(n)
    {
        let vars = st.vars.clone();
        let t2 = t.clone();
        let list = blocking(move || vars.list(&t2))
            .await?
            .map_err(|e| store_error(e, cx))?;
        if let Some(r) = list.iter().find(|r| r.name == n) {
            existing = true;
            secured = r.secured;
            if let (false, Some(v)) = (r.secured, &r.plain_value) {
                value = v.expose_secret().to_owned();
            }
        }
    }
    let scope_s = match scope {
        "repository" | "environment" => scope,
        _ => "global",
    };
    let back = target.as_ref().map_or_else(
        || "/variables".to_owned(),
        |t| format!("/variables?{}", target_qs(t)),
    );
    let delete_href = (existing)
        .then(|| {
            target.as_ref().map(|t| {
                format!(
                    "/variables/delete?{}&name={}",
                    target_qs(t),
                    name.unwrap_or("")
                )
            })
        })
        .flatten();
    Ok(VariableEdit {
        errors,
        existing,
        key: name.unwrap_or("").to_owned(),
        value,
        secured,
        scopes: scope_opts(scope_s),
        repo: repo.to_owned(),
        env: env.to_owned(),
        back_href: back,
        delete_href,
    })
}

async fn variable_edit_get(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<EditQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let view = edit_view(
        &st,
        &cx,
        q.scope.as_deref().unwrap_or("global"),
        q.repo.as_deref().unwrap_or(""),
        q.env.as_deref().unwrap_or(""),
        q.name.as_deref(),
        Errors::default(),
        false,
    )
    .await?;
    Ok(page(
        StatusCode::OK,
        app_chrome(&a, "Variable", "variables"),
        &view,
    ))
}

#[derive(Deserialize)]
struct SetBody {
    #[serde(default)]
    key: String,
    #[serde(default, deserialize_with = "zs")]
    value: Zeroizing<String>,
    secured: Option<String>,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    env: String,
}

async fn variable_set(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<SetBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let secured = f.secured.is_some();
    // Never echo a typed value back: the form is shown again with an empty value field.
    let again = |field: &'static str, message: &str| {
        let st = st.clone();
        let (scope, repo, env, key) = (
            f.scope.clone(),
            f.repo.clone(),
            f.env.clone(),
            f.key.clone(),
        );
        let cx = ErrCtx {
            htmx: cx.htmx,
            authed: cx.authed.clone(),
            in_shell: cx.in_shell,
        };
        let message = message.to_owned();
        async move {
            let v = edit_view(
                &st,
                &cx,
                &scope,
                &repo,
                &env,
                Some(&key),
                Errors::one(field, message),
                secured,
            )
            .await?;
            Ok::<Response, Response>(fragment(StatusCode::OK, &v))
        }
    };
    let name = match VariableName::new(f.key.clone()) {
        Ok(n) => n,
        Err(e) => return again("k", &format!("That key is not valid. {e}.")).await,
    };
    let target = match parse_target_field(&f.scope, &f.repo, &f.env) {
        Ok(t) => t,
        Err((field, m)) => return again(field, m).await,
    };
    let value = if f.value.is_empty() {
        None
    } else {
        match SecretValue::new(f.value.to_string()) {
            Ok(v) => Some(v),
            Err(e) => return again("v", &format!("That value is not valid. {e}.")).await,
        }
    };
    let choice = if secured {
        SecuredChoice::Secured
    } else {
        SecuredChoice::Plain
    };
    let actor = seraf_auth::audit::Actor::User(a.user.username.clone());
    let vars = st.vars.clone();
    let t2 = target.clone();
    let saved = name.as_str().to_owned();
    let r = blocking(move || vars.set(&actor, &t2, &name, value.as_ref(), choice)).await?;
    match r {
        Ok(_) => Ok(redirect(
            true,
            &format!("/variables?{}&done=saved&name={saved}", target_qs(&target)),
        )),
        Err(VarStoreError::NotFound) => {
            again(
                "v",
                "A new variable needs a value. Enter one and save again.",
            )
            .await
        }
        Err(VarStoreError::CannotUnsecure) => {
            again(
                "s",
                "A secured variable cannot be made plain. Delete it and create it again.",
            )
            .await
        }
        Err(VarStoreError::Invalid(m)) => again("k", m).await,
        Err(e) => Err(store_error(e, &cx)),
    }
}

#[derive(Deserialize, Default)]
struct DeleteQuery {
    scope: Option<String>,
    repo: Option<String>,
    env: Option<String>,
    name: Option<String>,
}

fn delete_view(t: &TargetRef, key: &str, errors: Errors) -> DeleteConfirm {
    let (repo, env) = target_parts(t);
    DeleteConfirm {
        errors,
        scope: scope_name(t),
        scope_label: scope_label(t),
        repo,
        env,
        key: key.to_owned(),
        back_href: format!("/variables/edit?{}&name={key}", target_qs(t)),
    }
}

async fn delete_get(
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<DeleteQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let target = parse_target(
        q.scope.as_deref().unwrap_or("global"),
        q.repo.as_deref().unwrap_or(""),
        q.env.as_deref().unwrap_or(""),
    );
    let name = VariableName::new(q.name.unwrap_or_default());
    match (target, name) {
        (Ok(t), Ok(n)) => Ok(page(
            StatusCode::OK,
            app_chrome(&a, "Delete variable", "variables"),
            &delete_view(&t, n.as_str(), Errors::default()),
        )),
        _ => Ok(redirect(info.htmx, "/variables")),
    }
}

#[derive(Deserialize)]
struct DeleteBody {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    env: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    confirm: String,
}

async fn delete_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<DeleteBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let (Ok(target), Ok(name)) = (
        parse_target(&f.scope, &f.repo, &f.env),
        VariableName::new(f.key.clone()),
    ) else {
        return Ok(redirect(true, "/variables"));
    };
    if f.confirm != name.as_str() {
        return Ok(fragment(
            StatusCode::OK,
            &delete_view(
                &target,
                name.as_str(),
                Errors::one(
                    "d",
                    "The text did not match. Type the key exactly as shown to delete it.",
                ),
            ),
        ));
    }
    let actor = seraf_auth::audit::Actor::User(a.user.username.clone());
    let vars = st.vars.clone();
    let t2 = target.clone();
    let deleted = name.as_str().to_owned();
    blocking(move || vars.delete(&actor, &t2, &name))
        .await?
        .map_err(|e| store_error(e, &cx))?;
    Ok(redirect(
        true,
        &format!(
            "/variables?{}&done=deleted&name={deleted}",
            target_qs(&target)
        ),
    ))
}

// ---- account ---------------------------------------------------------------

/// Which account form a refusal belongs to.
#[derive(Clone, Copy)]
enum AccountForm {
    Password,
    Codes,
    Totp,
}

/// What an account page shows besides its forms.
#[derive(Default)]
struct AccountExtras {
    notice: Option<Notice>,
    done: Option<Confirmation>,
    errors: Option<(AccountForm, Errors)>,
}

async fn account_view(
    st: &AppState,
    a: &Authed,
    extras: AccountExtras,
    htmx: bool,
) -> Result<Account, Response> {
    let auth = st.auth.clone();
    let a2 = a.clone();
    let left = blocking(move || auth.codes_left(&a2))
        .await?
        .map_err(|e| auth_failure(&e, &ErrCtx::new(htmx, Some(a))))?;
    let mut view = Account {
        notice: extras.notice,
        done: extras.done,
        pw_errors: Errors::default(),
        codes_errors: Errors::default(),
        totp_errors: Errors::default(),
        username: a.user.username.to_string(),
        role: a.user.role.as_str(),
        codes_left: left,
        low_codes: left <= seraf_auth::consts::RECOVERY_WARN_AT,
    };
    match extras.errors {
        Some((AccountForm::Password, e)) => view.pw_errors = e,
        Some((AccountForm::Codes, e)) => view.codes_errors = e,
        Some((AccountForm::Totp, e)) => view.totp_errors = e,
        None => {}
    }
    Ok(view)
}

/// The panel after a change, from `?done=` (set by the redirect after the change).
fn account_confirmation(done: Option<&str>) -> Option<Confirmation> {
    match done? {
        "password" => Some(Confirmation {
            title: "Password changed".to_owned(),
            body: "You are signed in here only; every other session was signed out. Use the new password next time.",
            link: None,
        }),
        _ => None,
    }
}

#[derive(Deserialize, Default)]
struct AccountQuery {
    done: Option<String>,
}

async fn account_get(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<AccountQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let extras = AccountExtras {
        done: account_confirmation(q.done.as_deref()),
        ..AccountExtras::default()
    };
    let v = account_view(&st, &a, extras, false).await?;
    Ok(page(
        StatusCode::OK,
        app_chrome(&a, "Account", "account"),
        &v,
    ))
}

/// The account page again with a refusal, as a fragment.
async fn account_again(
    st: &AppState,
    a: &Authed,
    extras: AccountExtras,
) -> Result<Response, Response> {
    let v = account_view(st, a, extras, true).await?;
    Ok(fragment(StatusCode::OK, &v))
}

/// A refusal of one of the account forms. A wrong password or code links to the password
/// field only, like sign-in does. `ids` are the inputs of the form: password, new, confirm.
fn stepup_refusal(
    e: &AuthError,
    form: AccountForm,
    ids: (&'static str, &'static str, &'static str),
) -> Option<AccountExtras> {
    let field = |id: &'static str, msg: String| AccountExtras {
        errors: Some((form, Errors::one(id, msg))),
        ..AccountExtras::default()
    };
    match e {
        AuthError::InvalidCredentials => Some(field(
            ids.0,
            "The password or the code was wrong. Check them and try again.".to_owned(),
        )),
        AuthError::RetryAfter(s) => Some(AccountExtras {
            notice: Some(retry_notice(*s)),
            ..AccountExtras::default()
        }),
        AuthError::Password(p) => Some(field(
            password_field(*p, ids.1, ids.2),
            password_message(*p),
        )),
        _ => None,
    }
}

#[derive(Deserialize)]
struct ChangePasswordBody {
    #[serde(default, deserialize_with = "zs")]
    current_password: Zeroizing<String>,
    #[serde(default)]
    totp: String,
    #[serde(default, deserialize_with = "zs")]
    new_password: Zeroizing<String>,
    #[serde(default, deserialize_with = "zs")]
    confirm_password: Zeroizing<String>,
}

async fn account_password(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<ChangePasswordBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let a2 = a.clone();
    let (cur, new, conf) = (f.current_password, f.new_password, f.confirm_password);
    let r = blocking(move || auth.change_password(&ctx, &a2, &cur, &f.totp, &new, &conf)).await?;
    match r {
        Ok(issued) => Ok(issued_redirect(&issued, Some("/account?done=password"))),
        Err(e) => match stepup_refusal(&e, AccountForm::Password, ("cp", "np", "nc")) {
            Some(x) => account_again(&st, &a, x).await,
            None => Err(auth_failure(&e, &cx_of(&info, &sess))),
        },
    }
}

#[derive(Deserialize)]
struct StepUpBody {
    #[serde(default, deserialize_with = "zs")]
    password: Zeroizing<String>,
    #[serde(default)]
    totp: String,
}

async fn account_codes(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<StepUpBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let a2 = a.clone();
    let pw = f.password;
    let r = blocking(move || auth.regenerate_codes(&ctx, &a2, &pw, &f.totp)).await?;
    match r {
        Ok(codes) => Ok(fragment(
            StatusCode::OK,
            &AccountCodes {
                codes: codes.iter().map(|c| c.to_string()).collect(),
            },
        )),
        Err(e) => match stepup_refusal(&e, AccountForm::Codes, ("rp", "rp", "rp")) {
            Some(x) => account_again(&st, &a, x).await,
            None => Err(auth_failure(&e, &cx_of(&info, &sess))),
        },
    }
}

async fn account_totp(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<StepUpBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    let a2 = a.clone();
    let pw = f.password;
    let r = blocking(move || auth.start_reenrollment(&ctx, &a2, &pw, &f.totp)).await?;
    match r {
        Ok(issued) => Ok(issued_redirect(&issued, None)),
        Err(e) => match stepup_refusal(&e, AccountForm::Totp, ("tp", "tp", "tp")) {
            Some(x) => account_again(&st, &a, x).await,
            None => Err(auth_failure(&e, &cx_of(&info, &sess))),
        },
    }
}

async fn account_revoke(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let auth = st.auth.clone();
    let ctx = info.ctx.clone();
    blocking(move || auth.revoke_other_sessions(&ctx, &a))
        .await?
        .map_err(|e| auth_failure(&e, &cx_of(&info, &sess)))?;
    Ok(redirect(true, "/account"))
}

// ---- audit and runners -------------------------------------------------------

#[derive(Deserialize, Default)]
struct AuditQuery {
    actor: Option<String>,
    action: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

const AUDIT_SHOWN: usize = 200;
const AUDIT_SCAN: u32 = 2000;

async fn audit_get(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<AuditQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let reader = st.audit_reader.clone();
    let entries = blocking(move || reader.recent(AUDIT_SCAN))
        .await?
        .map_err(|e| {
            tracing::warn!(error = %e, "could not read the audit log");
            internal(&cx_of(&info, &sess))
        })?;
    let actor = q.actor.unwrap_or_default();
    let action = q.action.unwrap_or_default();
    let from = q.from.unwrap_or_default();
    let to = q.to.unwrap_or_default();
    let from_t = parse_date(&from);
    let to_t = parse_date(&to).map(|t| t + 86_400);
    let rows: Vec<AuditRow> = entries
        .iter()
        .filter(|e| actor.is_empty() || e.actor.contains(actor.trim()))
        .filter(|e| action.is_empty() || e.action.contains(action.trim()))
        .filter(|e| from_t.is_none_or(|t| e.at >= t))
        .filter(|e| to_t.is_none_or(|t| e.at < t))
        .take(AUDIT_SHOWN)
        .map(|e| AuditRow {
            time: fmt_ts(e.at),
            actor: e.actor.clone(),
            action: e.action.clone(),
            detail: e.detail.clone(),
            outcome: e.outcome.as_str(),
        })
        .collect();
    let shown = rows.len();
    Ok(page(
        StatusCode::OK,
        app_chrome(&a, "Audit log", "audit"),
        &Audit {
            actor,
            action,
            from,
            to,
            rows,
            shown,
        },
    ))
}

#[derive(Deserialize, Default)]
struct RunnersQuery {
    /// `revoked`, with `name`: set by the redirect after a revoke.
    done: Option<String>,
    name: Option<String>,
}

fn runner_error(e: RunnerStoreError, cx: &ErrCtx) -> Response {
    match e {
        RunnerStoreError::Sealed => sealed_page(StoreStatus::Sealed),
        _ => internal(&ErrCtx {
            htmx: cx.htmx,
            authed: cx.authed.clone(),
            in_shell: cx.in_shell,
        }),
    }
}

async fn list_runners(st: &AppState, cx: &ErrCtx) -> Result<Vec<RunnerRow>, Response> {
    let runners = st.runners.clone();
    blocking(move || runners.list())
        .await?
        .map_err(|e| runner_error(e, cx))
}

async fn runners_get(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<RunnersQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let list = list_runners(&st, &cx).await?;
    let can_write = allows(a.user.role, Permission::RunnersWrite);
    let rows = list
        .iter()
        .map(|r| RunnerView {
            name: r.name.clone(),
            kind: r.kind.label(),
            serial: r.serial.as_deref().map(short_serial),
            expires: r.certificate_not_after.map(fmt_ts),
            scope: runner_scopes(&r.scopes),
            last_seen: r.last_seen_at.map(fmt_ts),
            status: r.status.label(),
            unverified: !r.verified,
            token_href: format!("/runners/tokens/new?name={}", r.name),
            revoke_href: (r.status != RunnerStatus::Revoked)
                .then(|| format!("/runners/revoke?name={}", r.name)),
        })
        .collect();
    Ok(page(
        StatusCode::OK,
        app_chrome(&a, "Runners", "runners"),
        &Runners {
            done: runner_confirmation(&q),
            can_write,
            rows,
        },
    ))
}

/// The panel after a revoke. The name is checked, never shown raw.
fn runner_confirmation(q: &RunnersQuery) -> Option<Confirmation> {
    if q.done.as_deref()? != "revoked" {
        return None;
    }
    let name = IdentityName::new(q.name.as_deref()?).ok()?;
    Some(Confirmation {
        title: format!("{name} revoked"),
        body: "Its certificates stopped working. It can enroll again with a new token; its rules are kept.",
        link: None,
    })
}

fn kind_opts(selected: &str) -> Vec<ScopeOpt> {
    [("runner", "Runner"), ("personal", "Personal")]
        .into_iter()
        .map(|(value, label)| ScopeOpt {
            value,
            label,
            selected: value == selected,
        })
        .collect()
}

fn ttl_opts(selected: u32) -> Vec<ScopeOpt> {
    const VALUES: [&str; 4] = ["900", "1800", "3600", "86400"];
    TTL_CHOICES
        .iter()
        .zip(VALUES)
        .map(|((secs, label), value)| ScopeOpt {
            value,
            label,
            selected: *secs == selected,
        })
        .collect()
}

fn name_opts(list: &[RunnerRow], selected: &str) -> Vec<NameOpt> {
    list.iter()
        .map(|r| NameOpt {
            value: r.name.clone(),
            label: match r.status {
                RunnerStatus::Active => r.name.clone(),
                other => format!("{} ({})", r.name, other.label()),
            },
            selected: r.name == selected,
        })
        .collect()
}

#[derive(Deserialize, Default)]
struct TokenNewQuery {
    name: Option<String>,
}

async fn token_new_get(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<TokenNewQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let list = list_runners(&st, &cx).await?;
    let wanted = q.name.unwrap_or_default();
    let preselected = list.iter().any(|r| r.name == wanted);
    Ok(page(
        StatusCode::OK,
        app_chrome(&a, "New enrollment token", "runners"),
        &RunnerTokenForm {
            errors: Errors::default(),
            for_new: list.is_empty(),
            names: name_opts(&list, if preselected { &wanted } else { "" }),
            new_name: String::new(),
            kinds: kind_opts("runner"),
            ttls: ttl_opts(900),
        },
    ))
}

#[derive(Deserialize)]
struct TokenBody {
    #[serde(default, rename = "for")]
    target: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    new_name: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    ttl: String,
}

#[allow(clippy::too_many_lines)]
async fn token_create_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<TokenBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let list = list_runners(&st, &cx).await?;
    let for_new = f.target == "new";
    let ttl_secs = f.ttl.parse::<u32>().ok();
    let again = |field: &'static str, message: &str| {
        fragment(
            StatusCode::OK,
            &RunnerTokenForm {
                errors: Errors::one(field, message),
                for_new,
                names: name_opts(&list, &f.name),
                new_name: f.new_name.clone(),
                kinds: kind_opts(&f.kind),
                ttls: ttl_opts(ttl_secs.unwrap_or(900)),
            },
        )
    };
    let who = match f.target.as_str() {
        "existing" => match IdentityName::new(&f.name) {
            Ok(n) if list.iter().any(|r| r.name == n.as_str()) => TokenFor::Existing(n),
            _ => return Ok(again("n1", "Choose an identity from the list.")),
        },
        "new" => {
            let Ok(name) = IdentityName::new(f.new_name.trim()) else {
                return Ok(again(
                    "n2",
                    "That name is not valid. Use 1 to 64 characters: letters, digits, \".\", \"_\" and \"-\".",
                ));
            };
            let kind = match f.kind.as_str() {
                "runner" => RunnerKind::Runner,
                "personal" => RunnerKind::Personal,
                _ => return Ok(again("k", "Choose runner or personal.")),
            };
            if list.iter().any(|r| r.name == name.as_str()) {
                return Ok(again(
                    "n2",
                    "An identity with this name already exists. Choose another name, or pick it as an existing identity.",
                ));
            }
            TokenFor::New(name, kind)
        }
        _ => return Ok(again("fe", "Choose an existing identity or a new one.")),
    };
    let Some((ttl, valid_for)) = ttl_secs.and_then(|t| TTL_CHOICES.iter().find(|(s, _)| *s == t))
    else {
        return Ok(again("t", "Choose how long the token is valid."));
    };
    let (ttl, valid_for) = (*ttl, *valid_for);
    let runners = st.runners.clone();
    let who2 = who.clone();
    let issued = match blocking(move || runners.issue_token(&who2, ttl)).await? {
        Ok(i) => i,
        Err(RunnerStoreError::NotFound) => {
            return Ok(again(
                "n1",
                "That identity no longer exists. Choose another.",
            ));
        }
        Err(RunnerStoreError::Exists) => {
            return Ok(again(
                "n2",
                "An identity with this name already exists. Choose another name, or pick it as an existing identity.",
            ));
        }
        Err(RunnerStoreError::NoCa) => {
            return Ok(error_response(
                StatusCode::CONFLICT,
                &cx,
                "No certificate authority yet",
                Notice::with_cmd(
                    "The server cannot make enrollment tokens before it has a certificate authority. Run",
                    "serafd ca init",
                    " on the host, then try again.",
                ),
                Some(Link {
                    href: "/runners".to_owned(),
                    label: "Back to Runners",
                }),
            ));
        }
        Err(RunnerStoreError::BadTtl) => {
            return Ok(again("t", "Choose how long the token is valid."));
        }
        Err(e @ (RunnerStoreError::NewIdentityRemoved | RunnerStoreError::NewIdentityLeft)) => {
            // A rollback, or an identity this request made that could not be removed: both
            // are failures of the create, by the user who asked. Never the token.
            if let TokenFor::New(name, kind) = &who {
                let action = if e == RunnerStoreError::NewIdentityRemoved {
                    action::RUNNER_CREATE_ROLLBACK
                } else {
                    action::RUNNER_CREATE
                };
                audit_ui_as(
                    &st,
                    &info,
                    &a,
                    action,
                    AuditOutcome::Error,
                    Detail::new()
                        .kv("identity", name.as_str())
                        .kv("kind", kind.label()),
                )
                .await;
            }
            return Err(runner_error(RunnerStoreError::Unavailable, &cx));
        }
        Err(e) => return Err(runner_error(e, &cx)),
    };
    // The store's own entries say `container`; these say who asked. The token is never in them.
    if issued.created
        && let TokenFor::New(_, kind) = &who
    {
        audit_ui(
            &st,
            &info,
            &a,
            action::RUNNER_CREATE,
            Detail::new()
                .kv("identity", &issued.name)
                .kv("kind", kind.label()),
        )
        .await;
    }
    audit_ui(
        &st,
        &info,
        &a,
        action::RUNNER_TOKEN,
        Detail::new()
            .kv("identity", &issued.name)
            .kv("token", &issued.token_id)
            .num("ttl", u64::from(ttl)),
    )
    .await;
    let mut r = fragment(
        StatusCode::OK,
        &RunnerTokenShown {
            name: issued.name.clone(),
            token: issued.token,
            expires: fmt_ts(issued.expires_at),
            valid_for,
            server: if issued.server_name.is_empty() {
                "<server>".to_owned()
            } else {
                issued.server_name.clone()
            },
            pin: issued.pin.clone(),
        },
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

async fn audit_ui(st: &AppState, info: &ReqInfo, a: &Authed, action: &'static str, detail: Detail) {
    audit_ui_as(st, info, a, action, AuditOutcome::Success, detail).await;
}

async fn audit_ui_as(
    st: &AppState,
    info: &ReqInfo,
    a: &Authed,
    action: &'static str,
    outcome: AuditOutcome,
    detail: Detail,
) {
    let rec = AuditRecord {
        at: st.clock.now(),
        actor: AuditActor::User(a.user.username.clone()),
        action,
        outcome,
        detail: detail
            .peer(info.ctx.peer_uid)
            .session(&a.session.id)
            .build(),
    };
    let sink = st.audit.clone();
    let _ = blocking(move || sink.record(&rec)).await;
}

#[derive(Deserialize, Default)]
struct RevokeQuery {
    name: Option<String>,
}

async fn revoke_get(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<RevokeQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let list = list_runners(&st, &cx).await?;
    let name = q.name.unwrap_or_default();
    // Only an identity that can be revoked gets the page.
    match list
        .iter()
        .find(|r| r.name == name && r.status != RunnerStatus::Revoked)
    {
        Some(r) => Ok(page(
            StatusCode::OK,
            app_chrome(&a, "Revoke runner", "runners"),
            &RunnerRevokeConfirm {
                name: r.name.clone(),
            },
        )),
        None => Ok(redirect(info.htmx, "/runners")),
    }
}

#[derive(Deserialize)]
struct RevokeBody {
    #[serde(default)]
    name: String,
}

async fn revoke_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<RevokeBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let Ok(name) = IdentityName::new(&f.name) else {
        return Ok(redirect(true, "/runners"));
    };
    let runners = st.runners.clone();
    let n2 = name.clone();
    match blocking(move || runners.revoke(&n2)).await? {
        Ok(()) => {}
        Err(RunnerStoreError::NotFound) => return Ok(redirect(true, "/runners")),
        Err(e) => return Err(runner_error(e, &cx)),
    }
    audit_ui(
        &st,
        &info,
        &a,
        action::RUNNER_REVOKE,
        Detail::new().kv("identity", name.as_str()),
    )
    .await;
    Ok(redirect(
        true,
        &format!("/runners?done=revoked&name={name}"),
    ))
}

/// `Global`, `repo`, `repo / env`, joined by commas; `No rules` for none.
fn runner_scopes(scopes: &[RunnerScope]) -> String {
    if scopes.is_empty() {
        return "No rules".to_owned();
    }
    scopes
        .iter()
        .map(RunnerScope::label)
        .collect::<Vec<_>>()
        .join(", ")
}
