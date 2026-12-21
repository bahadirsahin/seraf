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
use seraf_core::{
    EnvironmentName, IdentityName, Note, NoteError, RepositorySlug, ValueFormat, VariableName,
    Warning, Warnings,
};
use serde::{Deserialize, Deserializer};
use std::fmt::Write as _;
use zeroize::Zeroizing;

use crate::assets;
use crate::cookie;
use crate::guard::{ReqInfo, Sess, stage_path};
use crate::runners::{
    RunnerKind, RunnerRow, RunnerScope, RunnerStatus, RunnerStoreError, TTL_CHOICES, TokenFor,
    short_serial,
};
use crate::settings::{DeliveryRow, SettingsError, SettingsView, TestResult, UrlProblem};
use crate::state::AppState;
use crate::time::{expires_in, fmt_minute, fmt_ts, parse_date, parse_time};
use crate::valuefield::{self, FormatState, ValueInput, ValuePlan};
use crate::vars::{
    ExpiryChoice, LifecycleEdit, LifecycleView, NoteEdit, NoteState, NoticeDelivery, NoticeOutcome,
    NoticeView, REMINDER_DAYS, SaveWhen, SecuredChoice, SeenLifetime, SeenVariable, StoreStatus,
    TargetRef, ValueEdit, VarStoreError, VariableNote, VariableRow, WithheldNow,
};
use crate::views::{
    Account, AccountCodes, Audit, AuditRow, Badge, Base, Chrome, Confirmation, DeleteConfirm,
    DeliveryView, DisableConfirm, ErrorPage, Errors, ExpiryNotice, FailedBanner, FieldError, Flash,
    HistoryRow, LastDelivery, Link, Login, LoginRecovery, NameOpt, NoteField, Notice, Opened, Opt,
    ReminderLine, ReminderOpt, RunnerRevokeConfirm, RunnerTokenForm, RunnerTokenShown, RunnerView,
    Runners, ScopeOpt, Sealed, SeenFields, SettingsPage, SetupCodes, SetupPassword, SetupTotp,
    Stamp, StateLink, Tab, UserBar, VarRow, VariableDetail, VariableEdit, Variables, WasFields,
    WebhookSecretShown,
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
            settings: allows(a.user.role, Permission::Settings),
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
        Permission::Settings => "Only admins can see and change settings. Ask an admin.".to_owned(),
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
        .route("/variables/view", get(variable_view_get))
        .route("/variables/set", post(variable_set))
        .route("/variables/enable", post(variable_enable_post))
        .route("/variables/disable", get(disable_get).post(disable_post))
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
        .route("/settings", get(settings_get))
        .route("/settings/webhook", post(settings_save))
        .route("/settings/webhook/rotate", post(settings_rotate))
        .route("/settings/webhook/test", post(settings_test))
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
    "/variables/view",
    "/variables/set",
    "/variables/enable",
    "/variables/disable",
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
    "/settings",
    "/settings/webhook",
    "/settings/webhook/rotate",
    "/settings/webhook/test",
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
                    body: "Next, save the new recovery codes below.".to_owned(),
                    link: None,
                    warnings: Vec::new(),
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

/// A variable's target and name, as a query string.
fn variable_qs(t: &TargetRef, name: &VariableName) -> String {
    format!("{}&name={}", target_qs(t), name.as_str())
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

#[allow(clippy::needless_pass_by_value)] // callers hand over the error they just got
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

/// "Expiring soon" means enabled, not expired, and expiring within this many seconds.
const SOON_SECS: i64 = 30 * 86_400;

/// The curly quotes of the approved copy.
const NOT_FOUND: &str = "\u{201c}not found\u{201d}";

#[derive(Clone, Copy, PartialEq, Eq)]
enum VState {
    Disabled,
    Expired,
    Expiring,
    Plain,
    /// The access data failed its check: nothing is known.
    Unknown,
}

fn vstate(l: &LifecycleView, now: i64) -> VState {
    if !l.known {
        return VState::Unknown;
    }
    if !l.enabled {
        return VState::Disabled;
    }
    match l.expires_at {
        Some(at) if now >= at => VState::Expired,
        Some(at) if at - now <= SOON_SECS => VState::Expiring,
        _ => VState::Plain,
    }
}

/// Disabled, then Expired, then "Expires in N", then nothing (Enabled).
fn badge_of(l: &LifecycleView, now: i64) -> Option<Badge> {
    if !l.known {
        return Some(Badge {
            label: "Unknown".to_owned(),
            class: "",
        });
    }
    if !l.enabled {
        return Some(Badge {
            label: "Disabled".to_owned(),
            class: "off",
        });
    }
    let at = l.expires_at?;
    if now >= at {
        return Some(Badge {
            label: "Expired".to_owned(),
            class: "expired",
        });
    }
    Some(Badge {
        label: format!("Expires in {}", expires_in(at - now)),
        class: if at - now <= SOON_SECS { "soon" } else { "" },
    })
}

/// What a runner gets, in words, for the confirmation after a change.
fn withheld_note(name: &str, w: WithheldNow) -> String {
    match w {
        WithheldNow::Expired(at) => format!(
            "{name} is enabled, but it expired on {} UTC, so runners still get {NOT_FOUND}. Set a new expiry to serve it again.",
            fmt_minute(at)
        ),
        WithheldNow::Disabled => {
            format!("{name} is disabled, so runners get {NOT_FOUND}. Enable it to serve it again.")
        }
        WithheldNow::Unknown => format!(
            "{name} is saved, but its state cannot be told while the access data fails its integrity check. Runners are refused until it is checked."
        ),
    }
}

/// The notice shown while the access data fails its integrity check. The next step is the
/// one the write refusals give: `serafd access verify` first (operations guide, section 12).
fn access_banner() -> Notice {
    Notice::with_cmd(
        "The access data failed its integrity check, so the state of each variable cannot be shown and runners are refused until it is checked. Run",
        "serafd access verify",
        " in the container, then serafd access accept or serafd access reset.",
    )
}

#[derive(Deserialize, Default)]
struct VarsQuery {
    scope: Option<String>,
    repo: Option<String>,
    env: Option<String>,
    q: Option<String>,
    /// `all`, `expiring`, `expired` or `disabled`.
    state: Option<String>,
    /// `saved`, `deleted`, `enabled` or `disabled`, with `name`: set by the redirect after a
    /// change.
    done: Option<String>,
    name: Option<String>,
    /// The codes of the warnings about what was saved, separated by commas (`done=saved`).
    warn: Option<String>,
    /// `note` for a save that changed the note and wrote no new version of the value: the
    /// confirmation then says nothing about what runners get.
    kind: Option<String>,
}

/// The confirmation panel after a change. The name is checked, never shown raw. `withheld`
/// is what the store says about the variable now.
fn var_confirmation(
    q: &VarsQuery,
    add_href: &str,
    withheld: Option<WithheldNow>,
) -> Option<Confirmation> {
    let warnings = if q.done.as_deref() == Some("saved") {
        warning_texts(q.warn.as_deref())
    } else {
        Vec::new()
    };
    let name = VariableName::new(q.name.as_deref()?).ok()?;
    let n = name.as_str();
    let (verb, body, label) = match q.done.as_deref()? {
        "saved" => (
            "saved",
            withheld.map_or_else(
                || {
                    // Only the note changed: runners get nothing new.
                    if q.kind.as_deref() == Some("note") {
                        String::new()
                    } else {
                        "Runners get it on their next request.".to_owned()
                    }
                },
                |w| withheld_note(n, w),
            ),
            Some("Add another variable"),
        ),
        "enabled" => (
            "enabled",
            withheld.map_or_else(
                || "Runners get it on their next request.".to_owned(),
                |w| withheld_note(n, w),
            ),
            None,
        ),
        "disabled" => (
            "disabled",
            format!("Runners get {NOT_FOUND} for it now."),
            None,
        ),
        "deleted" => (
            "deleted",
            "Runners can no longer read it.".to_owned(),
            Some("Add a variable"),
        ),
        _ => return None,
    };
    Some(Confirmation {
        title: format!("Variable {n} {verb}"),
        body,
        link: label.map(|label| Link {
            href: add_href.to_owned(),
            label,
        }),
        warnings,
    })
}

/// The texts of the warning codes of `?warn=`: only the known codes, each once, in the order
/// of `Warning::ALL`. Anything else is ignored, so nothing in a URL becomes text on the page.
fn warning_texts(codes: Option<&str>) -> Vec<&'static str> {
    let given: Vec<&str> = codes.unwrap_or("").split(',').collect();
    Warning::ALL
        .into_iter()
        .filter(|w| given.contains(&w.code()))
        .map(Warning::text)
        .collect()
}

/// The refusal text for an access-integrity failure.
fn access_message(name: &str) -> String {
    format!(
        "Cannot change {name}: the access data failed its integrity check. Run `serafd access verify`, then `serafd access accept` or `serafd access reset`."
    )
}

/// A time as its UTC day with the minute in the tooltip.
fn stamp(secs: i64) -> Stamp {
    let m = fmt_minute(secs);
    Stamp {
        datetime: format!("{}T{}Z", &m[..10], &m[11..]),
        title: format!("{m} UTC"),
        day: m[..10].to_owned(),
    }
}

fn var_row(t: &TargetRef, r: &VariableRow, now: i64) -> VarRow {
    let qs = target_qs(t);
    let (repo, env) = target_parts(t);
    let state = vstate(&r.lifecycle, now);
    VarRow {
        name: r.name.to_string(),
        value: valuefield::list_value(r),
        damaged: r.damaged,
        format_tag: valuefield::format_tag(r),
        secured: r.secured,
        created: stamp(r.created_at),
        updated: stamp(r.updated_at),
        scope_label: scope_label(t),
        scope: scope_name(t),
        repo,
        env,
        badge: badge_of(&r.lifecycle, now),
        expires: r.lifecycle.expires_at.map(fmt_minute),
        view_href: format!("/variables/view?{qs}&name={}", r.name),
        edit_href: format!("/variables/edit?{qs}&name={}", r.name),
        delete_href: format!("/variables/delete?{qs}&name={}", r.name),
        disable_href: format!("/variables/disable?{qs}&name={}", r.name),
        can_disable: matches!(state, VState::Expiring | VState::Plain),
        can_enable: state == VState::Disabled,
    }
}

fn state_key(s: Option<&str>) -> &'static str {
    match s {
        Some("expiring") => "expiring",
        Some("expired") => "expired",
        Some("disabled") => "disabled",
        _ => "all",
    }
}

fn count_word(n: usize) -> String {
    format!("{n} variable{}", if n == 1 { "" } else { "s" })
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
    // Whether lifecycles can be trusted is worked out here, once, not taken from the URL.
    let vars = st.vars.clone();
    let access_failed = !blocking(move || vars.access_verified()).await?;
    // While it fails there are no states to filter by.
    let state = if access_failed {
        "all"
    } else {
        state_key(q.state.as_deref())
    };
    let needle = q.q.clone().unwrap_or_default();
    let n = needle.to_ascii_lowercase();
    let matches_search =
        |name: &VariableName| n.is_empty() || name.as_str().to_ascii_lowercase().contains(&n);
    let now = st.clock.now();

    // The counts and the filters look at every variable, not just this tab's.
    let vars = st.vars.clone();
    let overview = blocking(move || vars.overview())
        .await?
        .map_err(|e| store_error(e, &cx))?;
    let count = |s: VState| {
        overview
            .iter()
            .filter(|o| vstate(&o.lifecycle, now) == s)
            .count()
    };
    let (expiring, expired, disabled) = (
        count(VState::Expiring),
        count(VState::Expired),
        count(VState::Disabled),
    );

    let mut rows = Vec::new();
    // What the store says about the variable just changed, for the confirmation.
    let mut changed: Option<WithheldNow> = None;
    let confirm_name = q
        .name
        .as_deref()
        .and_then(|n| VariableName::new(n).ok())
        .filter(|_| matches!(q.done.as_deref(), Some("saved" | "enabled")));
    if state == "all" {
        if let Some(t) = &target {
            let vars = st.vars.clone();
            let t2 = t.clone();
            let list = blocking(move || vars.list(&t2))
                .await?
                .map_err(|e| store_error(e, &cx))?;
            if let Some(name) = &confirm_name {
                changed = list
                    .iter()
                    .find(|r| r.name == *name)
                    .and_then(|r| r.lifecycle.withheld(now));
            }
            rows = list
                .iter()
                .filter(|r| matches_search(&r.name))
                .map(|r| var_row(t, r, now))
                .collect();
        }
    } else {
        let want = match state {
            "expiring" => VState::Expiring,
            "expired" => VState::Expired,
            _ => VState::Disabled,
        };
        let mut wanted: Vec<(TargetRef, Vec<VariableName>)> = Vec::new();
        for o in &overview {
            if vstate(&o.lifecycle, now) != want || !matches_search(&o.name) {
                continue;
            }
            match wanted.iter_mut().find(|(t, _)| *t == o.target) {
                Some((_, names)) => names.push(o.name.clone()),
                None => wanted.push((o.target.clone(), vec![o.name.clone()])),
            }
        }
        let vars = st.vars.clone();
        let listed = blocking(move || {
            let mut out = Vec::new();
            for (t, names) in wanted {
                for r in vars.list(&t)? {
                    if names.contains(&r.name) {
                        out.push((t.clone(), r));
                    }
                }
            }
            Ok::<_, VarStoreError>(out)
        })
        .await?
        .map_err(|e| store_error(e, &cx))?;
        rows = listed.iter().map(|(t, r)| var_row(t, r, now)).collect();
        if let (Some(name), Some(t)) = (&confirm_name, &target) {
            let vars = st.vars.clone();
            let (t2, name2) = (t.clone(), name.clone());
            let list = blocking(move || vars.list(&t2))
                .await?
                .map_err(|e| store_error(e, &cx))?;
            changed = list
                .iter()
                .find(|r| r.name == name2)
                .and_then(|r| r.lifecycle.withheld(now));
        }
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
    let mut base = format!("/variables?scope={shown_scope}");
    if want_repo && let Some(r) = &repo_safe {
        base.push_str("&repo=");
        base.push_str(r.as_str());
    }
    if want_env && let Some(e) = &env_safe {
        base.push_str("&env=");
        base.push_str(e.as_str());
    }
    let state_href = |s: &str| {
        if s == "all" {
            base.clone()
        } else {
            format!("{base}&state={s}")
        }
    };
    let mut states = vec![StateLink {
        label: "All",
        count: Some(overview.len()),
        href: state_href("all"),
        current: state == "all",
    }];
    if !access_failed {
        for (label, key, n) in [
            ("Expiring soon", "expiring", expiring),
            ("Expired", "expired", expired),
            ("Disabled", "disabled", disabled),
        ] {
            states.push(StateLink {
                label,
                count: Some(n),
                href: state_href(key),
                current: state == key,
            });
        }
    }
    let expiry_notice = match state {
        _ if access_failed => None,
        "all" if expiring > 0 => Some(ExpiryNotice {
            lead: format!(
                "{} {} within 30 days.",
                count_word(expiring),
                if expiring == 1 { "expires" } else { "expire" }
            ),
            link_href: state_href("expiring"),
            link_label: "Show them",
            class: "warn",
        }),
        "expiring" => Some(ExpiryNotice {
            lead: format!(
                "Showing the {} that {} within 30 days.",
                count_word(expiring),
                if expiring == 1 { "expires" } else { "expire" }
            ),
            link_href: state_href("all"),
            link_label: "Show all",
            class: "",
        }),
        _ => None,
    };
    let add_href = target.as_ref().map_or_else(
        || "/variables/edit".to_owned(),
        |t| format!("/variables/edit?{}", target_qs(t)),
    );
    let view = Variables {
        notice: access_failed.then(access_banner),
        access_failed,
        expiry_notice,
        done: var_confirmation(&q, &add_href, changed),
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
        state,
        states,
        caption: match state {
            "expiring" => "Variables, expiring soon",
            "expired" => "Variables, expired",
            "disabled" => "Variables, disabled",
            _ => "Variables",
        },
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

/// `Global`, `payments` or `payments / prod`.
fn place_text(t: &TargetRef) -> String {
    match t {
        TargetRef::Global => "Global".to_owned(),
        TargetRef::Repository(r) => r.to_string(),
        TargetRef::Environment(r, e) => format!("{r} / {e}"),
    }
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

/// The lifetime part of the edit form as it is shown: the stored state, or what was just
/// submitted.
#[derive(Clone)]
struct LifeForm {
    /// What the form was loaded with, when it was loaded from a stored variable.
    was: Option<Was>,
    enabled: bool,
    /// `none`, `30`, `90`, `365` or `custom`.
    expiry: &'static str,
    date: String,
    time: String,
    remind: Vec<u32>,
}

/// The stored lifetime a form was loaded with.
#[derive(Clone, PartialEq, Eq)]
struct Was {
    enabled: bool,
    expiry: Option<i64>,
    reminders: Vec<u32>,
}

impl Was {
    /// The three hidden fields, as [`was_fields`] writes them.
    fn parse(enabled: &str, expiry: &str, reminders: &str) -> Option<Self> {
        let enabled = match enabled {
            "on" => true,
            "off" => false,
            _ => return None,
        };
        let expiry = match expiry {
            "" => None,
            t => Some(t.parse::<i64>().ok()?),
        };
        let reminders = match reminders {
            "" => Vec::new(),
            r => r
                .split(',')
                .map(|d| d.parse::<u32>().ok().filter(|d| REMINDER_DAYS.contains(d)))
                .collect::<Option<Vec<_>>>()?,
        };
        Some(Self {
            enabled,
            expiry,
            reminders,
        })
    }
}

/// Ticked for a variable without an expiry, as the store sets them with a first one.
const DEFAULT_REMINDERS: [u32; 3] = [30, 7, 1];

impl LifeForm {
    fn new_variable() -> Self {
        Self {
            was: None,
            enabled: true,
            expiry: "none",
            date: String::new(),
            time: String::new(),
            remind: DEFAULT_REMINDERS.to_vec(),
        }
    }

    /// A stored expiry is shown as a custom date, which keeps it when saved unchanged.
    fn of(l: &LifecycleView) -> Self {
        let was = Some(Was {
            enabled: l.enabled,
            expiry: l.expires_at,
            reminders: l.reminders.clone(),
        });
        // An unreadable lifetime is shown as the default and locked; nothing is sent back.
        let was = was.filter(|_| l.known);
        // The boxes are shown ticked without an expiry: the same is what they were.
        let was = was.map(|w| Was {
            reminders: if w.expiry.is_none() {
                DEFAULT_REMINDERS.to_vec()
            } else {
                w.reminders
            },
            ..w
        });
        match l.expires_at.filter(|_| l.known) {
            Some(at) => {
                let t = fmt_minute(at);
                Self {
                    was,
                    enabled: l.enabled,
                    expiry: "custom",
                    date: t[..10].to_owned(),
                    time: t[11..].to_owned(),
                    remind: l.reminders.clone(),
                }
            }
            None => Self {
                was,
                enabled: l.enabled,
                ..Self::new_variable()
            },
        }
    }
}

fn expiry_kind(s: &str) -> Option<&'static str> {
    match s {
        "none" => Some("none"),
        "30" => Some("30"),
        "90" => Some("90"),
        "365" => Some("365"),
        "custom" => Some("custom"),
        _ => None,
    }
}

/// Whether the Lifetime section starts open: an expiry is set, it holds an error, or it no
/// longer shows what was entered.
fn life_opens(life: &LifeForm, errors: &Errors) -> bool {
    life.expiry != "none"
        || lifetime_told(errors)
        || ["x-none", "xd"].iter().any(|f| errors.message(f).is_some())
}

/// The lifetime in one line. The form's script writes the same when it changes.
fn life_line(life: &LifeForm) -> String {
    let state = if life.enabled { "Enabled" } else { "Disabled" };
    let expiry = match life.expiry {
        "none" => "No expiry".to_owned(),
        "custom" => format!("Expires {} {} UTC", life.date, life.time),
        days => format!("Expires in {days} days"),
    };
    format!("{state} \u{b7} {expiry}")
}

fn reminder_opts(checked: &[u32]) -> Vec<ReminderOpt> {
    [
        (30, "30 days"),
        (14, "14 days"),
        (7, "7 days"),
        (3, "3 days"),
        (1, "1 day"),
    ]
    .into_iter()
    .map(|(days, label)| ReminderOpt {
        days,
        label,
        checked: checked.contains(&days),
    })
    .collect()
}

/// The note of an existing variable as it is stored now. A variable that is gone has none.
async fn note_now(
    st: &AppState,
    cx: &ErrCtx,
    t: &TargetRef,
    name: &str,
) -> Result<Option<VariableNote>, Response> {
    let Ok(name) = VariableName::new(name) else {
        return Ok(None);
    };
    let (vars, t) = (st.vars.clone(), t.clone());
    blocking(move || vars.note(&t, &name))
        .await?
        .map_err(|e| store_error(e, cx))
}

/// The note as it is stored: a leading byte order mark removed, CRLF and CR as LF, and spaces,
/// tabs and line breaks (only these) cut off at both ends. The rules of `Note::new`, but
/// without refusing anything, to count and to compare what was typed.
pub(crate) fn note_normalized(raw: &str) -> String {
    let text = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim_matches(|c| matches!(c, ' ' | '\t' | '\n'))
        .to_owned()
}

/// What a refused note says: the facts, never the text.
fn note_message(e: NoteError) -> String {
    match e {
        NoteError::TooLong { chars } => {
            format!("The note must be 500 characters or shorter. It has {chars}.")
        }
        NoteError::Hidden { ch, line } => format!(
            "The note contains a hidden character ({}, line {line}). Type that line again and save.",
            NoteError::code_point(ch)
        ),
    }
}

/// The note part of the edit form. `typed` is what a refused form held, and `was` the revision
/// it was opened at: if the note was changed since, the field shows the stored note and the
/// typed one below it; else a typed note stays in the field.
fn note_field(typed: Option<&str>, was: Option<u32>, stored: Option<&VariableNote>) -> NoteField {
    let text = stored.and_then(|n| match &n.state {
        NoteState::Text(t) => Some(t.as_str()),
        _ => None,
    });
    let damaged = stored.is_some_and(|n| n.state == NoteState::Damaged);
    let now = stored.map(|n| n.revision);
    let (shown, below) = match typed {
        None => (text.unwrap_or("").to_owned(), None),
        Some(t) if stored.is_some() && was != now => {
            let typed = note_normalized(t);
            let different = !typed.is_empty() && Some(typed.as_str()) != text;
            (text.unwrap_or("").to_owned(), different.then_some(typed))
        }
        Some(t) => (t.to_owned(), None),
    };
    NoteField {
        count: note_normalized(&shown).chars().count(),
        text: shown,
        damaged,
        typed: below,
        was: now,
    }
}

/// What the edit form is shown for.
struct EditShown<'a> {
    errors: Errors,
    /// What Secured shows for a variable that does not exist yet.
    /// What the Secured box showed; `None` for a form that is opened.
    secured_default: Option<bool>,
    /// The lifetime just submitted, or `None` to show the stored one.
    life: Option<LifeForm>,
    /// The format ticked and the stored format the form was loaded with.
    format: FormatState,
    /// What the form was opened at, or `None` for the version stored now.
    opened: Option<Opened>,
    name: Option<&'a str>,
    /// An Add that was refused: shown as that, also if there is a variable of this name.
    adding: bool,
    /// The note as it was typed, for a form shown again after a refusal; `None` for a form
    /// that is opened.
    note: Option<&'a str>,
    /// The revision of the note the refused form was opened at.
    note_was: Option<u32>,
}

/// What the form was loaded with, as its hidden fields.
fn was_fields(w: &Was) -> WasFields {
    let days: Vec<String> = w.reminders.iter().map(ToString::to_string).collect();
    WasFields {
        enabled: if w.enabled { "on" } else { "off" },
        expiry: w.expiry.map_or_else(String::new, |t| t.to_string()),
        reminders: days.join(","),
    }
}

/// Whether the form says that the lifetime was changed since it was opened. It then starts again
/// from the one stored now: with the old one it would be refused for ever.
fn lifetime_told(errors: &Errors) -> bool {
    errors.message("v") == Some(valuefield::LIFETIME_OUTDATED)
}

/// The edit form. A plain variable's value is shown; a secured one never is, and a typed value
/// never comes back.
#[allow(clippy::too_many_lines)] // fills the form once
async fn edit_view(
    st: &AppState,
    cx: &ErrCtx,
    (scope, repo, env): (&str, &str, &str),
    shown: EditShown<'_>,
) -> Result<VariableEdit, Response> {
    let EditShown {
        errors,
        secured_default,
        life,
        format,
        opened,
        name,
        adding,
        note: typed_note,
        note_was,
    } = shown;
    let target = parse_target(scope, repo, env).ok();
    let mut secured = secured_default.unwrap_or(false);
    let mut stored = None;
    let mut was = None;
    let mut row = None;
    if let (Some(t), Some(n), false) = (&target, name, adding)
        && let Ok(n) = VariableName::new(n)
    {
        let vars = st.vars.clone();
        let t2 = t.clone();
        let list = blocking(move || vars.list(&t2))
            .await?
            .map_err(|e| store_error(e, cx))?;
        row = list.into_iter().find(|r| r.name == n);
        if let Some(r) = &row {
            // A tick that a refusal interrupted stays: else the secret is saved plain.
            secured |= r.secured;
            stored = Some(LifeForm::of(&r.lifecycle));
            was = LifeForm::of(&r.lifecycle).was;
        }
    }
    let existing = row.is_some();
    let stored_note = match (&target, name, existing) {
        (Some(t), Some(n), true) => note_now(st, cx, t, n).await?,
        _ => None,
    };
    let note = note_field(typed_note, note_was, stored_note.as_ref());
    secured |= secured_default.is_none() && !existing;
    let vf = valuefield::build(
        name.unwrap_or(""),
        row.as_ref(),
        &format,
        secured,
        errors.message("v"),
        !errors.is_empty(),
    );
    // Kept after a refusal, as `format_was` is: the admin has not been told of a newer version.
    let opened = opened.or_else(|| {
        row.as_ref().zip(target.as_ref()).map(|(r, t)| Opened {
            version: r.version,
            created: r.created_at,
            variable: variable_qs(t, &r.name),
        })
    });
    // The lifetime is locked while the access data fails its check. That is asked of the store
    // once, here, and not taken from the request.
    let vars = st.vars.clone();
    let locked = !blocking(move || vars.access_verified()).await?;
    let life = life.filter(|_| !lifetime_told(&errors));
    // A form shown again after a refusal keeps what it was first loaded with.
    // Not for a variable that is not stored: there is nothing to keep.
    let was = life
        .as_ref()
        .map_or(was, |l| l.was.clone())
        .filter(|_| existing || target.is_none());
    let life = life.or(stored).unwrap_or_else(LifeForm::new_variable);
    let life_open = locked || life_opens(&life, &errors);
    let life_line = life_line(&life);
    let scope_s = match scope {
        "repository" => "repository",
        "environment" => "environment",
        _ => "global",
    };
    let back = target.as_ref().map_or_else(
        || "/variables".to_owned(),
        |t| format!("/variables?{}", target_qs(t)),
    );
    let delete_href = target.as_ref().filter(|_| existing).map(|t| {
        format!(
            "/variables/delete?{}&name={}",
            target_qs(t),
            name.unwrap_or("")
        )
    });
    Ok(VariableEdit {
        errors,
        locked,
        was: was.as_ref().map(was_fields),
        opened,
        existing,
        key: name.unwrap_or("").to_owned(),
        no_value: row
            .as_ref()
            .filter(|r| r.no_intact_version)
            .map(|_| valuefield::NO_INTACT_VERSION),
        note,
        vf,
        secured,
        enabled: life.enabled,
        expiry: life.expiry,
        expiry_date: life.date,
        expiry_time: life.time,
        reminders: reminder_opts(&life.remind),
        life_open,
        life_line,
        scope: scope_s,
        place: target.as_ref().map(place_text).unwrap_or_default(),
        scopes: scope_opts(scope_s),
        repo: repo.to_owned(),
        env: env.to_owned(),
        back_href: back,
        delete_href,
        taken_href: None,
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
        (
            q.scope.as_deref().unwrap_or("global"),
            q.repo.as_deref().unwrap_or(""),
            q.env.as_deref().unwrap_or(""),
        ),
        EditShown {
            errors: Errors::default(),
            // A new variable is secured unless the admin unticks it, in every format.
            secured_default: None,
            life: None,
            format: FormatState {
                chosen: None,
                was: None,
            },
            opened: None,
            name: q.name.as_deref(),
            adding: false,
            note: None,
            note_was: None,
        },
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
    /// `text`, `multiline` or `file`; absent: the stored format, or Text for a new variable.
    format: Option<String>,
    /// The stored format the form was loaded with.
    format_was: Option<String>,
    /// What the form was opened at: see [`Opened`].
    version_was: Option<String>,
    created_was: Option<String>,
    variable_was: Option<String>,
    /// The note as typed (a browser sends CRLF); absent when the request has no note section.
    note: Option<String>,
    /// The revision of the note the form was opened at.
    note_was: Option<String>,
    /// A chosen file as standard base64, written by the form's script.
    #[serde(default, deserialize_with = "zs")]
    file_b64: Zeroizing<String>,
    /// The name of the chosen file.
    #[serde(default)]
    file_name: String,
    secured: Option<String>,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    env: String,
    /// Present (`1`) when the form carries the lifetime section: without it a request changes
    /// the value and nothing else.
    #[serde(default)]
    lifecycle: String,
    enabled: Option<String>,
    #[serde(default)]
    expiry: String,
    #[serde(default)]
    expiry_date: String,
    #[serde(default)]
    expiry_time: String,
    /// What the form was loaded with (`on` or `off`; the expiry in Unix seconds or empty; the
    /// reminder days). A save sends only what differs from this, so a stale form cannot undo
    /// a change made since it was loaded.
    enabled_was: Option<String>,
    expiry_was: Option<String>,
    reminders_was: Option<String>,
    remind_30: Option<String>,
    remind_14: Option<String>,
    remind_7: Option<String>,
    remind_3: Option<String>,
    remind_1: Option<String>,
}

impl SetBody {
    /// Whether this is the form of a variable that existed when it was opened, and not an Add.
    fn is_edit(&self) -> bool {
        [
            &self.variable_was,
            &self.version_was,
            &self.created_was,
            &self.note_was,
            &self.format_was,
            &self.enabled_was,
            &self.expiry_was,
            &self.reminders_was,
        ]
        .iter()
        .any(|w| w.is_some())
    }

    /// Whether this is an edit sent for another key or scope, or without saying which variable
    /// it was opened for (an older form). Either would write a second variable.
    fn renames(&self) -> bool {
        self.is_edit()
            && match (
                VariableName::new(self.key.clone()),
                parse_target(&self.scope, &self.repo, &self.env),
            ) {
                (Ok(n), Ok(t)) => self.variable_was.as_deref() != Some(&variable_qs(&t, &n)),
                _ => true,
            }
    }

    fn opened(&self) -> Option<Opened> {
        Some(Opened {
            version: self.version_was.as_deref()?.parse().ok()?,
            created: self.created_was.as_deref()?.parse().ok()?,
            variable: self.variable_was.clone()?,
        })
    }

    /// The revision of the note the form was opened at, if it says so, well formed.
    fn note_opened(&self) -> Option<u32> {
        self.note_was.as_deref()?.parse().ok()
    }

    /// The change of the note that this form asks for, given the note stored now. A form
    /// without a note section leaves it alone; the same text again too.
    fn note_edit(&self, stored: Option<&VariableNote>) -> Result<NoteEdit, NoteError> {
        let Some(raw) = self.note.as_deref() else {
            return Ok(NoteEdit::Keep);
        };
        let has = stored.is_some_and(|n| n.state != NoteState::None);
        Ok(match Note::new(raw)? {
            Some(n) => match stored.map(|s| &s.state) {
                Some(NoteState::Text(t)) if t.as_str() == n.as_str() => NoteEdit::Keep,
                _ => NoteEdit::Set(n),
            },
            None if has => NoteEdit::Clear,
            None => NoteEdit::Keep,
        })
    }

    /// The message for a value or file that came with the form, if one did.
    fn value_again(&self) -> Option<&'static str> {
        if self.format.as_deref() == Some(ValueFormat::File.as_str()) {
            (!self.file_b64.is_empty() || !self.file_name.is_empty())
                .then_some(valuefield::FILE_AGAIN)
        } else {
            (!self.value.is_empty()).then_some(valuefield::VALUE_AGAIN)
        }
    }

    fn ticked(&self) -> Vec<u32> {
        [
            (30, &self.remind_30),
            (14, &self.remind_14),
            (7, &self.remind_7),
            (3, &self.remind_3),
            (1, &self.remind_1),
        ]
        .into_iter()
        .filter(|(_, v)| v.is_some())
        .map(|(d, _)| d)
        .collect()
    }

    /// What the form was loaded with, if it says so (all three fields, well formed).
    fn was(&self) -> Option<Was> {
        Was::parse(
            self.enabled_was.as_deref()?,
            self.expiry_was.as_deref()?,
            self.reminders_was.as_deref()?,
        )
    }

    /// Whether this edit was made for another lifetime than `l`, the one stored now, or does
    /// not say for which. Not asked while the stored one is not known: no change to it is
    /// written then.
    fn lifetime_outdated(&self, l: &LifecycleView) -> bool {
        self.lifecycle == "1" && l.known && self.was() != LifeForm::of(l).was
    }

    /// The lifetime part as the form shows it again after a refusal.
    fn life_form(&self) -> Option<LifeForm> {
        (self.lifecycle == "1").then(|| LifeForm {
            was: self.was(),
            enabled: self.enabled.is_some(),
            expiry: expiry_kind(&self.expiry).unwrap_or("none"),
            date: self.expiry_date.clone(),
            time: self.expiry_time.clone(),
            remind: self.ticked(),
        })
    }
}

/// The lifecycle change a form asks for. `stored` is what the variable has now (`None` for a
/// new variable).
///
/// Only what the user changed is sent: a part that equals what the form was loaded with is
/// left alone, so a form that went stale (the variable was disabled, or given an expiry, in
/// the meantime) does not undo that. A form without its loaded state sends every part.
/// So does one sent for a variable that is not stored: there is nothing to keep.
/// Reminders follow the boxes as ticked.
fn lifecycle_edit(
    f: &SetBody,
    stored: Option<&LifecycleView>,
) -> Result<LifecycleEdit, (&'static str, String)> {
    let Some(kind) = expiry_kind(&f.expiry) else {
        return Err((
            "x-none",
            "Choose an expiry: No expiry, 30, 90 or 365 days, or a custom date and time."
                .to_owned(),
        ));
    };
    let ticked = f.ticked();
    let was = f.was().filter(|_| stored.is_some());
    let (expiry, reminders) = match kind {
        "none" if was.as_ref().is_some_and(|w| w.expiry.is_none()) => (ExpiryChoice::Keep, None),
        "none" => (ExpiryChoice::Never, None),
        "custom" => {
            let (Some(d), Some(t)) = (parse_date(&f.expiry_date), parse_time(&f.expiry_time))
            else {
                return Err((
                    "xd",
                    "Enter the expiry date and time (UTC), or choose another expiry.".to_owned(),
                ));
            };
            let at = d + t;
            let same_minute = |s: &i64| s.div_euclid(60) == at.div_euclid(60);
            // The expiry is shown to the minute: the same minute as the form was loaded with
            // keeps it as it is, seconds and all.
            match was.as_ref().map(|w| w.expiry) {
                Some(Some(w)) if same_minute(&w) => (ExpiryChoice::Keep, None::<Vec<u32>>),
                Some(_) => (ExpiryChoice::At(at), None),
                None => {
                    // No loaded state: the minute of what is stored now keeps it.
                    let at = stored
                        .and_then(|l| l.expires_at)
                        .filter(same_minute)
                        .unwrap_or(at);
                    (ExpiryChoice::At(at), None)
                }
            }
        }
        days => (
            ExpiryChoice::Days(days.parse().unwrap_or(0)),
            None::<Vec<u32>>,
        ),
    };
    let had_expiry = stored.is_some_and(|l| l.expires_at.is_some());
    let reminders = if kind == "none" {
        reminders
    } else if was.as_ref().is_some_and(|w| w.reminders == ticked)
        && (had_expiry || matches!(expiry, ExpiryChoice::Keep))
    {
        // Unchanged: the store keeps them.
        None
    } else {
        // Also for a first expiry: the store's default would replace what the form shows.
        Some(ticked)
    };
    let enabled = f.enabled.is_some();
    Ok(LifecycleEdit {
        enabled: if was.as_ref().is_some_and(|w| w.enabled == enabled) {
            None
        } else {
            Some(enabled)
        },
        expiry,
        reminders,
        note: NoteEdit::Keep,
    })
}

/// The form shown again after a refusal, with the format ticked as it was and no typed value.
async fn set_again(
    st: AppState,
    cx: ErrCtx,
    f: &SetBody,
    life: Option<LifeForm>,
    errors: Errors,
    outdated: bool,
) -> Result<Response, Response> {
    // An outdated form comes back with the format and version stored now.
    let format = FormatState {
        chosen: valuefield::parse_format(f.format.as_deref())
            .ok()
            .flatten()
            .filter(|_| !outdated),
        was: f
            .format_was
            .as_deref()
            .and_then(|s| s.parse().ok())
            .filter(|_| !outdated),
    };
    let deleted = errors.message("v") == Some(valuefield::DELETED);
    let mut v = edit_view(
        &st,
        &cx,
        (&f.scope, &f.repo, &f.env),
        EditShown {
            errors,
            // Also ticked when an edit turns into an add: that form had no say in it.
            secured_default: Some(f.secured.is_some() || deleted),
            life,
            format,
            opened: f.opened().filter(|_| !outdated),
            name: Some(&f.key),
            // After "was deleted" the form adds: one created since is then not replaced.
            adding: !f.is_edit() || deleted,
            note: f.note.as_deref(),
            note_was: f.note_opened(),
        },
    )
    .await?;
    v.taken_href = match (
        parse_target(&f.scope, &f.repo, &f.env),
        v.errors.message("k"),
    ) {
        (Ok(t), Some(KEY_TAKEN)) => {
            Some(format!("/variables/edit?{}&name={}", target_qs(&t), f.key))
        }
        _ => None,
    };
    Ok(fragment(StatusCode::OK, &v))
}

/// What the store is asked to do for a save, from the plan for the value.
fn value_edit(plan: &ValuePlan) -> ValueEdit<'_> {
    match plan {
        ValuePlan::New {
            value,
            format,
            file_name,
        } => ValueEdit::New {
            value,
            format: *format,
            file_name: file_name.as_ref(),
        },
        ValuePlan::Keep { switch: Some(to) } => ValueEdit::Switch(*to),
        ValuePlan::Keep { switch: None } => ValueEdit::Keep,
    }
}

/// Why a save of the value was refused.
struct SaveRefusal {
    field: &'static str,
    message: String,
    /// The form was opened at an older version.
    outdated: bool,
}

/// The plan for the value, and what a refusal for another reason must say at the value field.
struct SavePlan {
    value: ValuePlan,
    /// The form cannot come back as it was: a new value is never sent back, and a plain value
    /// shown again is the current one, not the one the form was opened with.
    at_value: Option<&'static str>,
    outdated: bool,
}

/// What a save does with the value. A form opened at an older version than the stored one
/// keeps the newer value, and is refused if its admin changed the value or the format. One
/// opened at another lifetime or another note, or that does not say at what it was opened, is
/// always refused. `note_changed` says that the note is not the one the form was opened at.
async fn plan_save(
    st: &AppState,
    cx: &ErrCtx,
    f: &SetBody,
    (target, name): (&TargetRef, &VariableName),
    stored: Option<&VariableRow>,
    note_changed: bool,
) -> Result<Result<SavePlan, SaveRefusal>, Response> {
    let input = ValueInput {
        format: f.format.as_deref(),
        format_was: f.format_was.as_deref(),
        value: &f.value,
        file_b64: &f.file_b64,
        file_name: &f.file_name,
    };
    let refusal = |(field, message)| SaveRefusal {
        field,
        message,
        outdated: false,
    };
    let outdated = |message: &str| SaveRefusal {
        field: "v",
        message: message.to_owned(),
        outdated: true,
    };
    let (row, opened) = match (stored, f.opened()) {
        (None, _) if f.is_edit() => return Ok(Err(outdated(valuefield::DELETED))),
        (Some(r), None) => return Ok(Err(outdated(outdated_text(r)))),
        (Some(r), _) if f.lifetime_outdated(&r.lifecycle) => {
            return Ok(Err(outdated(valuefield::LIFETIME_OUTDATED)));
        }
        // The field of the note says what happened to it, and what to do.
        (Some(_), _) if note_changed => {
            return Ok(Err(SaveRefusal {
                field: "nt",
                message: NOTE_OUTDATED.to_owned(),
                outdated: true,
            }));
        }
        (Some(r), Some(o)) if (o.version, o.created) != (r.version, r.created_at) => (r, o),
        _ => {
            // A plain variable's form carries its value: sent back as shown, it is not a new one.
            return Ok(valuefield::plan(&input, stored)
                .map(|value| SavePlan {
                    at_value: matches!(value, ValuePlan::New { .. })
                        .then(|| f.value_again())
                        .flatten(),
                    value,
                    outdated: false,
                })
                .map_err(refusal));
        }
    };
    let changed = outdated_text(row);
    // Created again, it is another variable: nothing in the form was meant for it.
    if opened.created != row.created_at {
        return Ok(Err(outdated(changed)));
    }
    // Never asked for a secured variable.
    let shown = if row.secured {
        None
    } else {
        let vars = st.vars.clone();
        let (t, n, version) = (target.clone(), name.clone(), opened.version);
        blocking(move || vars.plain_value_at(&t, &n, version))
            .await?
            .map_err(|e| store_error(e, cx))?
    };
    Ok(
        match valuefield::replaces_unseen(&input, row, shown.as_ref()) {
            Ok(false) => Ok(SavePlan {
                value: ValuePlan::Keep { switch: None },
                at_value: (!row.secured).then_some(changed),
                outdated: !row.secured,
            }),
            Ok(true) => Err(outdated(changed)),
            Err(e) => Err(refusal(e)),
        },
    )
}

/// The refusal of a save of a form opened at another note than the stored one.
const NOTE_OUTDATED: &str = "The note of this variable was changed after you opened this form, and nothing was saved. The field now shows the current note. Make your change again, and enter any new value again.";

/// An Add for a name there is already, disabled and expired variables included. The form adds a
/// link to that variable.
const KEY_TAKEN: &str =
    "A variable with this name already exists in this scope. Nothing was saved.";

/// The field and the message for a save of `name` the store refused, or `None` if it failed.
fn store_refusal(e: &VarStoreError, name: &str) -> Option<(&'static str, String)> {
    Some(match e {
        VarStoreError::NotFound => (
            "v",
            "A new variable needs a value. Enter one and save again.".to_owned(),
        ),
        VarStoreError::Exists => ("k", KEY_TAKEN.to_owned()),
        VarStoreError::CannotUnsecure => (
            "s",
            "A secured variable cannot be made plain. Delete it and create it again.".to_owned(),
        ),
        VarStoreError::NoIntactVersion => ("v", valuefield::NO_INTACT_VERSION.to_owned()),
        VarStoreError::VersionDamaged => ("s", valuefield::DAMAGED_SECURED.to_owned()),
        VarStoreError::Value(m) => ("v", m.clone()),
        VarStoreError::Invalid(m) => ("k", (*m).to_owned()),
        VarStoreError::Refused(m) => ("xd", m.clone()),
        VarStoreError::AccessCheck => ("k", access_message(name)),
        _ => return None,
    })
}

/// The variable as it is stored now, if it is.
async fn stored_now(
    st: &AppState,
    cx: &ErrCtx,
    t: &TargetRef,
    name: &str,
) -> Result<Option<VariableRow>, Response> {
    let (vars, t) = (st.vars.clone(), t.clone());
    let rows = blocking(move || vars.list(&t)).await?;
    let rows = rows.map_err(|e| store_error(e, cx))?;
    Ok(rows.into_iter().find(|r| r.name.as_str() == name))
}

fn seen(r: &VariableRow, note_revision: u32) -> SeenVariable {
    SeenVariable {
        version: r.version,
        created_at: r.created_at,
        lifetime: SeenLifetime::of(&r.lifecycle),
        note_revision,
    }
}

fn outdated_text(r: &VariableRow) -> &'static str {
    if r.secured {
        valuefield::OUTDATED_SECURED
    } else {
        valuefield::OUTDATED_PLAIN
    }
}

/// What a save writes.
enum SaveKind {
    /// A variable that must not exist.
    Add,
    /// A new version, and the lifetime, of the variable the handler saw.
    Edit(SeenVariable),
    /// The lifetime and the note, without a new version: the value and the flag are as they
    /// were.
    Details(SeenVariable),
}

fn save(
    vars: &dyn crate::vars::VariableStore,
    who: &crate::runners::UiActor,
    (t, n): (&TargetRef, &VariableName),
    kind: SaveKind,
    plan: &ValuePlan,
    choice: SecuredChoice,
    edit: &LifecycleEdit,
) -> Result<Warnings, VarStoreError> {
    let value = (value_edit(plan), choice);
    // The store checks again with the write: somebody may have made a change since the handler
    // looked.
    let when = match kind {
        SaveKind::Add => SaveWhen::New,
        SaveKind::Edit(seen) => SaveWhen::Same(seen),
        SaveKind::Details(_) if edit.is_empty() && edit.note == NoteEdit::Keep => {
            return Ok(Warnings::NONE);
        }
        SaveKind::Details(seen) => {
            vars.set_lifecycle_seen(who, t, n, edit, Some(seen))?;
            return Ok(Warnings::NONE);
        }
    };
    Ok(vars.save(who, t, n, value, edit, when)?.warnings)
}

/// The errors of a refused save: the refusal at `field`, and `at_value` if the value is lost.
fn save_errors(field: &'static str, message: &str, at_value: Option<&'static str>) -> Errors {
    let mut errors = Errors::one(field, message);
    if let Some(m) = at_value.filter(|_| field != "v") {
        // In the order of the page: only the key comes before the value.
        let at = usize::from(field == "k");
        let message = m.to_owned();
        errors.list.insert(
            at,
            FieldError {
                field: "v",
                message,
            },
        );
    }
    errors
}

#[allow(clippy::too_many_lines)] // one save, step by step
async fn variable_set(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<SetBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    if f.renames() {
        return Ok(form_expired(&cx));
    }
    let secured = f.secured.is_some();
    let life = f.life_form();
    // Never echo a typed value back: the form is shown again with an empty value field.
    let show_again =
        |field: &'static str, message: &str, at_value: Option<&'static str>, outdated: bool| {
            let cx = ErrCtx {
                htmx: cx.htmx,
                authed: cx.authed.clone(),
                in_shell: cx.in_shell,
            };
            let errors = save_errors(field, message, at_value);
            set_again(st.clone(), cx, &f, life.clone(), errors, outdated)
        };
    let name = match VariableName::new(f.key.clone()) {
        Ok(n) => n,
        Err(e) => {
            let m = format!("That key is not valid. {e}.");
            return show_again("k", &m, f.value_again(), false).await;
        }
    };
    let target = match parse_target_field(&f.scope, &f.repo, &f.env) {
        Ok(t) => t,
        // Which variable this is for is not known, so any value must be entered again.
        Err((field, m)) => return show_again(field, m, f.value_again(), false).await,
    };
    let stored = stored_now(&st, &cx, &target, name.as_str()).await?;
    let adding = !f.is_edit();
    if adding && stored.is_some() {
        return show_again("k", KEY_TAKEN, f.value_again(), false).await;
    }
    let stored_note = match &stored {
        Some(_) => note_now(&st, &cx, &target, name.as_str()).await?,
        None => None,
    };
    let note_rev = stored_note.as_ref().map_or(0, |n| n.revision);
    // A form that does not say which note it was opened at counts as outdated too.
    let note_changed = f.is_edit()
        && stored.is_some()
        && f.note_opened() != stored_note.as_ref().map(|n| n.revision);
    // Also with a new value: the damaged version stays, and securing writes every version again.
    let blocked = secured && stored.as_ref().is_some_and(|r| r.damaged && !r.secured);
    // Nothing but the lifetime can change, and the form has no control for anything else.
    let dead = stored.as_ref().is_some_and(|r| r.no_intact_version);
    let SavePlan {
        value: plan,
        at_value,
        outdated,
    } = match plan_save(
        &st,
        &cx,
        &f,
        (&target, &name),
        stored.as_ref(),
        note_changed,
    )
    .await?
    {
        Err(r) if dead && !r.outdated => {
            return show_again("v", valuefield::NO_INTACT_VERSION, None, false).await;
        }
        Ok(p) if dead && (secured || !matches!(p.value, ValuePlan::Keep { switch: None })) => {
            return show_again("v", valuefield::NO_INTACT_VERSION, None, false).await;
        }
        Err(r) if blocked && !r.outdated => {
            return show_again("s", valuefield::DAMAGED_SECURED, f.value_again(), false).await;
        }
        Ok(p) => p,
        Err(r) => return show_again(r.field, &r.message, None, r.outdated).await,
    };
    let again = |field: &'static str, message: &str| show_again(field, message, at_value, outdated);
    if blocked {
        return again("s", valuefield::DAMAGED_SECURED).await;
    }
    // The note comes before the lifetime on the page, so its refusal does too. The typed note
    // stays in the field.
    let note = match f.note_edit(stored_note.as_ref()) {
        Ok(n) => n,
        Err(e) => return again("nt", &note_message(e)).await,
    };
    let edit = if f.lifecycle == "1" {
        match lifecycle_edit(&f, stored.as_ref().map(|r| &r.lifecycle)) {
            Ok(e) => e,
            Err((field, m)) => return again(field, &m).await,
        }
    } else {
        LifecycleEdit::default()
    };
    let edit = LifecycleEdit { note, ..edit };
    let choice = if secured {
        SecuredChoice::Secured
    } else {
        SecuredChoice::Plain
    };
    let kind = match stored
        .as_ref()
        .map(|r| (r.secured == secured, seen(r, note_rev)))
    {
        None => SaveKind::Add,
        Some((true, at)) if matches!(plan, ValuePlan::Keep { switch: None }) => {
            SaveKind::Details(at)
        }
        Some((_, at)) => SaveKind::Edit(at),
    };
    // A change of the note alone must not say that runners get something new.
    let note_only =
        matches!(kind, SaveKind::Details(_)) && edit.is_empty() && edit.note != NoteEdit::Keep;
    let actor = ui_actor(&a, &info);
    let vars = st.vars.clone();
    let t2 = target.clone();
    let saved = name.as_str().to_owned();
    let n2 = name.clone();
    let r = blocking(move || {
        save(
            vars.as_ref(),
            &actor,
            (&t2, &n2),
            kind,
            &plan,
            choice,
            &edit,
        )
    })
    .await?;
    match r {
        Ok(warnings) => Ok(redirect(
            true,
            &saved_url(&target, &saved, warnings, note_only),
        )),
        // As for a form that was outdated when it came: the form shows what is stored now.
        Err(VarStoreError::Changed | VarStoreError::NotFound) if stored.is_some() => {
            let now = stored_now(&st, &cx, &target, &saved).await?;
            let was = stored.as_ref().and_then(|r| SeenLifetime::of(&r.lifecycle));
            let now_note = match &now {
                Some(_) => note_now(&st, &cx, &target, &saved).await?,
                None => None,
            };
            let (field, message) = match &now {
                None => ("v", valuefield::DELETED),
                Some(r) if was != SeenLifetime::of(&r.lifecycle) => {
                    ("v", valuefield::LIFETIME_OUTDATED)
                }
                Some(_) if now_note.map(|n| n.revision) != Some(note_rev) => ("nt", NOTE_OUTDATED),
                Some(r) => ("v", outdated_text(r)),
            };
            show_again(field, message, None, true).await
        }
        Err(e) => match store_refusal(&e, &saved) {
            Some((field, m)) => again(field, &m).await,
            None => Err(store_error(e, &cx)),
        },
    }
}

// ---- one variable: the page, enable and disable ----------------------------

/// The variable named by `scope`, `repo`, `env` and `name` of a query.
fn target_and_name(
    scope: Option<&str>,
    repo: Option<&str>,
    env: Option<&str>,
    name: Option<&str>,
) -> Option<(TargetRef, VariableName)> {
    let t = parse_target(
        scope.unwrap_or("global"),
        repo.unwrap_or(""),
        env.unwrap_or(""),
    )
    .ok()?;
    let n = VariableName::new(name?).ok()?;
    Some((t, n))
}

fn day_word(d: u32) -> String {
    format!("{d} day{} before", if d == 1 { "" } else { "s" })
}

/// The approved reason a reminder was not sent, shared by the History and the status.
const fn skip_phrase(o: NoticeOutcome) -> Option<&'static str> {
    match o {
        NoticeOutcome::Sent => None,
        NoticeOutcome::Past => Some("Already past when the expiry was set"),
        NoticeOutcome::Missed => Some("Missed"),
        NoticeOutcome::Disabled => Some("The variable was disabled"),
    }
}

/// The reminders that are set, each with when it falls due and, from the notices the
/// scheduler recorded, what became of it. A reminder still in the future is `pending` (the
/// mockup's word); one that is due but has no notice yet shows no status. `notices` is empty
/// when the access data failed its check (the lifecycle is then unknown and no line is shown).
///
/// The notices carry no HTTP status or failure reason, so the webhook line says only what
/// they know: pending, delivered, or failed after N attempts.
fn reminder_lines(l: &LifecycleView, notices: &[NoticeView], now: i64) -> Vec<ReminderLine> {
    let Some(at) = l.expires_at else {
        return Vec::new();
    };
    l.reminders
        .iter()
        .map(|&d| {
            let due = at - i64::from(d) * 86_400;
            let when = fmt_minute(due);
            let notice = notices
                .iter()
                .find(|n| n.expires_at == at && n.days == d && d != 0);
            let text = match notice {
                None if due > now => {
                    format!("{} ({when} UTC, pending)", day_word(d))
                }
                None => format!("{} ({when} UTC)", day_word(d)),
                Some(n) => {
                    let mut t = format!("{} ({when} UTC). ", day_word(d));
                    if let Some(why) = skip_phrase(n.outcome) {
                        t.push_str("Reminder not sent. ");
                        t.push_str(why);
                    } else {
                        t.push_str("Reminder sent");
                        match n.delivery {
                            NoticeDelivery::Pending => t.push_str(". Webhook: pending"),
                            NoticeDelivery::Delivered => t.push_str(". Webhook: delivered"),
                            NoticeDelivery::Failed => {
                                let _ = write!(
                                    t,
                                    ". Webhook: failed after {} attempt{}",
                                    n.attempts,
                                    if n.attempts == 1 { "" } else { "s" }
                                );
                            }
                            // No webhook, or one that a newer notice ended: no approved text.
                            NoticeDelivery::None | NoticeDelivery::Superseded => {}
                        }
                    }
                    t
                }
            };
            ReminderLine { text }
        })
        .collect()
}

/// One side of a `variable.expiry` audit detail: `enabled, expires 2026-12-10 12:00 UTC,
/// reminders 30, 7 days before` (or `expires never`, `reminders none`).
struct AuditLife {
    enabled: bool,
    /// `None`: never.
    expires: Option<i64>,
}

fn parse_audit_life(s: &str) -> Option<AuditLife> {
    let (enabled, rest) = s.split_once(", expires ")?;
    let enabled = match enabled {
        "enabled" => true,
        "disabled" => false,
        _ => return None,
    };
    let (when, _) = rest.split_once(", reminders ")?;
    let expires = if when == "never" {
        None
    } else {
        let t = when.strip_suffix(" UTC")?;
        let (d, h) = t.split_once(' ')?;
        Some(parse_date(d)? + parse_time(h)?)
    };
    Some(AuditLife { enabled, expires })
}

/// Withheld at `at`: disabled, or past its expiry.
fn withheld_at(l: &AuditLife, at: i64) -> bool {
    !l.enabled || l.expires.is_some_and(|e| e <= at)
}

/// The event and detail of one history row, in the words of the approved mockup (screen 17).
/// An action the mockup has no phrase for is shown as its raw name with the store's detail.
///
/// `Value changed`, `Deleted` and `Runner refused: <reason>` are the approved phrases for
/// `variable.set`, `variable.delete` and `variable.withheld`; a reminders-only change reads
/// `Reminders changed: 30, 7 → 14, 3 days before expiry`.
///
/// The rows read by key, not position, after the UI's own `uid=`, `peer=` and `session=`
/// words are dropped: `variable.enable` (`enabled expires=<unix>|none`),
/// `variable.reminder` and `variable.expired` (`days=`, `expires=`, `outcome=`, `webhook=`)
/// and `webhook.delivery` (`result=`, `attempts=`, `http=`, `reason=`). An older free-text row
/// is shown as recorded.
pub(crate) fn history_text(action: &str, detail: &str, at: i64) -> (String, String) {
    let plain = history_detail(detail);
    match action {
        "variable.disable" => ("Disabled".to_owned(), format!("Runners get {NOT_FOUND}")),
        "variable.enable" => ("Enabled".to_owned(), enable_detail(&plain, at)),
        "variable.expiry" => {
            let d = expiry_detail(&plain, at);
            // A reminders-only change is its own phrase, in the Event column.
            if d.starts_with("Reminders changed: ") {
                (d, String::new())
            } else {
                ("Expiry changed".to_owned(), d)
            }
        }
        "variable.reminder" => reminder_text(&plain),
        "variable.expired" => expired_text(&plain),
        "webhook.delivery" => ("Webhook".to_owned(), webhook_phrase(&plain)),
        "variable.set" => ("Value changed".to_owned(), plain),
        "variable.note" => note_event(&plain),
        "variable.delete" => ("Deleted".to_owned(), String::new()),
        "variable.withheld" => withheld_text(&plain),
        other => (other.to_owned(), plain),
    }
}

/// `variable.note`: `<target> <name>; note=added|changed|removed[; was=damaged]`. Never the text.
fn note_event(detail: &str) -> (String, String) {
    let kv = kv_of(detail);
    let event = match kv.get("note").copied() {
        Some("added") => "Note added",
        Some("changed") => "Note changed",
        Some("removed") => "Note removed",
        _ => return ("variable.note".to_owned(), detail.to_owned()),
    };
    let was = if kv.get("was").copied() == Some("damaged") {
        "The old note was damaged"
    } else {
        ""
    };
    (event.to_owned(), was.to_owned())
}

/// The `key=value` words of an audit detail (the first word, such as `enabled`, has none).
fn kv_of(detail: &str) -> std::collections::HashMap<&str, &str> {
    detail
        .split_whitespace()
        .filter_map(|w| w.split_once('='))
        // `enabled expires=<unix>; generation 7`: the value ends before the semicolon.
        .map(|(k, v)| (k, v.trim_end_matches(';')))
        .collect()
}

/// `enabled expires=<unix>|none; generation <N>` (the older `enabled`): "Still expired" if the expiry had already passed when the row
/// was written, nothing otherwise (and for the older free-text form).
fn enable_detail(detail: &str, at: i64) -> String {
    match kv_of(detail)
        .get("expires")
        .and_then(|e| e.parse::<i64>().ok())
    {
        Some(e) if e <= at => {
            format!("Still expired: runners still get {NOT_FOUND}. Set a new expiry")
        }
        _ => String::new(),
    }
}

/// ` Webhook: ...` for the `webhook=` key of a reminder or expiry row.
fn webhook_key(kv: &std::collections::HashMap<&str, &str>) -> Option<&'static str> {
    // `none`: no webhook is set up, nothing to say. `pending` has no approved text yet.
    (kv.get("webhook").copied() == Some("pending")).then_some("Webhook: pending")
}

/// `variable.reminder`: `days=<N> expires=<unix> outcome=<sent|past|missed|disabled>
/// webhook=<none|pending>`. The older free-text form is shown as recorded.
fn reminder_text(detail: &str) -> (String, String) {
    let kv = kv_of(detail);
    let Some(days) = kv.get("days").and_then(|d| d.parse::<u32>().ok()) else {
        return ("Reminder sent".to_owned(), detail.to_owned());
    };
    let before = day_word(days);
    let (event, mut out) = match kv.get("outcome").copied() {
        Some("sent") => ("Reminder sent", before),
        Some(o @ ("past" | "missed" | "disabled")) => {
            let why = skip_phrase(match o {
                "past" => NoticeOutcome::Past,
                "missed" => NoticeOutcome::Missed,
                _ => NoticeOutcome::Disabled,
            })
            .unwrap_or_default();
            ("Reminder not sent", format!("{before}. {why}"))
        }
        _ => return ("Reminder sent".to_owned(), detail.to_owned()),
    };
    if let Some(w) = webhook_key(&kv) {
        out.push_str(". ");
        out.push_str(w);
    }
    (event.to_owned(), out)
}

/// `variable.expired`: the same keys as a reminder, with `days=0`.
fn expired_text(detail: &str) -> (String, String) {
    let kv = kv_of(detail);
    if !kv.contains_key("outcome") {
        return ("Expired".to_owned(), detail.to_owned());
    }
    let mut out = format!("Runners get {NOT_FOUND}");
    match kv.get("outcome").copied() {
        Some("sent") => {}
        // No approved wording: the fact.
        Some("disabled") => out.push_str(". The variable was disabled"),
        Some("past") => out.push_str(". Already past when the expiry was set"),
        Some("missed") => out.push_str(". Missed"),
        _ => return ("Expired".to_owned(), detail.to_owned()),
    }
    if let Some(w) = webhook_key(&kv) {
        out.push_str(". ");
        out.push_str(w);
    }
    ("Expired".to_owned(), out)
}

/// `webhook.delivery`: `result=<delivered|failed> attempts=<N> http=<code|none>
/// reason=<blocked_address|dns_failed|connect_failed|timeout|tls_failed|bad_response|
/// http_status|redirect|url_invalid|internal|none>`. Shown as its own row
/// (the row has no link to the reminder it belongs to). Anything else as recorded.
fn webhook_phrase(detail: &str) -> String {
    let kv = kv_of(detail);
    let http = kv
        .get("http")
        .filter(|h| h.bytes().all(|b| b.is_ascii_digit()) && !h.is_empty())
        .map(|h| format!(" (HTTP {h})"));
    match kv.get("result").copied() {
        // Approved: "Webhook: delivered (HTTP 200)".
        Some("delivered") => format!("Webhook: delivered{}", http.unwrap_or_default()),
        // No approved wording for a failure: the facts, in words.
        Some("failed") => {
            // `none` is the store's "no reason"; the rest is the shared wording.
            let code = kv.get("reason").copied().filter(|r| *r != "none");
            let reason = reason_phrase(code, None);
            let attempts = kv
                .get("attempts")
                .and_then(|a| a.parse::<u32>().ok())
                .map_or_else(String::new, |n| {
                    format!(" after {n} attempt{}", if n == 1 { "" } else { "s" })
                });
            format!(
                "Webhook: failed{attempts}{}: {reason}",
                http.unwrap_or_default()
            )
        }
        _ => detail.to_owned(),
    }
}

/// `Runner refused: disabled` or `Runner refused: expired`, from the `reason=` the store
/// records on a `variable.withheld` row; `Runner refused` if the reason is missing or not one
/// of those. The rest of the row (which runner, from where) stays out of the page; for an
/// expired variable the detail gives when it expired.
fn withheld_text(detail: &str) -> (String, String) {
    // The store writes `<runner context>; <name> (<scope>); reason=…; <who>`. Take the last
    // segment that starts with `reason=`, so text from the runner context cannot pick it.
    let why = detail
        .rsplit("; ")
        .find(|part| part.starts_with("reason="))
        .unwrap_or("");
    let field = |key: &str| {
        why.split(' ')
            .find_map(|w| w.strip_prefix(key))
            .map(|v| v.trim_end_matches(';'))
    };
    match field("reason=") {
        Some("disabled") => ("Runner refused: disabled".to_owned(), String::new()),
        Some("expired") => {
            // `expired_at=2026-12-10 12:00 UTC`: the time is two words.
            let when = why
                .split_once("expired_at=")
                .and_then(|(_, r)| r.split(';').next())
                .map(str::trim)
                .filter(|t| parse_audit_time(t.strip_suffix(" UTC").unwrap_or("")).is_some())
                .map(|t| format!("Expired {t}"))
                .unwrap_or_default();
            ("Runner refused: expired".to_owned(), when)
        }
        _ => ("Runner refused".to_owned(), String::new()),
    }
}

/// `2026-12-10 12:00` as the store writes a time, to Unix seconds.
fn parse_audit_time(t: &str) -> Option<i64> {
    let (d, h) = t.split_once(' ')?;
    Some(parse_date(d)? + parse_time(h)?)
}

/// `30, 7 days before` or `none`, as the store writes the reminders, to the days.
fn parse_audit_reminders(r: &str) -> Option<Vec<u32>> {
    if r == "none" {
        return Some(Vec::new());
    }
    r.strip_suffix(" days before")?
        .split(", ")
        .map(|d| d.parse().ok().filter(|d| REMINDER_DAYS.contains(d)))
        .collect()
}

/// `Reminders changed: 30, 7 → 14, 3 days before expiry`. An empty list is `none`, and the
/// unit is left off when the new list is empty.
fn reminders_changed(old: &[u32], new: &[u32]) -> String {
    let list = |l: &[u32]| {
        if l.is_empty() {
            "none".to_owned()
        } else {
            l.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let unit = match new {
        [] => "",
        [1] => " day before expiry",
        _ => " days before expiry",
    };
    format!(
        "Reminders changed: {} \u{2192} {}{unit}",
        list(old),
        list(new)
    )
}

/// `2026-12-10 12:00 -> 2026-12-30 12:00 UTC. Runners can read it again`, from the audit
/// detail of an expiry change; the detail itself if it is not in the store's usual form.
fn expiry_detail(detail: &str, at: i64) -> String {
    let parsed = detail.split_once(" -> ").and_then(|(o, n)| {
        let (o, n) = (parse_audit_life(o)?, parse_audit_life(n)?);
        let words = |l: &AuditLife| l.expires.map(fmt_minute);
        Some((words(&o), words(&n), o, n))
    });
    let Some((old_at, new_at, old, new)) = parsed else {
        return detail.to_owned();
    };
    if old_at == new_at {
        // Only the reminders changed (or nothing the page can say more about).
        let lists = detail.split_once(" -> ").and_then(|(o, n)| {
            let r = |s: &str| {
                s.split_once(", reminders ")
                    .and_then(|(_, r)| parse_audit_reminders(r))
            };
            Some((r(o)?, r(n)?))
        });
        return lists.map_or_else(|| detail.to_owned(), |(o, n)| reminders_changed(&o, &n));
    }
    let mut out = match (old_at, new_at) {
        (Some(o), Some(n)) => format!("{o} \u{2192} {n} UTC"),
        (None, Some(n)) => format!("No expiry \u{2192} {n} UTC"),
        (Some(o), None) => format!("{o} UTC \u{2192} No expiry"),
        (None, None) => String::new(),
    };
    if withheld_at(&old, at) && !withheld_at(&new, at) {
        out.push_str(". Runners can read it again");
    }
    out
}

/// Without the request details the UI adds to its own rows (`peer=`, `uid=`, `session=`).
fn history_detail(detail: &str) -> String {
    detail
        .split(' ')
        .filter(|w| !w.starts_with("uid=") && !w.starts_with("peer=") && !w.starts_with("session="))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The recorded notices (no value, no URL) show to anyone who may open the page, but only
/// while the access data passes its check: otherwise the rows cannot be trusted.
async fn notices_of(
    st: &AppState,
    target: &TargetRef,
    name: &VariableName,
    cx: &ErrCtx,
) -> Result<Vec<NoticeView>, Response> {
    let vars = st.vars.clone();
    let (t2, n2) = (target.clone(), name.clone());
    blocking(move || vars.notices(&t2, &n2))
        .await?
        .map_err(|e| store_error(e, cx))
}

/// What the page of a variable with a damaged value says. Runners are told that a withheld
/// variable does not exist, without its value being read, so their requests do not fail.
fn damaged_notice(r: &VariableRow, withheld: bool, can_write: bool) -> String {
    let mut s =
        "The value of this variable is damaged or was changed outside serafd, so it is not shown."
            .to_owned();
    if !withheld {
        s.push_str(" Runner requests that include it fail.");
    }
    s.push(' ');
    s.push_str(if !can_write {
        "Ask an admin to replace it."
    } else if r.no_intact_version {
        valuefield::NO_INTACT_VERSION
    } else {
        "Select Edit to enter a new value or to delete the variable."
    });
    s
}

/// The note for the page of a variable, which every signed-in user may read: its text, or the
/// notice for a damaged one.
async fn note_parts(
    st: &AppState,
    cx: &ErrCtx,
    target: &TargetRef,
    name: &VariableName,
    can_write: bool,
) -> Result<(Option<String>, Option<String>), Response> {
    let note = note_now(st, cx, target, name.as_str()).await?;
    Ok(match note.map(|n| n.state) {
        Some(NoteState::Text(t)) => (Some(t.as_str().to_owned()), None),
        Some(NoteState::Damaged) => (None, Some(damaged_note_notice(can_write))),
        _ => (None, None),
    })
}

/// What the page of a variable with a damaged note says.
fn damaged_note_notice(can_write: bool) -> String {
    format!(
        "The note is damaged or was changed outside serafd, so it is not shown. Runners are not affected. {}",
        if can_write {
            "Select Edit to replace or remove it."
        } else {
            "Ask an admin to replace it."
        }
    )
}

/// What runners get for the variable, for its page.
fn runners_see(r: &VariableRow, withheld: bool) -> &'static str {
    if !r.lifecycle.known {
        "Nothing: runners are refused until the access data is checked."
    } else if r.damaged && withheld {
        "\u{201c}Not found\u{201d} while it is disabled or expired. After that, an error, because the value is damaged."
    } else if r.damaged {
        "An error: every request that includes this variable fails."
    } else if r.lifecycle.expires_at.is_some() {
        "The value, until the expiry. After that, or while disabled: \u{201c}not found\u{201d}, and broader-scope variables of the same name stay hidden too."
    } else {
        "The value, until you disable or delete it. While disabled: \u{201c}not found\u{201d}, and broader-scope variables of the same name stay hidden too."
    }
}

/// The value the detail page may show: never a secured one, never a file.
fn shown_value(row: &VariableRow) -> Option<String> {
    if row.secured || row.format == ValueFormat::File {
        return None;
    }
    row.plain_value
        .as_ref()
        .map(|v| v.expose_secret().to_owned())
}

/// The URL a saved variable redirects to, with the warning codes when there are any.
fn saved_url(target: &TargetRef, saved: &str, warnings: Warnings, note_only: bool) -> String {
    let mut to = format!("/variables?{}&done=saved&name={saved}", target_qs(target));
    if note_only {
        to.push_str("&kind=note");
    }
    if !warnings.is_empty() {
        to.push_str("&warn=");
        to.push_str(&warnings.codes());
    }
    to
}

#[allow(clippy::too_many_lines)] // fills the page once
async fn variable_view_get(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<EditQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let Some((target, name)) = target_and_name(
        q.scope.as_deref(),
        q.repo.as_deref(),
        q.env.as_deref(),
        q.name.as_deref(),
    ) else {
        return Ok(redirect(info.htmx, "/variables"));
    };
    let vars = st.vars.clone();
    let (t2, n2) = (target.clone(), name.clone());
    let row = blocking(move || vars.list(&t2))
        .await?
        .map_err(|e| store_error(e, &cx))?
        .into_iter()
        .find(|r| r.name == n2);
    let Some(row) = row else {
        return Ok(redirect(info.htmx, "/variables"));
    };
    let now = st.clock.now();
    let vars = st.vars.clone();
    let access_failed = !blocking(move || vars.access_verified()).await?;
    // The history is a view of the audit log: only a role that may read it sees it.
    let history = if allows(a.user.role, Permission::AuditRead) {
        let vars = st.vars.clone();
        let (t2, n2) = (target.clone(), name.clone());
        let entries = blocking(move || vars.history(&t2, &n2, 50))
            .await?
            .map_err(|e| store_error(e, &cx))?;
        Some(
            entries
                .iter()
                .map(|e| {
                    let (event, detail) = history_text(&e.action, &e.detail, e.at);
                    HistoryRow {
                        time: fmt_minute(e.at),
                        actor: e.actor.strip_prefix("user:").unwrap_or(&e.actor).to_owned(),
                        event,
                        detail,
                    }
                })
                .collect(),
        )
    } else {
        None
    };
    let notices = if access_failed || !row.lifecycle.known {
        Vec::new()
    } else {
        notices_of(&st, &target, &name, &cx).await?
    };
    let l = &row.lifecycle;
    let state = vstate(l, now);
    let withheld = matches!(state, VState::Disabled | VState::Expired);
    let can_write = allows(a.user.role, Permission::VariablesWrite);
    let (note_text, note_damaged) = note_parts(&st, &cx, &target, &name, can_write).await?;
    let (repo, env) = target_parts(&target);
    let qs = target_qs(&target);
    let view = VariableDetail {
        notice: access_failed.then(access_banner),
        unknown: !l.known,
        name: name.to_string(),
        scope_label: scope_label(&target),
        back_href: format!("/variables?{qs}"),
        can_write,
        edit_href: format!("/variables/edit?{qs}&name={name}"),
        disable_href: format!("/variables/disable?{qs}&name={name}"),
        can_disable: matches!(state, VState::Expiring | VState::Plain),
        can_enable: state == VState::Disabled,
        scope: scope_name(&target),
        repo,
        env,
        value: shown_value(&row),
        damaged: row
            .damaged
            .then(|| damaged_notice(&row, withheld, can_write)),
        is_file: row.format == ValueFormat::File,
        is_block: row.format == ValueFormat::Multiline,
        format_label: valuefield::format_label(row.format),
        file_name: row.file_name.as_ref().map(ToString::to_string),
        size: valuefield::size_text(&row).filter(|_| !row.damaged),
        runner_command: (row.format == ValueFormat::File)
            .then(|| valuefield::runner_command(name.as_str(), row.file_name.as_ref())),
        created: format!("{} UTC", fmt_minute(row.created_at)),
        updated: format!("{} UTC", fmt_minute(row.updated_at)),
        secured: row.secured,
        enabled: l.enabled,
        badge: badge_of(l, now),
        expires: l.expires_at.map(fmt_minute),
        reminders: reminder_lines(l, &notices, now),
        runners_see: runners_see(&row, withheld),
        note: note_text,
        note_damaged,
        history,
    };
    Ok(page(
        StatusCode::OK,
        app_chrome(&a, "Variable", "variables"),
        &view,
    ))
}

#[derive(Deserialize)]
struct LifecycleBody {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    env: String,
    #[serde(default)]
    key: String,
}

async fn variable_enable_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<LifecycleBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let Some((target, name)) =
        target_and_name(Some(&f.scope), Some(&f.repo), Some(&f.env), Some(&f.key))
    else {
        return Ok(redirect(true, "/variables"));
    };
    let actor = ui_actor(&a, &info);
    let vars = st.vars.clone();
    let (t2, n2) = (target.clone(), name.clone());
    let r = blocking(move || {
        vars.set_lifecycle(
            &actor,
            &t2,
            &n2,
            &LifecycleEdit {
                enabled: Some(true),
                ..LifecycleEdit::default()
            },
        )
    })
    .await?;
    let qs = target_qs(&target);
    match r {
        Ok(_) => Ok(redirect(
            true,
            &format!("/variables?{qs}&done=enabled&name={name}"),
        )),
        // Deleted in the meantime, or the access check failed: the list shows what is there,
        // and says why from the store's own state; nothing about it travels in the URL.
        Err(VarStoreError::NotFound | VarStoreError::AccessCheck) => {
            Ok(redirect(true, &format!("/variables?{qs}")))
        }
        Err(e) => Err(store_error(e, &cx)),
    }
}

fn disable_view(t: &TargetRef, key: &str, errors: Errors) -> DisableConfirm {
    let (repo, env) = target_parts(t);
    DisableConfirm {
        errors,
        scope: scope_name(t),
        repo,
        env,
        key: key.to_owned(),
        back_href: format!("/variables/view?{}&name={key}", target_qs(t)),
    }
}

async fn disable_get(
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Query(q): Query<EditQuery>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let Some((t, n)) = target_and_name(
        q.scope.as_deref(),
        q.repo.as_deref(),
        q.env.as_deref(),
        q.name.as_deref(),
    ) else {
        return Ok(redirect(info.htmx, "/variables"));
    };
    Ok(page(
        StatusCode::OK,
        app_chrome(&a, "Disable variable", "variables"),
        &disable_view(&t, n.as_str(), Errors::default()),
    ))
}

async fn disable_post(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<LifecycleBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let Some((target, name)) =
        target_and_name(Some(&f.scope), Some(&f.repo), Some(&f.env), Some(&f.key))
    else {
        return Ok(redirect(true, "/variables"));
    };
    let actor = ui_actor(&a, &info);
    let vars = st.vars.clone();
    let (t2, n2) = (target.clone(), name.clone());
    let r = blocking(move || {
        vars.set_lifecycle(
            &actor,
            &t2,
            &n2,
            &LifecycleEdit {
                enabled: Some(false),
                ..LifecycleEdit::default()
            },
        )
    })
    .await?;
    let qs = target_qs(&target);
    match r {
        Ok(_) => Ok(redirect(
            true,
            &format!("/variables?{qs}&done=disabled&name={name}"),
        )),
        Err(VarStoreError::NotFound) => Ok(redirect(true, &format!("/variables?{qs}"))),
        Err(VarStoreError::AccessCheck) => Ok(fragment(
            StatusCode::OK,
            &disable_view(
                &target,
                name.as_str(),
                Errors::one("h", access_message(name.as_str())),
            ),
        )),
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

/// The refusal of a delete of a variable that is not as it was when the page was opened.
const DELETE_OUTDATED: &str = "This variable was changed after you opened this page, and nothing was deleted. Check it, then type the key again to delete it.";

fn delete_view(
    t: &TargetRef,
    key: &str,
    seen: Option<SeenVariable>,
    errors: Errors,
) -> DeleteConfirm {
    let (repo, env) = target_parts(t);
    DeleteConfirm {
        scope: scope_name(t),
        scope_label: scope_label(t),
        repo,
        env,
        key: key.to_owned(),
        view_href: (errors.message("d") == Some(DELETE_OUTDATED) && seen.is_some())
            .then(|| format!("/variables/view?{}&name={key}", target_qs(t))),
        // While the lifetime is not known nothing can be deleted, so nothing is named.
        seen: seen.and_then(|s| {
            let l = s.lifetime?;
            Some(SeenFields {
                version: s.version,
                created: s.created_at,
                note: s.note_revision,
                was: was_fields(&Was {
                    enabled: l.enabled,
                    expiry: l.expires_at,
                    reminders: l.reminders,
                }),
            })
        }),
        errors,
        back_href: format!("/variables/edit?{}&name={key}", target_qs(t)),
    }
}

async fn delete_get(
    State(st): State<AppState>,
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
        (Ok(t), Ok(n)) => {
            let at = look(&st, &cx_of(&info, &sess), &t, &n).await?;
            Ok(page(
                StatusCode::OK,
                app_chrome(&a, "Delete variable", "variables"),
                &delete_view(&t, n.as_str(), at, Errors::default()),
            ))
        }
        _ => Ok(redirect(info.htmx, "/variables")),
    }
}

/// The state of one variable, without reading any value: a damaged one can still be deleted.
async fn look(
    st: &AppState,
    cx: &ErrCtx,
    t: &TargetRef,
    name: &VariableName,
) -> Result<Option<SeenVariable>, Response> {
    let (vars, t, n) = (st.vars.clone(), t.clone(), name.clone());
    blocking(move || vars.look(&t, &n))
        .await?
        .map_err(|e| store_error(e, cx))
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
    /// What the page was opened at; absent if there was no such variable.
    version_was: Option<u32>,
    created_was: Option<i64>,
    note_was: Option<u32>,
    enabled_was: Option<String>,
    expiry_was: Option<String>,
    reminders_was: Option<String>,
}

impl DeleteBody {
    /// The state the page was opened at, if it says all of it.
    fn opened(&self) -> Option<SeenVariable> {
        let was = Was::parse(
            self.enabled_was.as_deref()?,
            self.expiry_was.as_deref()?,
            self.reminders_was.as_deref()?,
        )?;
        Some(SeenVariable {
            version: self.version_was?,
            created_at: self.created_was?,
            lifetime: Some(SeenLifetime {
                enabled: was.enabled,
                expires_at: was.expiry,
                reminders: was.reminders,
            }),
            note_revision: self.note_was?,
        })
    }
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
    let opened = f.opened();
    if f.confirm != name.as_str() {
        return Ok(fragment(
            StatusCode::OK,
            &delete_view(
                &target,
                name.as_str(),
                opened,
                Errors::one(
                    "d",
                    "The text did not match. Type the key exactly as shown to delete it.",
                ),
            ),
        ));
    }
    let actor = ui_actor(&a, &info);
    let vars = st.vars.clone();
    let t2 = target.clone();
    let deleted = name.as_str().to_owned();
    let r = if opened.is_some() {
        let (n, at) = (name.clone(), opened.clone());
        blocking(move || vars.delete_seen(&actor, &t2, &n, at)).await?
    } else {
        // The page did not name all of it: an older page, or the variable was made, or its
        // lifetime became known, since.
        match look(&st, &cx, &target, &name).await? {
            None => Ok(false),
            Some(now) if now.lifetime.is_none() => Err(VarStoreError::AccessCheck),
            Some(_) => Err(VarStoreError::Changed),
        }
    };
    match r {
        Ok(_) => {}
        Err(VarStoreError::Changed) => {
            let at = look(&st, &cx, &target, &name).await?;
            let errors = Errors::one("d", DELETE_OUTDATED);
            return Ok(fragment(
                StatusCode::OK,
                &delete_view(&target, &deleted, at, errors),
            ));
        }
        Err(VarStoreError::AccessCheck) => {
            return Ok(fragment(
                StatusCode::OK,
                &delete_view(
                    &target,
                    &deleted,
                    opened,
                    Errors::one("d", access_message(&deleted)),
                ),
            ));
        }
        Err(e) => return Err(store_error(e, &cx)),
    }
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
            body: "You are signed in here only; every other session was signed out. Use the new password next time.".to_owned(),
            link: None,
            warnings: Vec::new(),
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
        body: "Its certificates stopped working. It can enroll again with a new token; its rules are kept.".to_owned(),
        link: None,
        warnings: Vec::new(),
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
    let actor = ui_actor(&a, &info);
    let issued = match blocking(move || runners.issue_token(&actor, &who2, ttl)).await? {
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
        Err(RunnerStoreError::Full { rows, max }) => {
            return Ok(error_response(
                StatusCode::CONFLICT,
                &cx,
                "The access data is full",
                // The same text as the command line and the log.
                Notice::text(format!(
                    "The access data is full ({rows} of at most {max} rows), so nothing was changed. Delete identities that are not used any more with `serafd identity rm NAME`; this also deletes their certificates and tokens. Old certificates and tokens are deleted 7 days after they expire."
                )),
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
    // The store wrote the one audit row of each change (identity create, token create), with
    // this user as the actor. The token is never in them.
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

/// The signed-in user with the tunnel peer's uid and the public short session id, for the
/// audit row of a store write. Never the cookie or the CSRF token.
fn ui_actor(a: &Authed, info: &ReqInfo) -> crate::runners::UiActor {
    crate::runners::UiActor {
        actor: AuditActor::User(a.user.username.clone()),
        peer_uid: info.ctx.peer_uid,
        session: Some(a.session.id.short()),
    }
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
    let actor = ui_actor(&a, &info);
    match blocking(move || runners.revoke(&actor, &n2)).await? {
        Ok(()) => {}
        Err(RunnerStoreError::NotFound) => return Ok(redirect(true, "/runners")),
        Err(e) => return Err(runner_error(e, &cx)),
    }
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

// ---- settings: the expiry webhook (ADR 0024) ---------------------------------

fn settings_error(e: &SettingsError, cx: &ErrCtx) -> Response {
    match e {
        SettingsError::Sealed => sealed_page(StoreStatus::Sealed),
        _ => internal(cx),
    }
}

pub(crate) fn url_problem_text(p: &UrlProblem) -> String {
    match p {
        UrlProblem::Missing => "Enter the webhook URL.".to_owned(),
        UrlProblem::Form => "The URL must be ASCII, at most 2048 bytes, with no spaces or control characters. Use punycode for an international host name.".to_owned(),
        UrlProblem::NotHttps => "The URL must start with https://. Plain http is for internal targets, which can be allowed only in the container.".to_owned(),
        UrlProblem::UserInfo => "The URL must not contain a user name or password. Put a token in the path or query instead.".to_owned(),
        UrlProblem::Fragment => "The URL must not contain a fragment (a # part). Remove it: a receiver never sees it.".to_owned(),
        UrlProblem::Host => "The host must be a DNS name (letters, digits, hyphens and dots, not ending in a number) or a canonical IPv4 or [IPv6] address.".to_owned(),
        UrlProblem::Port => "The port must be a number from 1 to 65535.".to_owned(),
        UrlProblem::Path => "The path or query cannot be sent. Remove spaces and unusual characters, or percent-encode them.".to_owned(),
        UrlProblem::Blocked(host) => format!(
            "The address is not allowed: {host}. Use a public address; internal targets can be allowed only in the container."
        ),
    }
}

/// `Reminder: API_BASE_URL, 7 days`, `Expired: SIGNING_KEY`, `Test`.
fn event_label(d: &DeliveryRow) -> String {
    match d.event.as_str() {
        "variable.expiring" => format!("Reminder: {}", d.subject),
        "variable.expired" => format!(
            "Expired: {}",
            d.subject.strip_suffix(", expired").unwrap_or(&d.subject)
        ),
        "webhook.test" => "Test".to_owned(),
        other => other.to_owned(),
    }
}

fn http_text(d: &DeliveryRow) -> Option<String> {
    d.http_status.map(|s| s.to_string())
}

/// What the page says is wrong with a failed attempt: the HTTP status, else the approved phrase for the reason.
fn why_failed(d: &DeliveryRow) -> String {
    match (&d.http_status, &d.reason) {
        (Some(s), _) => format!("HTTP {s}"),
        (None, Some(r)) => reason_phrase(Some(r), None),
        (None, None) => "no answer".to_owned(),
    }
}

/// The Settings page. `form` is what the field and the switch hold when it is not what is
/// stored (a refused save keeps what the admin typed).
fn settings_page(
    view: &SettingsView,
    flash: Option<Flash>,
    errors: Errors,
    form: Option<bool>,
) -> SettingsPage {
    let configured = view.webhook.is_some();
    // The URL field is never filled: it is write-only. Only the switch is kept after a
    // refused save.
    let enabled = form.unwrap_or_else(|| view.webhook.as_ref().is_none_or(|w| w.enabled));
    let failed = view
        .last
        .as_ref()
        .filter(|l| configured && !l.delivered && l.event != "webhook.test")
        .map(|l| FailedBanner {
            time: fmt_minute(l.at),
            why: why_failed(l),
        });
    let last = view.last.as_ref().map(|l| LastDelivery {
        delivered: l.delivered,
        time: fmt_minute(l.at),
        http: http_text(l),
        reason: if l.http_status.is_none() && !l.delivered {
            l.reason.clone()
        } else {
            None
        },
        next: view.next.map(|n| match n.attempt {
            Some(a) => format!(
                "{} UTC (attempt {} of {})",
                fmt_minute(n.at),
                a.min(n.max_attempts),
                n.max_attempts
            ),
            None => format!("{} UTC", fmt_minute(n.at)),
        }),
    });
    SettingsPage {
        failed,
        flash,
        errors,
        enabled,
        saved_url: view.webhook.as_ref().map(|w| w.url_display.clone()),
        internal_allowed: view.webhook.as_ref().is_some_and(|w| w.allow_internal),
        configured,
        key_id: view
            .webhook
            .as_ref()
            .map_or_else(String::new, |w| w.key_id.clone()),
        last,
        recent: view
            .recent
            .iter()
            .map(|d| DeliveryView {
                time: fmt_minute(d.at),
                event: event_label(d),
                delivered: d.delivered,
                http: http_text(d),
            })
            .collect(),
    }
}

async fn settings_view(st: &AppState, cx: &ErrCtx) -> Result<SettingsView, Response> {
    let settings = st.settings.clone();
    blocking(move || settings.view())
        .await?
        .map_err(|e| settings_error(&e, cx))
}

async fn settings_get(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let view = settings_view(&st, &cx).await?;
    Ok(page(
        StatusCode::OK,
        app_chrome(&a, "Settings", "settings"),
        &settings_page(&view, None, Errors::default(), None),
    ))
}

/// The page again, as the fragment that htmx swaps in, after an action.
async fn settings_again(
    st: &AppState,
    cx: &ErrCtx,
    flash: Option<Flash>,
    errors: Errors,
    form: Option<bool>,
) -> Result<Response, Response> {
    let view = settings_view(st, cx).await?;
    Ok(fragment(
        StatusCode::OK,
        &settings_page(&view, flash, errors, form),
    ))
}

/// The one response that carries a signing secret. Never cached.
fn secret_response(
    secret: crate::settings::IssuedSecret,
    rotated: bool,
    switch_failed: bool,
) -> Response {
    let mut r = fragment(
        StatusCode::OK,
        &WebhookSecretShown {
            secret: secret.secret,
            key_id: secret.key_id,
            rotated,
            switch_failed,
        },
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The approved wording of a failure reason code (the history uses the same phrases). The
/// codes are the fixed ones of the delivery history; `-` and `_` are the same.
pub(crate) fn reason_phrase(code: Option<&str>, http_status: Option<u16>) -> String {
    let Some(code) = code else {
        return "no reason recorded".to_owned();
    };
    match code.replace('-', "_").as_str() {
        "timeout" => "it timed out".to_owned(),
        "connect_failed" => "it could not connect".to_owned(),
        "dns_failed" => "the name was not found".to_owned(),
        "tls_failed" => "the TLS handshake failed".to_owned(),
        "blocked_address" => "the address is not allowed".to_owned(),
        "redirect" => "it answered with a redirect".to_owned(),
        "http_status" => http_status.map_or_else(
            || "it answered with an error status".to_owned(),
            |s| format!("it answered with an error status (HTTP {s})"),
        ),
        "bad_response" => "the response was not readable".to_owned(),
        "url_invalid" => "the URL is not valid".to_owned(),
        "internal" => "an internal error".to_owned(),
        _ => "another reason".to_owned(),
    }
}

fn failure_flash(title: &str, body: impl Into<String>) -> Flash {
    Flash {
        ok: false,
        title: title.to_owned(),
        body: body.into(),
    }
}

#[derive(Deserialize)]
struct WebhookBody {
    #[serde(default, deserialize_with = "zs")]
    url: Zeroizing<String>,
    /// A checkbox: present (`on`) when checked, absent when not.
    #[serde(default)]
    enabled: Option<String>,
}

async fn settings_save(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
    Form(f): Form<WebhookBody>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    // An empty field keeps the saved URL; only a typed one replaces it.
    let url = Some(Zeroizing::new(f.url.trim().to_owned())).filter(|u| !u.is_empty());
    let enabled = f.enabled.is_some();
    let settings = st.settings.clone();
    let actor = ui_actor(&a, &info);
    let saved =
        match blocking(move || settings.save(&actor, url.as_ref().map(|u| u.as_str()), enabled))
            .await?
        {
            Ok(s) => s,
            Err(SettingsError::Url(p)) => {
                return settings_again(
                    &st,
                    &cx,
                    None,
                    Errors::one("u", url_problem_text(&p)),
                    Some(enabled),
                )
                .await;
            }
            Err(e) => return Err(settings_error(&e, &cx)),
        };
    // The first save answers with the secret, once. The store wrote the audit row (the
    // origin of the URL and the key id, never the secret).
    if let Some(secret) = saved.secret {
        return Ok(secret_response(secret, false, saved.switch_failed));
    }
    if saved.switch_failed {
        let flash = failure_flash(
            "The URL was saved,",
            "but the switch could not be set. Try again.",
        );
        return settings_again(&st, &cx, Some(flash), Errors::default(), None).await;
    }
    let flash = Flash {
        ok: true,
        title: "Settings saved.".to_owned(),
        body: if saved.internal_cleared {
            "Internal targets were switched off because the URL changed.".to_owned()
        } else {
            String::new()
        },
    };
    settings_again(&st, &cx, Some(flash), Errors::default(), None).await
}

async fn settings_rotate(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let settings = st.settings.clone();
    let actor = ui_actor(&a, &info);
    match blocking(move || settings.rotate(&actor)).await? {
        Ok(secret) => Ok(secret_response(secret, true, false)),
        Err(SettingsError::NotConfigured) => {
            settings_again(
                &st,
                &cx,
                Some(failure_flash(
                    "No webhook is set.",
                    "Save a URL first: the secret is created with it.",
                )),
                Errors::default(),
                None,
            )
            .await
        }
        Err(e) => Err(settings_error(&e, &cx)),
    }
}

async fn settings_test(
    State(st): State<AppState>,
    Ex(info): Ex<ReqInfo>,
    Ex(sess): Ex<Sess>,
) -> Result<Response, Response> {
    let a = need(&sess, &info)?;
    let cx = cx_of(&info, &sess);
    let settings = st.settings.clone();
    let actor = ui_actor(&a, &info);
    let flash = match blocking(move || settings.test(&actor)).await? {
        Ok(TestResult::Delivered) => Flash {
            ok: true,
            title: "Test delivered.".to_owned(),
            body: String::new(),
        },
        Ok(TestResult::Failed {
            reason,
            http_status,
        }) => failure_flash(
            "Test failed:",
            format!("{}.", reason_phrase(reason.as_deref(), http_status)),
        ),
        Ok(TestResult::TooSoon { wait_secs }) => failure_flash(
            "Test not sent.",
            format!("A test was sent a moment ago. Wait {wait_secs} seconds, then try again."),
        ),
        Err(SettingsError::NotConfigured) => {
            failure_flash("No webhook is set.", "Save a URL first, then send a test.")
        }
        Err(e) => return Err(settings_error(&e, &cx)),
    };
    settings_again(&st, &cx, Some(flash), Errors::default(), None).await
}
