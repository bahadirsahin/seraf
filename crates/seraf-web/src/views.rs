//! Askama templates and the data they show. Every value is escaped by askama; the only
//! unescaped insertion is a fragment that another template already rendered.

use askama::Template;
use askama::filters::Safe;

/// What the page frame needs.
pub struct Chrome {
    pub title: &'static str,
    /// The session's CSRF token, on authenticated pages.
    pub csrf: Option<String>,
    pub user: Option<UserBar>,
}

/// The signed-in user in the sidebar.
pub struct UserBar {
    pub name: String,
    pub role: &'static str,
    pub active: &'static str,
    pub audit: bool,
    pub runners: bool,
}

/// A message with an optional command to run.
pub struct Notice {
    pub lead: String,
    pub cmd: Option<&'static str>,
    pub tail: &'static str,
}

impl Notice {
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            lead: s.into(),
            cmd: None,
            tail: "",
        }
    }
    pub fn with_cmd(lead: &str, cmd: &'static str, tail: &'static str) -> Self {
        Self {
            lead: lead.to_owned(),
            cmd: Some(cmd),
            tail,
        }
    }
}

pub struct Link {
    pub href: String,
    pub label: &'static str,
}

/// One failing field: `field` is the id of its input, the target of the summary link.
pub struct FieldError {
    pub field: &'static str,
    pub message: String,
}

/// The failing fields of one form. Shown as an error summary at the top of the form and as an
/// inline message at each field (GOV.UK error summary and error message patterns).
#[derive(Default)]
pub struct Errors {
    pub list: Vec<FieldError>,
}

impl Errors {
    pub fn one(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            list: vec![FieldError {
                field,
                message: message.into(),
            }],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The message of the field with this id.
    pub fn message(&self, field: &str) -> Option<&str> {
        self.list
            .iter()
            .find(|e| e.field == field)
            .map(|e| e.message.as_str())
    }

    /// The `aria-invalid` and `aria-describedby` attributes of an input. `hint` is the id of its
    /// hint text, or empty. Ids come from templates, never from requests.
    pub fn attrs(&self, field: &str, hint: &str) -> Safe<String> {
        let failing = self.message(field).is_some();
        let mut ids = Vec::new();
        if !hint.is_empty() {
            ids.push(hint.to_owned());
        }
        if failing {
            ids.push(format!("{field}-error"));
        }
        let mut out = String::new();
        if failing {
            out.push_str(" aria-invalid=\"true\"");
        }
        if !ids.is_empty() {
            out.push_str(" aria-describedby=\"");
            out.push_str(&ids.join(" "));
            out.push('"');
        }
        Safe(out)
    }
}

/// A confirmation panel after an action: what happened, and the next step.
pub struct Confirmation {
    pub title: String,
    pub body: &'static str,
    pub link: Option<Link>,
}

#[derive(Template)]
#[template(path = "base.html")]
pub struct Base {
    pub chrome: Chrome,
    pub main: Safe<String>,
}

#[derive(Template)]
#[template(path = "login.html")]
pub struct Login {
    pub notice: Option<Notice>,
    pub errors: Errors,
    pub disabled: bool,
}

#[derive(Template)]
#[template(path = "login_recovery.html")]
pub struct LoginRecovery {
    pub notice: Option<Notice>,
    pub errors: Errors,
    pub disabled: bool,
}

#[derive(Template)]
#[template(path = "setup_password.html")]
pub struct SetupPassword {
    pub notice: Option<Notice>,
    pub errors: Errors,
}

#[derive(Template)]
#[template(path = "setup_totp.html")]
pub struct SetupTotp {
    pub notice: Option<Notice>,
    pub errors: Errors,
    pub key: String,
    pub uri: String,
    pub can_cancel: bool,
    pub forced_or_setup: bool,
}

#[derive(Template)]
#[template(path = "setup_codes.html")]
pub struct SetupCodes {
    pub notice: Option<Notice>,
    pub errors: Errors,
    pub done: Option<Confirmation>,
    pub codes: Vec<String>,
    pub csrf: String,
}

#[derive(Template)]
#[template(path = "account_codes.html")]
pub struct AccountCodes {
    pub codes: Vec<String>,
}

pub struct Tab {
    pub selected: bool,
    pub href: String,
    pub label: &'static str,
}

pub struct Opt {
    pub name: String,
    pub selected: bool,
}

pub struct VarRow {
    pub name: String,
    pub value: Option<String>,
    pub secured: bool,
    pub scope_label: String,
    pub updated: String,
    pub edit_href: String,
    pub delete_href: String,
}

#[derive(Template)]
#[template(path = "variables.html")]
pub struct Variables {
    pub notice: Option<Notice>,
    pub done: Option<Confirmation>,
    pub can_write: bool,
    pub add_href: String,
    pub scope: &'static str,
    pub tabs: Vec<Tab>,
    pub show_repo: bool,
    pub show_env: bool,
    pub repos: Vec<Opt>,
    pub envs: Vec<Opt>,
    pub q: String,
    pub rows: Vec<VarRow>,
}

pub struct ScopeOpt {
    pub value: &'static str,
    pub label: &'static str,
    pub selected: bool,
}

#[derive(Template)]
#[template(path = "variable_edit.html")]
pub struct VariableEdit {
    pub errors: Errors,
    pub existing: bool,
    pub key: String,
    pub value: String,
    pub secured: bool,
    pub scopes: Vec<ScopeOpt>,
    pub repo: String,
    pub env: String,
    pub back_href: String,
    pub delete_href: Option<String>,
}

#[derive(Template)]
#[template(path = "delete_confirm.html")]
pub struct DeleteConfirm {
    pub errors: Errors,
    pub scope: &'static str,
    pub scope_label: String,
    pub repo: String,
    pub env: String,
    pub key: String,
    pub back_href: String,
}

#[derive(Template)]
#[template(path = "account.html")]
pub struct Account {
    pub notice: Option<Notice>,
    pub done: Option<Confirmation>,
    pub pw_errors: Errors,
    pub codes_errors: Errors,
    pub totp_errors: Errors,
    pub username: String,
    pub role: &'static str,
    pub codes_left: u8,
    pub low_codes: bool,
}

pub struct AuditRow {
    pub time: String,
    pub actor: String,
    pub action: String,
    pub detail: String,
    pub outcome: &'static str,
}

#[derive(Template)]
#[template(path = "audit.html")]
pub struct Audit {
    pub actor: String,
    pub action: String,
    pub from: String,
    pub to: String,
    pub rows: Vec<AuditRow>,
    pub shown: usize,
}

#[derive(Template)]
#[template(path = "runners.html")]
pub struct Runners {
    pub done: Option<Confirmation>,
    pub can_write: bool,
    pub rows: Vec<RunnerView>,
}

pub struct RunnerView {
    pub name: String,
    pub kind: &'static str,
    pub serial: Option<String>,
    pub expires: Option<String>,
    pub scope: String,
    pub last_seen: Option<String>,
    pub status: &'static str,
    pub unverified: bool,
    pub token_href: String,
    /// `None` for a revoked identity.
    pub revoke_href: Option<String>,
}

/// An identity in the token form's list.
pub struct NameOpt {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

#[derive(Template)]
#[template(path = "runner_token.html")]
pub struct RunnerTokenForm {
    pub errors: Errors,
    pub for_new: bool,
    pub names: Vec<NameOpt>,
    pub new_name: String,
    pub kinds: Vec<ScopeOpt>,
    pub ttls: Vec<ScopeOpt>,
}

#[derive(Template)]
#[template(path = "runner_token_shown.html")]
pub struct RunnerTokenShown {
    pub name: String,
    pub token: zeroize::Zeroizing<String>,
    pub expires: String,
    pub valid_for: &'static str,
    pub server: String,
    pub pin: String,
}

#[derive(Template)]
#[template(path = "runner_revoke_confirm.html")]
pub struct RunnerRevokeConfirm {
    pub name: String,
}

#[derive(Template)]
#[template(path = "sealed.html")]
pub struct Sealed {
    pub heading: &'static str,
    pub lead: &'static str,
    pub cmd: &'static str,
}

#[derive(Template)]
#[template(path = "error.html")]
pub struct ErrorPage {
    pub centered: bool,
    pub heading: &'static str,
    pub notice: Option<Notice>,
    pub link: Option<Link>,
}
