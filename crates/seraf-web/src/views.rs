//! Askama templates and the data they show. Every value is escaped by askama; the only
//! unescaped insertion is a fragment that another template already rendered.

use askama::Template;
use askama::filters::Safe;

use crate::valuefield::ValueField;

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
    pub settings: bool,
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
    pub body: String,
    pub link: Option<Link>,
    /// The texts of the warnings of the checks on the value just saved (ADR 0026).
    pub warnings: Vec<&'static str>,
}

/// A time shown as its UTC day, with the minute in `title` and the machine form in `datetime`.
pub struct Stamp {
    /// `2023-11-08T16:20Z`.
    pub datetime: String,
    /// `2023-11-08 16:20 UTC`.
    pub title: String,
    /// `2023-11-08`.
    pub day: String,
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

/// A state badge: Disabled, Expired, "Expires in N" or nothing.
pub struct Badge {
    pub label: String,
    /// `soon`, `off`, `expired` or empty.
    pub class: &'static str,
}

#[allow(clippy::struct_excessive_bools)] // what the template shows or hides
pub struct VarRow {
    pub name: String,
    /// What the Value column shows; `None` is the mask.
    pub value: Option<String>,
    /// The stored value is damaged: a badge instead of the value.
    pub damaged: bool,
    /// `text`, `multiline`, `file` or `file .jks`.
    pub format_tag: String,
    pub secured: bool,
    pub created: Stamp,
    pub updated: Stamp,
    pub scope_label: String,
    pub scope: &'static str,
    pub repo: String,
    pub env: String,
    pub badge: Option<Badge>,
    pub expires: Option<String>,
    pub view_href: String,
    pub edit_href: String,
    pub delete_href: String,
    pub disable_href: String,
    /// The Disable link: an enabled, unexpired variable.
    pub can_disable: bool,
    /// The Enable button: a disabled variable.
    pub can_enable: bool,
}

/// One link of the state filter.
pub struct StateLink {
    pub label: &'static str,
    /// `None` while the states cannot be told (the access data failed its check).
    pub count: Option<usize>,
    pub href: String,
    pub current: bool,
}

/// The notice above the list about expiring variables.
pub struct ExpiryNotice {
    pub lead: String,
    pub link_href: String,
    pub link_label: &'static str,
    /// `warn` for the banner, empty for "Showing ...".
    pub class: &'static str,
}

#[derive(Template)]
#[template(path = "variables.html")]
#[allow(clippy::struct_excessive_bools)] // what the template shows or hides
pub struct Variables {
    pub notice: Option<Notice>,
    /// The access data failed its integrity check: no states, no counts, no Enable or Disable.
    pub access_failed: bool,
    pub expiry_notice: Option<ExpiryNotice>,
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
    pub state: &'static str,
    pub states: Vec<StateLink>,
    pub caption: &'static str,
    pub rows: Vec<VarRow>,
}

pub struct ScopeOpt {
    pub value: &'static str,
    pub label: &'static str,
    pub selected: bool,
}

/// What an edit form was opened at, so that a save cannot replace a newer value unseen.
#[derive(Clone)]
pub struct Opened {
    pub version: u32,
    /// When the variable was created: one deleted and created again starts over at version 1.
    pub created: i64,
    /// The variable's target and name as a query string: the rest means nothing for another.
    pub variable: String,
}

/// The note section of the edit form.
pub struct NoteField {
    /// What the field holds.
    pub text: String,
    /// The count shown with it: as the script counts, and the server decides.
    pub count: usize,
    /// The stored note is damaged: a notice, and the field is empty.
    pub damaged: bool,
    /// What was typed, below the stored note: the note was changed after the form was opened.
    pub typed: Option<String>,
    /// The revision of the note the form was opened at; `None` for a variable that is not
    /// stored.
    pub was: Option<u32>,
}

#[derive(Template)]
#[template(path = "variable_edit.html")]
#[allow(clippy::struct_excessive_bools)] // what the template shows or hides
pub struct VariableEdit {
    pub errors: Errors,
    /// The lifetime cannot be changed now (the access data failed its integrity check): its
    /// controls are disabled and the form carries no lifetime.
    pub locked: bool,
    /// What the form was loaded with, so that a save sends only what the user changed.
    pub was: Option<WasFields>,
    /// The variable and version the form was opened at; `None` for a new variable.
    pub opened: Option<Opened>,
    pub existing: bool,
    pub key: String,
    /// The value cannot be replaced: this text instead of Format, Value and Secured.
    pub no_value: Option<&'static str>,
    pub note: NoteField,
    /// The Format radio buttons and the value control.
    pub vf: ValueField,
    pub secured: bool,
    pub enabled: bool,
    /// `none`, `30`, `90`, `365` or `custom`.
    pub expiry: &'static str,
    pub expiry_date: String,
    pub expiry_time: String,
    pub reminders: Vec<ReminderOpt>,
    /// The Lifetime section is open: an expiry is set, it has an error, or it is locked.
    pub life_open: bool,
    /// The lifetime in one line, shown while the section is folded.
    pub life_line: String,
    /// `global`, `repository` or `environment`.
    pub scope: &'static str,
    /// The page of the variable that has the name of a refused Add.
    pub taken_href: Option<String>,
    /// Where the variable is, in words.
    pub place: String,
    pub scopes: Vec<ScopeOpt>,
    pub repo: String,
    pub env: String,
    pub back_href: String,
    pub delete_href: Option<String>,
}

/// The lifetime as the form was loaded, in the hidden fields `enabled_was`, `expiry_was` and
/// `reminders_was`.
pub struct WasFields {
    /// `on` or `off`.
    pub enabled: &'static str,
    /// The expiry in Unix seconds, or empty for none.
    pub expiry: String,
    /// The reminder days, longest first, separated by commas.
    pub reminders: String,
}

/// One reminder checkbox.
pub struct ReminderOpt {
    pub days: u32,
    pub label: &'static str,
    pub checked: bool,
}

/// One reminder line on the variable page.
pub struct ReminderLine {
    pub text: String,
}

pub struct HistoryRow {
    pub time: String,
    pub actor: String,
    pub event: String,
    pub detail: String,
}

#[derive(Template)]
#[template(path = "variable_detail.html")]
#[allow(clippy::struct_excessive_bools)] // what the template shows or hides
pub struct VariableDetail {
    pub notice: Option<Notice>,
    /// The state cannot be told: the access data failed its integrity check.
    pub unknown: bool,
    pub name: String,
    pub scope_label: String,
    pub back_href: String,
    pub can_write: bool,
    pub edit_href: String,
    pub disable_href: String,
    pub can_disable: bool,
    pub can_enable: bool,
    pub scope: &'static str,
    pub repo: String,
    pub env: String,
    pub value: Option<String>,
    /// The stored value is damaged: a badge instead of it, and what to do about it.
    pub damaged: Option<String>,
    /// The value is a File: its content is never shown.
    pub is_file: bool,
    /// The value is shown as a block (plain Multiline).
    pub is_block: bool,
    /// `Text`, `Multiline text` or `File`.
    pub format_label: &'static str,
    pub file_name: Option<String>,
    /// `27 lines · 1742 bytes`; `None` where no size may be shown.
    pub size: Option<String>,
    /// The runner command of a File.
    pub runner_command: Option<String>,
    pub created: String,
    pub updated: String,
    pub secured: bool,
    pub enabled: bool,
    pub badge: Option<Badge>,
    pub expires: Option<String>,
    pub reminders: Vec<ReminderLine>,
    pub runners_see: &'static str,
    /// The note, if the variable has one that can be read.
    pub note: Option<String>,
    /// The notice for a damaged note; its presence is the state.
    pub note_damaged: Option<String>,
    /// `None` for a role without access to the audit log.
    pub history: Option<Vec<HistoryRow>>,
}

#[derive(Template)]
#[template(path = "disable_confirm.html")]
pub struct DisableConfirm {
    pub errors: Errors,
    pub scope: &'static str,
    pub repo: String,
    pub env: String,
    pub key: String,
    pub back_href: String,
}

/// The state of a variable as hidden fields.
pub struct SeenFields {
    pub version: u32,
    pub created: i64,
    /// The revision of the note.
    pub note: u32,
    pub was: WasFields,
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
    /// What the page was opened at; `None` if there is no such variable.
    pub seen: Option<SeenFields>,
    /// The variable's page, next to the refusal that asks to check it.
    pub view_href: Option<String>,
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

/// A banner above the Settings page: the outcome of the last action.
pub struct Flash {
    pub ok: bool,
    pub title: String,
    pub body: String,
}

/// The "Last delivery failed" banner.
pub struct FailedBanner {
    /// `YYYY-MM-DD HH:MM`, UTC.
    pub time: String,
    /// `HTTP 503`, or the fixed reason code.
    pub why: String,
}

pub struct LastDelivery {
    pub delivered: bool,
    pub time: String,
    pub http: Option<String>,
    /// Only when there is no HTTP status.
    pub reason: Option<String>,
    /// `2026-12-18 09:01 UTC (attempt 2 of 6)`.
    pub next: Option<String>,
}

pub struct DeliveryView {
    pub time: String,
    pub event: String,
    pub delivered: bool,
    pub http: Option<String>,
}

#[derive(Template)]
#[template(path = "settings.html")]
pub struct SettingsPage {
    pub failed: Option<FailedBanner>,
    pub flash: Option<Flash>,
    pub errors: Errors,
    /// The saved URL as shown: the origin, the path hidden. `None`: no webhook.
    pub saved_url: Option<String>,
    pub enabled: bool,
    pub internal_allowed: bool,
    pub configured: bool,
    pub key_id: String,
    pub last: Option<LastDelivery>,
    pub recent: Vec<DeliveryView>,
}

/// The answer to the POST that made or rotated the signing secret: the only place it is shown.
#[derive(Template)]
#[template(path = "webhook_secret_shown.html")]
pub struct WebhookSecretShown {
    pub secret: zeroize::Zeroizing<String>,
    pub key_id: String,
    pub rotated: bool,
    /// The first save made the webhook, but the switch could not be set: it is on.
    pub switch_failed: bool,
}
