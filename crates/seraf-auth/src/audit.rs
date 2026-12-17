//! Audit records. Details are fixed `key=value` texts; secrets never go in.

use std::fmt::{self, Write as _};

use crate::session::SessionId;
use crate::types::Username;

/// Who did it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    /// A command run inside the container.
    Container,
    /// A signed-in user.
    User(Username),
    /// Nobody is signed in.
    Anonymous,
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Container => f.write_str("container"),
            Self::User(u) => write!(f, "user:{u}"),
            Self::Anonymous => f.write_str("anonymous"),
        }
    }
}

/// Whether the action went through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// Done.
    Success,
    /// Refused.
    Denied,
    /// Failed for another reason.
    Error,
}

impl AuditOutcome {
    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

/// An entry to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Unix seconds.
    pub at: i64,
    /// Who.
    pub actor: Actor,
    /// What (see [`action`]).
    pub action: &'static str,
    /// Result.
    pub outcome: AuditOutcome,
    /// Fixed `key=value` text built with [`Detail`].
    pub detail: String,
}

/// An entry as read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Row id.
    pub id: i64,
    /// Unix seconds.
    pub at: i64,
    /// Rendered actor.
    pub actor: String,
    /// Action name.
    pub action: String,
    /// Result.
    pub outcome: AuditOutcome,
    /// Detail text.
    pub detail: String,
}

/// Action names from ADR 0020.
pub mod action {
    /// A sign-in attempt.
    pub const LOGIN: &str = "ui.login";
    /// Sign-out.
    pub const LOGOUT: &str = "ui.logout";
    /// Password, TOTP key and codes saved.
    pub const SETUP_COMPLETE: &str = "ui.setup.complete";
    /// A wrong code during TOTP setup.
    pub const TOTP_CONFIRM: &str = "ui.totp.confirm";
    /// A new TOTP key replaced the old one.
    pub const TOTP_REENROLL: &str = "ui.totp.reenroll";
    /// A new set of recovery codes.
    pub const RECOVERY_ISSUE: &str = "ui.recovery_codes.issue";
    /// The user confirmed saving the codes.
    pub const RECOVERY_CONFIRM: &str = "ui.recovery_codes.confirm";
    /// A password change.
    pub const PASSWORD_CHANGE: &str = "ui.password.change";
    /// A step-up attempt.
    pub const REAUTH: &str = "ui.reauth";
    /// A user ended their other sessions.
    pub const SESSIONS_REVOKE: &str = "ui.sessions.revoke";
    /// A CSRF, origin or permission failure with a session.
    pub const REQUEST_DENIED: &str = "ui.request.denied";
    /// A variable was set.
    pub const VARIABLE_SET: &str = "variable.set";
    /// A variable was deleted.
    pub const VARIABLE_DELETE: &str = "variable.delete";
    /// An operator created an identity in the UI. The store's own entry says `container`.
    pub const RUNNER_CREATE: &str = "ui.runner.create";
    /// The token step of a new runner failed in the UI, so the identity that request had
    /// just created was removed again. The store's own entry says `container`.
    pub const RUNNER_CREATE_ROLLBACK: &str = "ui.runner.create.rollback";
    /// An operator created an enrollment token in the UI (its id, never the token).
    pub const RUNNER_TOKEN: &str = "ui.runner.token";
    /// An operator revoked an identity in the UI.
    pub const RUNNER_REVOKE: &str = "ui.runner.revoke";
    /// A repository was created.
    pub const REPOSITORY_CREATE: &str = "repository.create";
    /// An environment was created.
    pub const ENVIRONMENT_CREATE: &str = "environment.create";
    /// Container: user added.
    pub const USER_ADD: &str = "user.add";
    /// Container: user reset.
    pub const USER_RESET: &str = "user.reset";
    /// Container: role changed.
    pub const USER_ROLE: &str = "user.role";
    /// Container: user disabled.
    pub const USER_DISABLE: &str = "user.disable";
    /// Container: user enabled.
    pub const USER_ENABLE: &str = "user.enable";
    /// Container: user removed.
    pub const USER_REMOVE: &str = "user.remove";
    /// Container: sessions revoked.
    pub const SESSIONS_REVOKE_CMD: &str = "sessions.revoke";
}

/// Builds a detail text. Values outside `[A-Za-z0-9._:/-]` become `?`.
#[derive(Debug, Default)]
pub struct Detail {
    text: String,
    ua: Option<String>,
}

impl Detail {
    /// An empty detail.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn sep(&mut self) {
        if !self.text.is_empty() {
            self.text.push(' ');
        }
    }

    /// Adds `key=value` with the value sanitized and cut to 64 characters.
    #[must_use]
    pub fn kv(mut self, key: &str, value: &str) -> Self {
        self.sep();
        self.text.push_str(key);
        self.text.push('=');
        for c in value.chars().take(64) {
            let ok = c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-');
            self.text.push(if ok { c } else { '?' });
        }
        self
    }

    /// Adds `key=<number>`.
    #[must_use]
    pub fn num(mut self, key: &str, value: u64) -> Self {
        self.sep();
        let _ = write!(self.text, "{key}={value}");
        self
    }

    /// Adds the peer uid.
    #[must_use]
    pub fn peer(self, uid: Option<u32>) -> Self {
        match uid {
            Some(u) => self.num("peer", u64::from(u)),
            None => self.kv("peer", "none"),
        }
    }

    /// Adds the first 8 hex characters of the session id.
    #[must_use]
    pub fn session(self, id: &SessionId) -> Self {
        let short = id.short();
        self.kv("session", &short)
    }

    /// Adds the user agent, written last as `ua=`. Everything outside `[A-Za-z0-9._-]`
    /// is percent-encoded, so client text cannot add fields. At most 96 input characters.
    #[must_use]
    pub fn ua(mut self, ua: Option<&str>) -> Self {
        self.ua = ua.map(|ua| {
            let mut out = String::new();
            for c in ua.chars().take(96) {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    out.push(c);
                } else {
                    let mut buf = [0_u8; 4];
                    for b in c.encode_utf8(&mut buf).bytes() {
                        let _ = write!(out, "%{b:02X}");
                    }
                }
            }
            out
        });
        self
    }

    /// The finished text.
    #[must_use]
    pub fn build(mut self) -> String {
        if let Some(ua) = self.ua.take() {
            self.sep();
            self.text.push_str("ua=");
            self.text.push_str(&ua);
        }
        self.text
    }
}
