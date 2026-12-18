//! Shared state of the router.

use std::sync::Arc;

use seraf_auth::Authenticator;
use seraf_auth::clock::Clock;
use seraf_auth::store::{AuditReader, AuditSink};

use crate::runners::RunnerStore;
use crate::settings::SettingsStore;
use crate::vars::VariableStore;

/// Everything the handlers need. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    /// Sign-in, sessions and account changes.
    pub auth: Arc<Authenticator>,
    /// Variables.
    pub vars: Arc<dyn VariableStore>,
    /// Runner and personal identities (read-only).
    pub runners: Arc<dyn RunnerStore>,
    /// The webhook settings (admin only).
    pub settings: Arc<dyn SettingsStore>,
    /// Where the UI writes its own audit records (denials).
    pub audit: Arc<dyn AuditSink>,
    /// The audit log for the admin page.
    pub audit_reader: Arc<dyn AuditReader>,
    /// Time source.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppState(..)")
    }
}
