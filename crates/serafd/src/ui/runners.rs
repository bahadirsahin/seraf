//! The UI's runner list, on top of the store's access API: [`StoreRunners`] implements
//! `seraf_web::RunnerStore`. Read-only.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use seraf_core::{IdentityKind, IdentityName};
use seraf_store::{AccessError, IdentityInfo, IdentityStatus, Pattern, Rule, Store};
use seraf_web::{RunnerKind, RunnerRow, RunnerScope, RunnerStatus, RunnerStore, RunnerStoreError};
use tracing::error;

/// The UI's window onto the shared store's identities and rules.
pub struct StoreRunners {
    store: Arc<Store>,
}

impl StoreRunners {
    /// Wraps the one store `serafd` has open.
    #[must_use]
    pub const fn new(store: Arc<Store>) -> Self {
        Self { store }
    }
}

fn map_err(e: &AccessError) -> RunnerStoreError {
    match e {
        AccessError::Sealed => RunnerStoreError::Sealed,
        other => {
            // The text has no secret in it (see AccessError).
            error!("the UI's access call failed: {other}");
            RunnerStoreError::Unavailable
        }
    }
}

fn pattern<T: AsRef<str>>(p: &Pattern<T>) -> String {
    match p {
        Pattern::Any => "*".to_owned(),
        Pattern::Exact(v) => v.as_ref().to_owned(),
    }
}

fn scope_of(rule: &Rule) -> RunnerScope {
    match rule {
        Rule::Global => RunnerScope::Global,
        Rule::Repository(r) => RunnerScope::Repository(pattern(r)),
        Rule::Environment {
            repository,
            environment,
            ..
        } => RunnerScope::Environment(pattern(repository), pattern(environment)),
    }
}

/// Lowercase hex of a certificate serial.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn row_of(i: &IdentityInfo, scopes: Vec<RunnerScope>) -> RunnerRow {
    RunnerRow {
        name: i.name.to_string(),
        kind: match i.kind {
            IdentityKind::Runner => RunnerKind::Runner,
            IdentityKind::Personal => RunnerKind::Personal,
        },
        status: match i.status {
            IdentityStatus::Pending => RunnerStatus::Pending,
            IdentityStatus::Active => RunnerStatus::Active,
            IdentityStatus::Revoked => RunnerStatus::Revoked,
        },
        serial: i.certificate_serial.as_ref().map(|s| hex(s)),
        certificate_not_after: i.certificate_not_after,
        last_seen_at: i.last_seen_at,
        verified: i.verified,
        scopes,
    }
}

impl RunnerStore for StoreRunners {
    fn list(&self) -> Result<Vec<RunnerRow>, RunnerStoreError> {
        // Two separate reads: an identity created or removed between them can show a
        // transient rule mismatch. Harmless.
        let mut identities = self.store.list_identities().map_err(|e| map_err(&e))?;
        let mut by_name: HashMap<IdentityName, Vec<RunnerScope>> = HashMap::new();
        for r in self.store.list_rules(None).map_err(|e| map_err(&e))? {
            by_name
                .entry(r.identity)
                .or_default()
                .push(scope_of(&r.rule));
        }
        identities.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        Ok(identities
            .into_iter()
            .map(|i| {
                let scopes = by_name.remove(&i.name).unwrap_or_default();
                row_of(&i, scopes)
            })
            .collect())
    }
}
