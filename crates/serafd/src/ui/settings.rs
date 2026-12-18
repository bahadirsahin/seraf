//! The UI's webhook settings, on top of the store: [`StoreSettings`] implements
//! `seraf_web::SettingsStore` (ADR 0024).
//!
//! What this adapter guarantees:
//!
//! - **Internal targets stay off.** A save passes `allow_internal = false`, so the store
//!   switches the flag off when the URL changes and keeps it when the URL is the same. No
//!   method here can turn it on; only `serafd webhook set --allow-internal` can.
//! - **A URL is validated before it is written**, with the same rules and address checks as
//!   `serafd webhook set` (`https` only, no user information, no numeric host forms, no
//!   blocked literal address). The URL field is write-only: the UI never reads the full URL
//!   back, and an empty field keeps the saved one (and its internal-targets flag).
//! - **The secret** reaches the caller only as the return value of the call that made it, in
//!   zeroizing memory. Nothing here logs a URL, a path or a secret.
//! - Every write is attributed to the signed-in user, with the tunnel uid and the session id
//!   in the audit row's detail (`webhook.set`, `.enable`, `.disable`, `.rotate`, `.test`).

use std::sync::Arc;

use seraf_store::{
    AttemptOutcome, DeliveryRecord, MAX_ATTEMPTS, SealState, Store, StoreError, WebhookError,
};
use seraf_web::{
    DeliveryRow, IssuedSecret, NextAttempt, RECENT_SHOWN, Saved, SettingsError, SettingsStore,
    SettingsView, TestResult, UiActor, UrlProblem, WebhookConfig,
};
use tracing::error;
use zeroize::Zeroizing;

use crate::webhook::address::{self, Host, Policy, UrlError};
use crate::webhook::{Service, TestOutcome, Unavailable};

/// The UI's window onto the webhook settings of the shared store.
pub struct StoreSettings {
    store: Arc<Store>,
    /// The delivery service, for "Send test". Without one (a daemon that does not deliver)
    /// the test is refused.
    service: Option<Arc<Service>>,
}

impl StoreSettings {
    /// Wraps the one store `serafd` has open and, if it delivers, its webhook service.
    #[must_use]
    pub const fn new(store: Arc<Store>, service: Option<Arc<Service>>) -> Self {
        Self { store, service }
    }

    fn require_open(&self) -> Result<(), SettingsError> {
        match self.store.state() {
            SealState::Unsealed => Ok(()),
            SealState::Sealed | SealState::Uninitialized => Err(SettingsError::Sealed),
        }
    }
}

/// The store's actor with the session detail; a detail that cannot be built fails the
/// request, so no change is written without its attribution.
fn acting_of(who: &UiActor) -> Result<seraf_store::Acting<'_>, SettingsError> {
    super::acting(who).map_err(|e| {
        error!("the UI cannot build the audit detail: {e}");
        SettingsError::Unavailable
    })
}

fn store_failure(e: &StoreError) -> SettingsError {
    match e {
        StoreError::Sealed | StoreError::NotInitialized => SettingsError::Sealed,
        // The text names no URL, secret or value (see StoreError).
        other => {
            error!("the UI's webhook call failed: {other}");
            SettingsError::Unavailable
        }
    }
}

fn webhook_failure(e: &WebhookError) -> SettingsError {
    match e {
        WebhookError::NotConfigured => SettingsError::NotConfigured,
        WebhookError::Store(s) => store_failure(s),
        WebhookError::UrlLength => SettingsError::Url(UrlProblem::Form),
        other => {
            error!("the UI's webhook call failed: {other}");
            SettingsError::Unavailable
        }
    }
}

fn url_problem(e: &UrlError) -> UrlProblem {
    match e {
        UrlError::Form => UrlProblem::Form,
        UrlError::Scheme | UrlError::PlainHttp => UrlProblem::NotHttps,
        UrlError::UserInfo => UrlProblem::UserInfo,
        UrlError::Fragment => UrlProblem::Fragment,
        UrlError::Host => UrlProblem::Host,
        UrlError::Port => UrlProblem::Port,
        UrlError::Path => UrlProblem::Path,
    }
}

/// The URL rules, with internal targets not allowed (the only way the UI sets a URL), and the
/// check of a literal address. Names are resolved and checked again at every send.
fn validate(url: &str) -> Result<(), UrlProblem> {
    let target = address::parse(url, false).map_err(|e| url_problem(&e))?;
    if let Host::Ip(ip) = &target.host {
        address::check_all(&[*ip], Policy::new(false))
            .map_err(|_| UrlProblem::Blocked(target.host.text()))?;
    }
    Ok(())
}

fn row(r: &DeliveryRecord) -> DeliveryRow {
    DeliveryRow {
        at: r.created_at,
        event: r.event.clone(),
        subject: r.subject.clone(),
        delivered: r.outcome == AttemptOutcome::Delivered,
        http_status: r.http_status,
        reason: r.error.clone(),
    }
}

impl SettingsStore for StoreSettings {
    fn view(&self) -> Result<SettingsView, SettingsError> {
        self.require_open()?;
        let view = self.store.webhook_view().map_err(|e| store_failure(&e))?;
        // The store redacts the URL: origin and a marker for the hidden path and query.
        let display = self
            .store
            .webhook_url_display()
            .map_err(|e| store_failure(&e))?;
        let webhook = view.zip(display).map(|(v, url_display)| WebhookConfig {
            url_display,
            enabled: v.enabled,
            allow_internal: v.allow_internal,
            key_id: v.key_id,
        });
        let status = self.store.webhook_status().map_err(|e| store_failure(&e))?;
        let history = self
            .store
            .deliveries(RECENT_SHOWN)
            .map_err(|e| store_failure(&e))?;
        let last = history.first().map(row);
        // `next_attempts` is the attempts the owning notice has made: the next is one more.
        let next = status.next_attempt_at.map(|at| NextAttempt {
            at,
            attempt: status.next_attempts.map(|n| n.saturating_add(1)),
            max_attempts: MAX_ATTEMPTS,
        });
        Ok(SettingsView {
            webhook,
            last,
            next,
            recent: history.iter().map(row).collect(),
        })
    }

    fn save(
        &self,
        actor: &UiActor,
        url: Option<&str>,
        enabled: bool,
    ) -> Result<Saved, SettingsError> {
        self.require_open()?;
        let current = self
            .store
            .webhook_view()
            .map_err(|e| store_failure(&e))?
            .map(|v| v.enabled);
        let mut secret = None;
        let mut internal_cleared = false;
        let mut url_saved = false;
        let mut now_enabled = current;
        match url {
            // An empty field keeps the saved URL, its secret and "internal targets": no
            // `webhook_set_as` call at all (the store refuses an empty URL).
            None => {
                if current.is_none() {
                    return Err(SettingsError::Url(UrlProblem::Missing));
                }
            }
            Some(url) => {
                validate(url).map_err(SettingsError::Url)?;
                // `false`: the UI never allows internal targets, and the store switches them
                // off when the URL changes.
                let set = self
                    .store
                    .webhook_set_as(acting_of(actor)?, url, false)
                    .map_err(|e| webhook_failure(&e))?;
                url_saved = true;
                now_enabled = Some(set.view.enabled);
                internal_cleared = set.internal_cleared;
                secret = set.secret.map(|s| IssuedSecret {
                    secret: Zeroizing::new(s.expose().to_owned()),
                    key_id: s.key_id().to_owned(),
                });
            }
        }
        let mut switch_failed = false;
        if now_enabled != Some(enabled) {
            let switched = acting_of(actor).and_then(|acting| {
                self.store
                    .webhook_set_enabled_as(acting, enabled)
                    .map_err(|e| webhook_failure(&e))
            });
            if let Err(e) = switched {
                // The URL (and a new secret) was already written: the answer must say so,
                // and a new secret must not be lost with the error.
                if !url_saved {
                    return Err(e);
                }
                switch_failed = true;
            }
        }
        Ok(Saved {
            secret,
            internal_cleared,
            switch_failed,
        })
    }

    fn rotate(&self, actor: &UiActor) -> Result<IssuedSecret, SettingsError> {
        self.require_open()?;
        let s = self
            .store
            .webhook_rotate_as(acting_of(actor)?)
            .map_err(|e| webhook_failure(&e))?;
        Ok(IssuedSecret {
            secret: Zeroizing::new(s.expose().to_owned()),
            key_id: s.key_id().to_owned(),
        })
    }

    fn test(&self, actor: &UiActor) -> Result<TestResult, SettingsError> {
        self.require_open()?;
        let Some(service) = &self.service else {
            error!("the UI cannot send a webhook test: this daemon has no delivery service");
            return Err(SettingsError::Unavailable);
        };
        // The attempt is attributed to the user, with the tunnel uid and the session.
        match service.test(&self.store, acting_of(actor)?) {
            TestOutcome::Done {
                delivered: true, ..
            } => Ok(TestResult::Delivered),
            // The service's sentence is for the command line, never shown here: the fixed
            // reason code and status of this test only.
            TestOutcome::Done { reason, http, .. } => Ok(TestResult::Failed {
                reason: reason.map(str::to_owned),
                http_status: http,
            }),
            TestOutcome::TooSoon { wait_secs } => Ok(TestResult::TooSoon { wait_secs }),
            TestOutcome::Unavailable(Unavailable::NotConfigured) => {
                Err(SettingsError::NotConfigured)
            }
            TestOutcome::Unavailable(Unavailable::Sealed) => Err(SettingsError::Sealed),
            TestOutcome::Unavailable(Unavailable::Store(e)) => Err(store_failure(&e)),
        }
    }
}
