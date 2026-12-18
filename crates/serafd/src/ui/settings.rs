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
//!   in the audit row's detail (`webhook.set`, `.enable`, `.disable`, `.rotate`). A test
//!   message is attributed to the user's name (the delivery service takes an actor, not the
//!   detail).

use std::sync::Arc;

use seraf_store::{
    AttemptOutcome, DeliveryRecord, MAX_ATTEMPTS, SealState, Store, StoreError, WebhookError,
    WebhookView,
};
use seraf_web::{
    DeliveryRow, IssuedSecret, NextAttempt, RECENT_SHOWN, Saved, SettingsError, SettingsStore,
    SettingsView, TestResult, UiActor, UrlProblem, WebhookConfig,
};
use tracing::error;
use zeroize::Zeroizing;

use crate::webhook::address::{self, Host, Policy, UrlError};
use crate::webhook::{Service, TestOutcome, Unavailable};

/// How many attempts of the history are read: all that the store keeps, to count the
/// attempts of the newest notice.
const HISTORY: u32 = 200;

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

/// Whether `origin` is exactly `http(s)://host[:port]`.
fn clean_origin(origin: &str) -> bool {
    let Some(rest) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        return false;
    };
    !rest.is_empty()
        && !rest
            .chars()
            .any(|c| matches!(c, '/' | '?' | '#' | '@' | ' ') || c.is_control())
}

/// The URL as `serafd webhook show` prints it: the origin, and a marker when a path or query
/// is hidden. The UI never has the full URL.
// TODO(lane-a): use Store::webhook_url_display()
fn url_display(v: &WebhookView) -> String {
    if !clean_origin(&v.origin) {
        // Not a clean `http(s)://host[:port]` (a stored value the store could not parse).
        return "(invalid URL)/*** (the path and query are hidden)".to_owned();
    }
    if v.path_hidden {
        format!("{}/*** (the path and query are hidden)", v.origin)
    } else {
        v.origin.clone()
    }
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

/// A retry is waiting, and which attempt it is: counted from the history of the newest
/// notice, assuming the retry is that notice's (a test is never retried).
// TODO(lane-a): use Store::webhook_delivery_state / WebhookStatus.next_attempts
fn next_attempt(next_at: Option<i64>, history: &[DeliveryRecord]) -> Option<NextAttempt> {
    next_at.map(|at| {
        let attempt = history
            .first()
            .filter(|l| l.outcome != AttemptOutcome::Delivered && l.event != "webhook.test")
            .and_then(|l| {
                let made = history.iter().filter(|h| h.event_id == l.event_id).count();
                u32::try_from(made).ok().map(|n| n.saturating_add(1))
            });
        NextAttempt {
            at,
            attempt,
            max_attempts: MAX_ATTEMPTS,
        }
    })
}

impl StoreSettings {
    /// What a failed test said: the fixed reason code and HTTP status of the attempt the
    /// service just recorded (the newest history row, if it is a test).
    // TODO(lane-a): read `reason` and `http` from TestOutcome::Done
    ///
    /// `before` is the event id of the newest row before the test was sent: a row that is
    /// still that one is an older attempt, not this test's, and gives no reason.
    fn test_failure(&self, before: Option<&str>) -> TestResult {
        let newest = self
            .store
            .deliveries(1)
            .ok()
            .and_then(|mut v| v.pop())
            .filter(|r| r.event == "webhook.test" && Some(r.event_id.as_str()) != before);
        TestResult::Failed {
            reason: newest.as_ref().and_then(|r| r.error.clone()),
            http_status: newest.and_then(|r| r.http_status),
        }
    }
}

impl SettingsStore for StoreSettings {
    fn view(&self) -> Result<SettingsView, SettingsError> {
        self.require_open()?;
        let webhook = self
            .store
            .webhook_view()
            .map_err(|e| store_failure(&e))?
            .map(|v| WebhookConfig {
                url_display: url_display(&v),
                enabled: v.enabled,
                allow_internal: v.allow_internal,
                key_id: v.key_id,
            });
        let status = self.store.webhook_status().map_err(|e| store_failure(&e))?;
        let history = self
            .store
            .deliveries(HISTORY)
            .map_err(|e| store_failure(&e))?;
        let last = history.first().map(row);
        let next = next_attempt(status.next_attempt_at, &history);
        Ok(SettingsView {
            webhook,
            last,
            next,
            recent: history
                .iter()
                .take(RECENT_SHOWN as usize)
                .map(row)
                .collect(),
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
        let before = self
            .store
            .deliveries(1)
            .ok()
            .and_then(|mut v| v.pop())
            .map(|r| r.event_id);
        match service.test(&self.store, &actor.actor) {
            TestOutcome::Done {
                delivered: true, ..
            } => Ok(TestResult::Delivered),
            // The service's sentence is for the command line, never shown here.
            TestOutcome::Done { .. } => Ok(self.test_failure(before.as_deref())),
            TestOutcome::TooSoon { wait_secs } => Ok(TestResult::TooSoon { wait_secs }),
            TestOutcome::Unavailable(Unavailable::NotConfigured) => {
                Err(SettingsError::NotConfigured)
            }
            TestOutcome::Unavailable(Unavailable::Sealed) => Err(SettingsError::Sealed),
            TestOutcome::Unavailable(Unavailable::Store(e)) => Err(store_failure(&e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seraf_auth::audit::Actor;
    use seraf_store::{Attempt, KdfParams, Passphrase, RecoveryKey};

    #[test]
    fn a_test_row_that_was_there_before_gives_no_reason() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        store
            .initialize(
                &Passphrase::from_bytes(b"a long enough test passphrase").unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let attempt = Attempt {
            outcome: AttemptOutcome::Failed,
            http_status: Some(503),
            error: Some("http-status"),
            retry_at: None,
        };
        store
            .record_test_as(&Actor::Container, "evt_OLD", &attempt)
            .unwrap();
        let settings = StoreSettings::new(Arc::clone(&store), None);
        // The newest row is the one that was there before the test: not this test's.
        assert_eq!(
            settings.test_failure(Some("evt_OLD")),
            TestResult::Failed {
                reason: None,
                http_status: None
            }
        );
        // A row that is new since then is this test's.
        assert_eq!(
            settings.test_failure(Some("evt_EARLIER")),
            TestResult::Failed {
                reason: Some("http-status".to_owned()),
                http_status: Some(503)
            }
        );
        assert_eq!(
            settings.test_failure(None),
            TestResult::Failed {
                reason: Some("http-status".to_owned()),
                http_status: Some(503)
            }
        );
    }
}
