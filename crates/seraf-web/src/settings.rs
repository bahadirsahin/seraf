//! The UI's view of the expiry webhook settings (ADR 0024): the URL, the switch, the signing
//! secret and the delivery history.
//!
//! The signing secret leaves the store only as [`IssuedSecret`], the answer to a save that
//! created the webhook or to a rotation, and only the page that answers that POST shows it.
//! The UI can never turn "internal targets" on: [`SettingsStore::save`] takes no such flag, and
//! a changed URL switches it off.

use zeroize::Zeroizing;

use crate::runners::UiActor;

/// What is stored of the webhook. The URL may carry a token in its path or query, so the UI
/// never has it: only the origin and a marker that the rest is hidden, as `serafd webhook
/// show` prints it. The secret is not here, only its key id.
#[derive(Debug)]
pub struct WebhookConfig {
    /// `scheme://host[:port]/*** (the path and query are hidden)`; the origin alone if the URL
    /// has no path or query.
    pub url_display: String,
    /// Whether deliveries are switched on.
    pub enabled: bool,
    /// Whether private addresses are allowed as targets. Read-only here: only the container
    /// sets it.
    pub allow_internal: bool,
    /// The first 8 hex characters that identify the current secret.
    pub key_id: String,
}

/// One delivery attempt, for the history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRow {
    /// When, Unix seconds.
    pub at: i64,
    /// `variable.expiring`, `variable.expired` or `webhook.test`.
    pub event: String,
    /// What it was about, such as `API_BASE_URL, 7 days`.
    pub subject: String,
    /// Whether the receiver accepted it.
    pub delivered: bool,
    /// The HTTP status of the answer, if there was one.
    pub http_status: Option<u16>,
    /// A fixed reason code for a failure (never a response body or an address).
    pub reason: Option<String>,
}

/// A retry that is waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextAttempt {
    /// When, Unix seconds.
    pub at: i64,
    /// Which attempt it will be, when known.
    pub attempt: Option<u32>,
    /// How many attempts a notice gets (the store's limit).
    pub max_attempts: u32,
}

/// Everything the Settings page shows.
#[derive(Debug)]
pub struct SettingsView {
    /// The webhook, if one is set.
    pub webhook: Option<WebhookConfig>,
    /// The newest attempt.
    pub last: Option<DeliveryRow>,
    /// The retry that is waiting, if any.
    pub next: Option<NextAttempt>,
    /// The newest attempts, newest first.
    pub recent: Vec<DeliveryRow>,
}

/// How many attempts of the history the page lists.
pub const RECENT_SHOWN: u32 = 20;

/// A signing secret just made. Shown once, by the response that carries it. In zeroizing
/// memory, and `Debug` hides it.
pub struct IssuedSecret {
    /// `whsec_` and base64.
    pub secret: Zeroizing<String>,
    /// The key id receivers see in `seraf-key-id`.
    pub key_id: String,
}

impl std::fmt::Debug for IssuedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedSecret")
            .field("secret", &"[REDACTED]")
            .field("key_id", &self.key_id)
            .finish()
    }
}

/// What a save did.
#[derive(Debug)]
pub struct Saved {
    /// The secret, if this save created the webhook.
    pub secret: Option<IssuedSecret>,
    /// Whether "internal targets" was switched off because the URL changed.
    pub internal_cleared: bool,
    /// The URL was saved (and the webhook created, if new) but the switch could not be set
    /// as asked.
    pub switch_failed: bool,
}

/// Which URL rule a form value broke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlProblem {
    /// The field was empty and there is no saved URL to keep.
    Missing,
    /// Empty, too long, or not plain ASCII.
    Form,
    /// Not `https://`, or `http://` (which only internal targets may use).
    NotHttps,
    /// A user name or password in the URL.
    UserInfo,
    /// A `#` part.
    Fragment,
    /// A host that is neither a DNS name nor a canonical address.
    Host,
    /// A port that is not 1 to 65535.
    Port,
    /// A path or query that cannot be sent.
    Path,
    /// A literal address that is not allowed. Holds the host as typed, never the path.
    Blocked(String),
}

/// Why the store refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SettingsError {
    /// The store is sealed.
    #[error("the store is sealed")]
    Sealed,
    /// No webhook is set.
    #[error("no webhook is set")]
    NotConfigured,
    /// The URL breaks a rule.
    #[error("the URL is not allowed")]
    Url(UrlProblem),
    /// Any other failure.
    #[error("the store is unavailable")]
    Unavailable,
}

/// What `Send test` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestResult {
    /// The receiver accepted it.
    Delivered,
    /// It was not delivered. The reason is the fixed code of the history (`timeout`,
    /// `http-status`, ...), if one was recorded: no free text, no URL.
    Failed {
        /// The fixed reason code.
        reason: Option<String>,
        /// The HTTP status, if the receiver answered.
        http_status: Option<u16>,
    },
    /// The last test was less than ten seconds ago.
    TooSoon {
        /// Seconds to wait.
        wait_secs: u64,
    },
}

/// Synchronous access to the webhook settings. The UI calls it on blocking threads, and only
/// for a session that holds `Permission::Settings`.
///
/// The store writes the audit row of each change, with `actor` as the actor (and the tunnel
/// peer and session in its detail): the scheme, host and port of the URL only, never its path
/// or query, and never the secret.
pub trait SettingsStore: Send + Sync {
    /// The webhook and its delivery state.
    fn view(&self) -> Result<SettingsView, SettingsError>;
    /// Sets the URL and the switch. `url` is `None` when the field was empty: the saved URL
    /// (and "internal targets") stay, and only the switch is applied; with no saved URL that
    /// is [`UrlProblem::Missing`]. A typed URL is checked against the rules of ADR 0024, with
    /// internal targets not allowed, and replaces the saved one; that switches "internal
    /// targets" off. The first save creates the webhook and its secret, and returns the secret.
    fn save(
        &self,
        actor: &UiActor,
        url: Option<&str>,
        enabled: bool,
    ) -> Result<Saved, SettingsError>;
    /// Replaces the signing secret: the old one stops working at once. Returns the new one.
    fn rotate(&self, actor: &UiActor) -> Result<IssuedSecret, SettingsError>;
    /// Sends a `webhook.test` message and says what happened. At most once every 10 seconds.
    fn test(&self, actor: &UiActor) -> Result<TestResult, SettingsError>;
}

#[cfg(any(test, feature = "test-util"))]
pub use memory::{FAKE_ROTATED_SECRET, FAKE_SECRET, MemorySettings};

#[cfg(any(test, feature = "test-util"))]
mod memory {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use zeroize::Zeroizing;

    use super::{
        DeliveryRow, IssuedSecret, NextAttempt, Saved, SettingsError, SettingsStore, SettingsView,
        TestResult, UiActor, UrlProblem, WebhookConfig,
    };

    /// The secret the first save makes. It has `+` and `/` in it, as real ones may. Tests look
    /// for it in places it must not be.
    pub const FAKE_SECRET: &str = "whsec_7Qx2M9XD4TPAh3Rw8YNc2VBe+5ZJ6LFa/9QpT0nKd1s=";
    /// The secret a rotation makes.
    pub const FAKE_ROTATED_SECRET: &str = "whsec_Nn4cK8dW1yRu7TfB3mHs0VxZ/6aPq2Lj+5GeD9oIt8c=";
    const KEY_ID: &str = "3f9a2c1e";
    const ROTATED_KEY_ID: &str = "a81d04c7";

    /// A webhook in memory, for tests. It checks only that the URL starts with `https://`.
    pub struct MemorySettings {
        state: Mutex<State>,
    }

    struct State {
        webhook: Option<(String, bool, bool, String)>,
        last: Option<DeliveryRow>,
        next: Option<NextAttempt>,
        recent: Vec<DeliveryRow>,
        fail: Option<SettingsError>,
        fail_enabled: bool,
        test: Option<TestResult>,
        log: Vec<String>,
    }

    impl Default for MemorySettings {
        fn default() -> Self {
            Self::new()
        }
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl MemorySettings {
        /// No webhook set.
        #[must_use]
        pub fn new() -> Self {
            Self {
                state: Mutex::new(State {
                    webhook: None,
                    last: None,
                    next: None,
                    recent: Vec::new(),
                    fail: None,
                    fail_enabled: false,
                    test: None,
                    log: Vec::new(),
                }),
            }
        }

        /// Back to no webhook, no history, no failure.
        pub fn reset(&self) {
            *lock(&self.state) = Self::new()
                .state
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner);
        }

        /// Sets the webhook: URL, switch, "internal targets" and key id.
        pub fn set_webhook(&self, url: &str, enabled: bool, allow_internal: bool, key_id: &str) {
            lock(&self.state).webhook =
                Some((url.to_owned(), enabled, allow_internal, key_id.to_owned()));
        }

        /// Sets the delivery state the page shows.
        pub fn set_deliveries(
            &self,
            last: Option<DeliveryRow>,
            next: Option<NextAttempt>,
            recent: Vec<DeliveryRow>,
        ) {
            let mut s = lock(&self.state);
            s.last = last;
            s.next = next;
            s.recent = recent;
        }

        /// Makes every call fail (or work again with `None`).
        pub fn set_error(&self, e: Option<SettingsError>) {
            lock(&self.state).fail = e;
        }

        /// Makes the switch step of a first save fail: the webhook is made enabled.
        pub fn set_enabled_fails(&self, on: bool) {
            lock(&self.state).fail_enabled = on;
        }

        /// What the next `test` answers (default: delivered).
        pub fn set_test_result(&self, r: Option<TestResult>) {
            lock(&self.state).test = r;
        }

        /// What the write calls did: `save:<actor>:<enabled>`, `rotate:<actor>`, `test:<actor>`.
        /// The URL is never in it.
        #[must_use]
        pub fn log(&self) -> Vec<String> {
            lock(&self.state).log.clone()
        }

        /// The stored URL, switch and "internal targets".
        #[must_use]
        pub fn stored(&self) -> Option<(String, bool, bool)> {
            lock(&self.state)
                .webhook
                .as_ref()
                .map(|(u, e, i, _)| (u.clone(), *e, *i))
        }
    }

    /// The origin and the hidden-path marker, as `serafd webhook show` prints them.
    fn display_of(url: &str) -> String {
        let rest = url.split_once("://").map_or(url, |(_, r)| r);
        let origin_len = url.len() - rest.len() + rest.find(['/', '?']).unwrap_or(rest.len());
        let (origin, tail) = url.split_at(origin_len);
        if tail.is_empty() || tail == "/" {
            origin.to_owned()
        } else {
            format!("{origin}/*** (the path and query are hidden)")
        }
    }

    fn issued(secret: &str, key_id: &str) -> IssuedSecret {
        IssuedSecret {
            secret: Zeroizing::new(secret.to_owned()),
            key_id: key_id.to_owned(),
        }
    }

    impl SettingsStore for MemorySettings {
        fn view(&self) -> Result<SettingsView, SettingsError> {
            let s = lock(&self.state);
            if let Some(e) = &s.fail {
                return Err(e.clone());
            }
            Ok(SettingsView {
                webhook: s.webhook.as_ref().map(|(u, e, i, k)| WebhookConfig {
                    url_display: display_of(u),
                    enabled: *e,
                    allow_internal: *i,
                    key_id: k.clone(),
                }),
                last: s.last.clone(),
                next: s.next,
                recent: s.recent.clone(),
            })
        }

        fn save(
            &self,
            actor: &UiActor,
            url: Option<&str>,
            enabled: bool,
        ) -> Result<Saved, SettingsError> {
            let mut s = lock(&self.state);
            if let Some(e) = &s.fail {
                return Err(e.clone());
            }
            let Some(url) = url else {
                // An empty field: only the switch, and only if there is a webhook.
                let Some((_, e, _, _)) = s.webhook.as_mut() else {
                    return Err(SettingsError::Url(UrlProblem::Missing));
                };
                *e = enabled;
                s.log.push(format!("switch:{actor}:{enabled}"));
                return Ok(Saved {
                    secret: None,
                    internal_cleared: false,
                    switch_failed: false,
                });
            };
            if !url.starts_with("https://") {
                return Err(SettingsError::Url(UrlProblem::NotHttps));
            }
            s.log.push(format!("save:{actor}:{enabled}"));
            let fail_enabled = s.fail_enabled;
            if let Some((u, e, internal, _)) = s.webhook.as_mut() {
                // The store keeps "internal targets" for a typed URL that equals the saved one: the
                // target is unchanged.
                let cleared = *internal && u != url;
                if u != url {
                    url.clone_into(u);
                    *internal = false;
                }
                if fail_enabled && *e != enabled {
                    s.log.push(format!("save:{actor}:{enabled}"));
                    return Ok(Saved {
                        secret: None,
                        internal_cleared: cleared,
                        switch_failed: true,
                    });
                }
                *e = enabled;
                return Ok(Saved {
                    secret: None,
                    internal_cleared: cleared,
                    switch_failed: false,
                });
            }
            let stored = enabled || s.fail_enabled;
            s.webhook = Some((url.to_owned(), stored, false, KEY_ID.to_owned()));
            Ok(Saved {
                secret: Some(issued(FAKE_SECRET, KEY_ID)),
                internal_cleared: false,
                switch_failed: s.fail_enabled && !enabled,
            })
        }

        fn rotate(&self, actor: &UiActor) -> Result<IssuedSecret, SettingsError> {
            let mut s = lock(&self.state);
            if let Some(e) = &s.fail {
                return Err(e.clone());
            }
            let Some(w) = s.webhook.as_mut() else {
                return Err(SettingsError::NotConfigured);
            };
            ROTATED_KEY_ID.clone_into(&mut w.3);
            s.log.push(format!("rotate:{actor}"));
            Ok(issued(FAKE_ROTATED_SECRET, ROTATED_KEY_ID))
        }

        fn test(&self, actor: &UiActor) -> Result<TestResult, SettingsError> {
            let mut s = lock(&self.state);
            if let Some(e) = &s.fail {
                return Err(e.clone());
            }
            if s.webhook.is_none() {
                return Err(SettingsError::NotConfigured);
            }
            s.log.push(format!("test:{actor}"));
            Ok(s.test.clone().unwrap_or(TestResult::Delivered))
        }
    }
}
