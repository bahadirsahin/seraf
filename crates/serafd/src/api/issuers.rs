//! The signing keys of the job-token issuers, wired to the store (ADR 0027).
//!
//! One [`IssuerHub`] per process holds the one [`IssuerKeys`] and knows when to configure and
//! when to clear it:
//!
//! * [`IssuerHub::refresh_issuers`] reads the usable issuers from the store's verified copy and
//!   configures the cache with them; if the store is sealed or its access data failed its check,
//!   it clears the cache instead. The notifier of the runner API calls it on every poke, and the
//!   control server pokes after every request, so it runs after the unseal, the seal, `access
//!   accept`, `access reset`, `remove-rows` and every later command that changes the rows.
//! * Reading the rows and calling `configure` or `clear` is one step under one lock, so a
//!   `configure` made from older rows can never arrive after a newer `clear` and bring the keys
//!   back (the rule of [`IssuerKeys::configure`]).
//! * [`IssuerHub::stop`] clears the cache for good: a stop must not wait for a fetch or a name
//!   lookup (the cache's own runtime ends in the background), and no later refresh brings the
//!   keys back.
//!
//! With no issuer there is no connection and no timer: the cache starts nothing then.
//!
//! [`IssuerHub::any_set_up`] says whether the cache serves at least one issuer. The listener
//! reads it on every attempt to take a place for a connection without a certificate: jobs
//! connect that way, so the pool is wider once an issuer is set up.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use seraf_store::{IssuerKeys as StoredKeys, IssuerRow, Store};
use tracing::debug;

use crate::issuer_keys::{FetchError, IssuerKeys, IssuerSource, JwksRule, KeyEvents, KeySource};
use crate::outbound::client::Client;

/// What a preset's `jwks_uri` must be, by the preset's name: `None` for a preset this version
/// does not know (its issuer is not configured here; the store refuses its tokens as well).
fn preset_jwks(preset: &str) -> Option<&'static str> {
    match preset {
        "github-actions" => Some("https://token.actions.githubusercontent.com/.well-known/jwks"),
        _ => None,
    }
}

/// The cache's view of one stored issuer, or `None` for an issuer it cannot serve.
fn source_of(row: &IssuerRow) -> Option<IssuerSource> {
    let keys = match &row.keys {
        StoredKeys::Fetched { allow_private } => KeySource::Fetched {
            allow_private: *allow_private,
            jwks: match &row.preset {
                Some(preset) => JwksRule::Exact(preset_jwks(preset.as_str())?.to_owned()),
                None => JwksRule::UnderIssuer,
            },
        },
        StoredKeys::Pinned(pinned) => KeySource::Pinned(Arc::from(pinned.as_bytes())),
    };
    Some(IssuerSource {
        id: row.id.to_bytes(),
        url: row.url.clone(),
        keys,
    })
}

/// Writes the audit entry for a failed refresh of an issuer's keys.
struct AuditEvents {
    store: Arc<Store>,
}

impl KeyEvents for AuditEvents {
    fn refresh_failed(&self, id: [u8; 16], error: FetchError) {
        // The module limits this to one an hour per issuer. It can arrive just after a seal.
        if let Err(e) = self.store.note_oidc_keys_refresh_failed(id, error.code()) {
            debug!(
                "dropped the audit entry about a failed refresh of an issuer's keys ({}): the store is not open ({e:?})",
                error.code()
            );
        }
    }
}

/// The key cache and what keeps it in step with the store.
pub struct IssuerHub {
    keys: IssuerKeys,
    store: Arc<Store>,
    /// Held while the rows are read and the cache is configured or cleared. `true` once
    /// stopped.
    stopped: Mutex<bool>,
    /// Whether the cache serves an issuer. Written under the `stopped` lock, read without it.
    set_up: AtomicBool,
}

impl IssuerHub {
    /// A hub with the real HTTPS client. Nothing runs until an issuer that fetches is
    /// configured.
    ///
    /// # Errors
    ///
    /// The TLS configuration of the client cannot be built.
    pub fn new(store: Arc<Store>) -> Result<Arc<Self>, rustls::Error> {
        let events = Arc::new(AuditEvents {
            store: Arc::clone(&store),
        });
        let keys = IssuerKeys::new(Client::new()?, events);
        Ok(Arc::new(Self {
            keys,
            store,
            stopped: Mutex::new(false),
            set_up: AtomicBool::new(false),
        }))
    }

    /// A hub over a given cache, for tests.
    #[cfg(test)]
    pub(crate) fn with_keys(store: Arc<Store>, keys: IssuerKeys) -> Arc<Self> {
        Arc::new(Self {
            keys,
            store,
            stopped: Mutex::new(false),
            set_up: AtomicBool::new(false),
        })
    }

    /// The events that write the audit entries, for a cache built by a test.
    #[cfg(test)]
    pub(crate) fn audit_events(store: &Arc<Store>) -> Arc<dyn KeyEvents> {
        Arc::new(AuditEvents {
            store: Arc::clone(store),
        })
    }

    /// The cache. Callers only read keys from it; the hub configures and clears it.
    #[must_use]
    pub fn keys(&self) -> &IssuerKeys {
        &self.keys
    }

    /// Whether at least one issuer is set up and usable, as of the last refresh. False after a
    /// seal, a failed access check and a stop.
    #[must_use]
    pub fn any_set_up(&self) -> bool {
        self.set_up.load(Ordering::Acquire)
    }

    /// Reads the usable issuers and configures the cache with them; clears it if the store is
    /// sealed or its access data failed its check. Call it after anything that can change the
    /// issuer rows or the state of the store. Does not wait for the network.
    pub fn refresh_issuers(&self) {
        let stopped = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        if *stopped {
            return;
        }
        if let Ok(rows) = self.store.oidc_issuers_in_use() {
            let sources: Vec<_> = rows.iter().filter_map(source_of).collect();
            self.set_up.store(!sources.is_empty(), Ordering::Release);
            self.keys.configure(sources);
        } else {
            self.set_up.store(false, Ordering::Release);
            self.keys.clear();
        }
    }

    /// Forgets all keys and ends all fetches, for good. Does not wait for the network.
    pub fn stop(&self) {
        let mut stopped = self.stopped.lock().unwrap_or_else(PoisonError::into_inner);
        *stopped = true;
        self.set_up.store(false, Ordering::Release);
        self.keys.clear();
    }
}
