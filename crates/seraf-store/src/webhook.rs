//! The expiry webhook's stored state (ADR 0024): the configuration and signing secret, the
//! delivery history and the delivery state of notices.
//!
//! **Configuration.** One row, `webhook.config_blob`: the switch, the "allow internal
//! targets" flag, the signing secret and the URL, sealed together under the master key with
//! the format of ADR 0015 and the context `lp8("webhook-config")`. The URL is sealed too:
//! webhook URLs often carry a token in their path or query. A writer of the volume without
//! the key cannot change the URL, the flags or the secret; they can delete the row or put
//! back an older copy.
//!
//! **The secret** is 32 bytes from the operating system, written `whsec_` and base64 (the
//! Standard Webhooks form). It is returned once, by the call that creates it
//! ([`Store::webhook_set_as`] the first time, [`Store::webhook_rotate_as`]), in a
//! [`NewSecret`]; nothing else here returns it, and [`SigningMaterial`] (for the sender
//! only) hands out the raw bytes. No log line, audit entry or error carries it, or the
//! URL's path or query.
//!
//! **Rekey** re-seals the row under the new master key with the same secret, so receivers
//! are not affected.
//!
//! **Delivery state.** The notice rows are written by the planner ([`crate::notices`]); the
//! sender asks for the ones that are due ([`Store::pending_notices`]), tries them, and tells
//! the store what happened ([`Store::record_attempt`]). The store never sends anything and
//! never decides the retry schedule: the sender passes the time of the next attempt, or none
//! to give up.

use std::fmt;

use base64ct::{Base64, Encoding as _};
use blake2::Blake2b256;
use blake2::digest::Digest as _;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use seraf_core::RepositorySlug;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::access::AccessError;
use crate::audit::{self, Acting, AuditOutcome, action};
use crate::crypto::{MasterKey, open_value, random, reseal_value, seal_value};
use crate::error::StoreError;
use crate::keystore::now as wall_clock;
use crate::lifecycle::LifecycleEntry;
use crate::notices::{Notice, read_notice, scope_tag};
use crate::rekey::RekeyBlocker;
use crate::store::Store;

/// The longest URL the store keeps, in bytes.
pub const MAX_URL_LEN: usize = 2048;
/// How many delivery attempts the history keeps.
pub const HISTORY_LEN: i64 = 200;
/// How many attempts a notice gets before it is given up.
pub const MAX_ATTEMPTS: u32 = 6;

const SECRET_LEN: usize = 32;
const SECRET_PREFIX: &str = "whsec_";
const CONFIG_VERSION: u8 = 1;
const FLAG_ENABLED: u8 = 1;
const FLAG_ALLOW_INTERNAL: u8 = 2;
const FLAGS_KNOWN: u8 = FLAG_ENABLED | FLAG_ALLOW_INTERNAL;
const CONTEXT_LABEL: &[u8] = b"webhook-config";
const KEY_ID_LABEL: &[u8] = b"seraf-webhook-key-id\0";
const EVENT_LABEL: &[u8] = b"seraf/webhook-event";
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

// The label is length-prefixed with one byte.
const _: () = assert!(CONTEXT_LABEL.len() <= 255 && EVENT_LABEL.len() <= 255);

/// Why a webhook change was refused. Every text says what to do next.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WebhookError {
    /// The store refused (sealed, not initialized, a database error, ...).
    #[error("{0}")]
    Store(#[from] StoreError),
    /// There is no webhook to change.
    #[error("no webhook is set: run `serafd webhook set` and type the URL first")]
    NotConfigured,
    /// The URL is empty or too long.
    #[error(
        "the webhook URL must be 1 to 2048 bytes: use a shorter URL, then run `serafd webhook set` and type the URL again"
    )]
    UrlLength,
    /// Only the container may allow internal targets.
    #[error(
        "internal targets can be allowed only from the container: run `serafd webhook set --allow-internal` and type the URL there"
    )]
    InternalNeedsContainer,
}

/// A newly made signing secret. It is shown once, by whoever asked for it, and never again.
/// Its text is held in zeroizing memory and hidden from `Debug`.
pub struct NewSecret {
    text: Zeroizing<String>,
    key_id: String,
}

impl NewSecret {
    fn new(secret: &[u8; SECRET_LEN]) -> Self {
        let mut text = Zeroizing::new(String::with_capacity(SECRET_PREFIX.len() + 44));
        text.push_str(SECRET_PREFIX);
        // Encoded into a zeroizing buffer: `encode_string` would leave a copy of the secret
        // in a `String` that is freed without being wiped.
        let mut buf = Zeroizing::new([0_u8; 44]);
        if let Ok(encoded) = Base64::encode(secret, &mut *buf) {
            text.push_str(encoded);
        }
        Self {
            text,
            key_id: key_id(secret),
        }
    }

    /// The secret as the receiver configures it: `whsec_` and base64.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.text
    }

    /// The key id: 8 hex characters that tell a receiver which secret signed a message.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

impl fmt::Debug for NewSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NewSecret(key id {}, ..)", self.key_id)
    }
}

/// The marker after the origin when a path or query is hidden.
const HIDDEN_MARKER: &str = "/*** (the path and query are hidden)";

fn redacted(origin: &str, path_hidden: bool) -> String {
    if path_hidden {
        format!("{origin}{HIDDEN_MARKER}")
    } else {
        origin.to_owned()
    }
}

/// A webhook URL as it may be shown: `scheme://host[:port]`, then the hidden-path marker if
/// a path or query follows. User information is dropped. Used by `serafd webhook show` (via
/// [`WebhookView::display_url`]) and by [`Store::webhook_url_display`], so they cannot differ.
#[must_use]
pub fn redact_webhook_url(url: &str) -> String {
    let (origin, path_hidden) = origin_of(url);
    redacted(&origin, path_hidden)
}

/// The key id of a secret: the first 8 hex characters of
/// `SHA-256("seraf-webhook-key-id\0" | secret)`. It reveals nothing useful about the secret.
#[must_use]
pub fn key_id(secret: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hasher = Sha256::new();
    sha2::Digest::update(&mut hasher, KEY_ID_LABEL);
    sha2::Digest::update(&mut hasher, secret);
    let digest = sha2::Digest::finalize(hasher);
    digest
        .iter()
        .take(4)
        .fold(String::with_capacity(8), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// What the webhook is set to, without the secret and without the URL's path and query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookView {
    /// Whether deliveries are switched on.
    pub enabled: bool,
    /// Whether private addresses are allowed as targets (set only from the container).
    pub allow_internal: bool,
    /// `scheme://host[:port]`: all that is shown or audited of the URL.
    pub origin: String,
    /// Whether the URL has a path or query that is hidden.
    pub path_hidden: bool,
    /// The key id of the current secret.
    pub key_id: String,
    /// When the webhook was first set, Unix seconds.
    pub created_at: i64,
    /// When it was last changed, Unix seconds.
    pub updated_at: i64,
}

impl WebhookView {
    /// The URL as `webhook show` and the admin UI print it: the origin, then
    /// `/*** (the path and query are hidden)` if a path or query is hidden.
    #[must_use]
    pub fn display_url(&self) -> String {
        redacted(&self.origin, self.path_hidden)
    }
}

/// The configuration for the sender, with the secret. For the notifier only. The URL may
/// carry a token and the secret signs messages: both are zeroized on drop and hidden from
/// `Debug`.
pub struct SigningMaterial {
    /// The full URL.
    pub url: Zeroizing<String>,
    /// The signing secret.
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
    /// The key id of the secret, sent in every request.
    pub key_id: String,
    /// Whether deliveries are switched on.
    pub enabled: bool,
    /// Whether private addresses are allowed as targets.
    pub allow_internal: bool,
}

impl fmt::Debug for SigningMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningMaterial(key id {}, ..)", self.key_id)
    }
}

/// What [`Store::webhook_set_as`] did.
#[derive(Debug)]
pub struct WebhookSet {
    /// The new secret, if this call created the webhook; shown once.
    pub secret: Option<NewSecret>,
    /// What is stored now.
    pub view: WebhookView,
    /// Whether allowing internal targets was switched off because the URL changed and the
    /// change did not come from the container.
    pub internal_cleared: bool,
}

/// The decrypted configuration while it is handled.
struct Config {
    enabled: bool,
    allow_internal: bool,
    secret: Zeroizing<[u8; SECRET_LEN]>,
    url: Zeroizing<String>,
}

impl Config {
    /// `0x01 | flags | secret (32) | lp16(url)`.
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let url = self.url.as_bytes();
        let len = u16::try_from(url.len()).map_err(|_| StoreError::Integrity)?;
        let mut out = Zeroizing::new(Vec::with_capacity(2 + SECRET_LEN + 2 + url.len()));
        out.push(CONFIG_VERSION);
        out.push(
            if self.enabled { FLAG_ENABLED } else { 0 }
                | if self.allow_internal {
                    FLAG_ALLOW_INTERNAL
                } else {
                    0
                },
        );
        out.extend_from_slice(&*self.secret);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(url);
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let bad = || StoreError::Integrity;
        let (&version, rest) = bytes.split_first().ok_or_else(bad)?;
        if version != CONFIG_VERSION {
            return Err(bad());
        }
        let (&flags, rest) = rest.split_first().ok_or_else(bad)?;
        if flags & !FLAGS_KNOWN != 0 {
            return Err(bad());
        }
        let (secret, rest) = rest.split_at_checked(SECRET_LEN).ok_or_else(bad)?;
        let (len, url) = rest.split_at_checked(2).ok_or_else(bad)?;
        let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
        if url.len() != len || len == 0 || len > MAX_URL_LEN {
            return Err(bad());
        }
        let url = std::str::from_utf8(url).map_err(|_| bad())?;
        let mut key = Zeroizing::new([0_u8; SECRET_LEN]);
        key.copy_from_slice(secret);
        Ok(Self {
            enabled: flags & FLAG_ENABLED != 0,
            allow_internal: flags & FLAG_ALLOW_INTERNAL != 0,
            secret: key,
            url: Zeroizing::new(url.to_owned()),
        })
    }

    fn view(&self, created_at: i64, updated_at: i64) -> WebhookView {
        let (origin, path_hidden) = origin_of(&self.url);
        WebhookView {
            enabled: self.enabled,
            allow_internal: self.allow_internal,
            origin,
            path_hidden,
            key_id: key_id(&*self.secret),
            created_at,
            updated_at,
        }
    }
}

/// `lp8("webhook-config")`, the encryption context of the configuration.
fn context() -> Vec<u8> {
    let mut ctx = Vec::with_capacity(1 + CONTEXT_LABEL.len());
    // The label is shorter than 256 bytes (asserted above).
    ctx.push(u8::try_from(CONTEXT_LABEL.len()).unwrap_or(u8::MAX));
    ctx.extend_from_slice(CONTEXT_LABEL);
    ctx
}

/// What is shown for a URL that is not `http(s)://host[:port]`.
const INVALID_ORIGIN: &str = "(invalid URL)";

/// The origin of a URL (`scheme://host[:port]`, the text before the first `/`, `?` or `#`
/// after the scheme) and whether anything beyond a bare `/` follows. Strict as defense in
/// depth: if the scheme is not `http`/`https`, or the authority (after dropping user
/// information) holds anything outside `[A-Za-z0-9.-:[]]`, nothing of the URL is shown: the
/// origin is `(invalid URL)` and the path is hidden. A URL stored by a caller that skipped
/// the URL rules can then never show a token.
fn origin_of(url: &str) -> (String, bool) {
    let invalid = || (String::from(INVALID_ORIGIN), true);
    let Some((scheme, rest)) = url.split_once("://") else {
        return invalid();
    };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return invalid();
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    // User information must not reach a log or an audit entry, whatever was stored.
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if authority.is_empty()
        || !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return invalid();
    }
    (format!("{scheme}://{authority}"), !matches!(tail, "" | "/"))
}

struct Stored {
    config: Config,
    created_at: i64,
    updated_at: i64,
}

fn load(conn: &Connection, mk: &MasterKey) -> Result<Option<Stored>, StoreError> {
    let row: Option<(Vec<u8>, i64, i64)> = conn
        .query_row(
            "SELECT config_blob, created_at, updated_at FROM webhook WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(blob, created_at, updated_at)| {
        let plain = open_value(mk, &context(), &blob)?;
        Ok(Stored {
            config: Config::decode(&plain)?,
            created_at,
            updated_at,
        })
    })
    .transpose()
}

fn save(
    conn: &Connection,
    mk: &MasterKey,
    config: &Config,
    created_at: i64,
    now: i64,
) -> Result<(), StoreError> {
    let blob = seal_value(mk, &context(), &config.encode()?)?;
    conn.execute(
        "INSERT INTO webhook (id, config_blob, created_at, updated_at) VALUES (1, ?1, ?2, ?3) \
         ON CONFLICT (id) DO UPDATE SET config_blob = excluded.config_blob, \
             updated_at = excluded.updated_at",
        params![blob, created_at, now],
    )?;
    Ok(())
}

fn new_secret() -> Result<Zeroizing<[u8; SECRET_LEN]>, StoreError> {
    Ok(Zeroizing::new(random::<SECRET_LEN>()?))
}

impl Store {
    /// What the webhook is set to, or `None` if it is not set. Never the secret, and never
    /// the URL's path or query.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`], [`StoreError::Integrity`] if the stored settings do not
    /// authenticate, or a database error.
    pub fn webhook_view(&self) -> Result<Option<WebhookView>, StoreError> {
        self.with_unsealed(|mk, conn| {
            Ok(load(conn, mk)?.map(|s| s.config.view(s.created_at, s.updated_at)))
        })
    }

    /// The URL as `serafd webhook show` prints it: the origin, and the marker
    /// ` /*** (the path and query are hidden)` when a path or query is stored. For the
    /// admin UI. The full URL is decrypted here but kept in zeroizing memory and redacted
    /// before it leaves; the secret is never copied out. The UI must use this, never
    /// [`Store::webhook_signing_material`], which is for the notifier only.
    ///
    /// # Errors
    ///
    /// As [`Store::webhook_view`].
    pub fn webhook_url_display(&self) -> Result<Option<String>, StoreError> {
        self.with_unsealed(
            |mk, conn| Ok(load(conn, mk)?.map(|s| redact_webhook_url(&s.config.url))),
        )
    }

    /// The URL and the secret, for the sender. Nothing else calls it.
    ///
    /// # Errors
    ///
    /// As [`Store::webhook_view`].
    pub fn webhook_signing_material(&self) -> Result<Option<SigningMaterial>, StoreError> {
        self.with_unsealed(|mk, conn| {
            Ok(load(conn, mk)?.map(|s| SigningMaterial {
                key_id: key_id(&*s.config.secret),
                enabled: s.config.enabled,
                allow_internal: s.config.allow_internal,
                url: s.config.url,
                secret: s.config.secret,
            }))
        })
    }

    /// Sets the URL. The first call creates the webhook, switched on, with a new secret,
    /// which the answer carries once.
    ///
    /// `allow_internal` can be given only by the container. A change that does not come from
    /// the container keeps the flag only if the URL is unchanged: pointing the webhook
    /// somewhere else from the admin UI switches it off. The caller has validated the URL
    /// (scheme, host, no user information); the store keeps it as given.
    ///
    /// The change and its audit entry (`webhook.set`: scheme, host and port, never the path
    /// or query) commit together.
    ///
    /// # Errors
    ///
    /// [`WebhookError::UrlLength`], [`WebhookError::InternalNeedsContainer`], or a store
    /// error. Nothing is changed after an error.
    pub fn webhook_set_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        url: &str,
        allow_internal: bool,
    ) -> Result<WebhookSet, WebhookError> {
        let actor: Acting<'_> = actor.into();
        if url.is_empty() || url.len() > MAX_URL_LEN {
            return Err(WebhookError::UrlLength);
        }
        if allow_internal && !actor.is_container() {
            return Err(WebhookError::InternalNeedsContainer);
        }
        let (who, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            self.open_files.check()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StoreError::from)?;
            let now = wall_clock();
            let old = load(&tx, mk)?;
            let (config, created_at, secret, internal_cleared) = match old {
                None => {
                    let secret = new_secret()?;
                    let shown = NewSecret::new(&secret);
                    let config = Config {
                        enabled: true,
                        allow_internal,
                        secret,
                        url: Zeroizing::new(url.to_owned()),
                    };
                    (config, now, Some(shown), false)
                }
                Some(old) => {
                    let same = *old.config.url == url;
                    let keep = if actor.is_container() {
                        allow_internal
                    } else {
                        old.config.allow_internal && same
                    };
                    let cleared = old.config.allow_internal && !keep;
                    let config = Config {
                        enabled: old.config.enabled,
                        allow_internal: keep,
                        secret: old.config.secret,
                        url: Zeroizing::new(url.to_owned()),
                    };
                    (config, old.created_at, None, cleared)
                }
            };
            save(&tx, mk, &config, created_at, now)?;
            let view = config.view(created_at, now);
            let created = secret.as_ref().map_or_else(String::new, |s| {
                format!("; secret created, key id {}", s.key_id())
            });
            audit::record_as(
                &tx,
                &who,
                action::WEBHOOK_SET,
                AuditOutcome::Success,
                &format!(
                    "url={}; internal targets {}{created}{suffix}",
                    view.origin,
                    if view.allow_internal {
                        "allowed"
                    } else {
                        "not allowed"
                    }
                ),
            )?;
            tx.commit().map_err(StoreError::from)?;
            Ok(WebhookSet {
                secret,
                view,
                internal_cleared,
            })
        })
    }

    /// Switches deliveries on or off. A change that changes nothing writes nothing.
    ///
    /// # Errors
    ///
    /// [`WebhookError::NotConfigured`], or a store error.
    pub fn webhook_set_enabled_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        enabled: bool,
    ) -> Result<WebhookView, WebhookError> {
        let actor: Acting<'_> = actor.into();
        let (who, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            self.open_files.check()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StoreError::from)?;
            let mut stored = load(&tx, mk)?.ok_or(WebhookError::NotConfigured)?;
            if stored.config.enabled == enabled {
                return Ok(stored.config.view(stored.created_at, stored.updated_at));
            }
            let now = wall_clock();
            stored.config.enabled = enabled;
            save(&tx, mk, &stored.config, stored.created_at, now)?;
            let view = stored.config.view(stored.created_at, now);
            audit::record_as(
                &tx,
                &who,
                if enabled {
                    action::WEBHOOK_ENABLE
                } else {
                    action::WEBHOOK_DISABLE
                },
                AuditOutcome::Success,
                &format!("url={}{suffix}", view.origin),
            )?;
            tx.commit().map_err(StoreError::from)?;
            Ok(view)
        })
    }

    /// Replaces the signing secret. The old one stops working at once; only one signature is
    /// ever sent. The answer carries the new secret once. The audit entry (`webhook.rotate`)
    /// has the two key ids.
    ///
    /// # Errors
    ///
    /// [`WebhookError::NotConfigured`], or a store error.
    pub fn webhook_rotate_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
    ) -> Result<NewSecret, WebhookError> {
        let actor: Acting<'_> = actor.into();
        let (who, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            self.open_files.check()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StoreError::from)?;
            let mut stored = load(&tx, mk)?.ok_or(WebhookError::NotConfigured)?;
            let old_id = key_id(&*stored.config.secret);
            stored.config.secret = new_secret()?;
            let shown = NewSecret::new(&stored.config.secret);
            save(&tx, mk, &stored.config, stored.created_at, wall_clock())?;
            audit::record_as(
                &tx,
                &who,
                action::WEBHOOK_ROTATE,
                AuditOutcome::Success,
                &format!("key id {old_id} replaced by {}{suffix}", shown.key_id()),
            )?;
            tx.commit().map_err(StoreError::from)?;
            Ok(shown)
        })
    }

    /// Deletes the configuration and the secret. The history and the notices stay. Returns
    /// whether there was a webhook.
    ///
    /// # Errors
    ///
    /// A store error.
    pub fn webhook_clear_as<'a>(&self, actor: impl Into<Acting<'a>>) -> Result<bool, WebhookError> {
        let actor: Acting<'_> = actor.into();
        let (who, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed_as(|mk, conn| {
            self.open_files.check()?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StoreError::from)?;
            let Some(stored) = load(&tx, mk)? else {
                return Ok(false);
            };
            let view = stored.config.view(stored.created_at, stored.updated_at);
            tx.execute("DELETE FROM webhook WHERE id = 1", [])
                .map_err(StoreError::from)?;
            audit::record_as(
                &tx,
                &who,
                action::WEBHOOK_CLEAR,
                AuditOutcome::Success,
                &format!("url={}; key id {}{suffix}", view.origin, view.key_id),
            )?;
            tx.commit().map_err(StoreError::from)?;
            Ok(true)
        })
    }
}

// ---- rekey ----

/// Whether the stored settings open under `mk`: how many there are (0 or 1), and the blocker
/// if they do not.
pub(crate) fn check_webhook(
    conn: &Connection,
    mk: &MasterKey,
) -> Result<(u32, Option<RekeyBlocker>), StoreError> {
    let blob: Option<Vec<u8>> = conn
        .query_row("SELECT config_blob FROM webhook WHERE id = 1", [], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(match blob {
        None => (0, None),
        Some(blob) => match open_value(mk, &context(), &blob).and_then(|p| Config::decode(&p)) {
            Ok(_) => (1, None),
            Err(StoreError::Random) => return Err(StoreError::Random),
            Err(_) => (0, Some(RekeyBlocker::Webhook)),
        },
    })
}

/// Re-seals the stored settings from `old` to `new`, with the same secret and URL. Returns
/// how many rows it re-sealed (0 or 1).
pub(crate) fn rekey_webhook(
    tx: &rusqlite::Transaction<'_>,
    old: &MasterKey,
    new: &MasterKey,
) -> Result<u32, StoreError> {
    let blob: Option<Vec<u8>> = tx
        .query_row("SELECT config_blob FROM webhook WHERE id = 1", [], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(blob) = blob else { return Ok(0) };
    let fresh = match reseal_value(old, new, &context(), &blob) {
        Ok(fresh) => fresh,
        Err(StoreError::Random) => return Err(StoreError::Random),
        Err(_) => return Err(StoreError::RekeyRefused(RekeyBlocker::Webhook)),
    };
    let changed = tx.execute(
        "UPDATE webhook SET config_blob = ?1 WHERE id = 1",
        params![fresh],
    )?;
    if changed != 1 {
        return Err(StoreError::Integrity);
    }
    Ok(1)
}

// ---- delivery state ----

/// How an attempt to deliver a message ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// The receiver answered 2xx.
    Delivered,
    /// The receiver answered otherwise, or the attempt failed on the way.
    Failed,
    /// An address check refused the target: nothing was sent.
    Blocked,
}

impl AttemptOutcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Failed => "failed",
            Self::Blocked => "blocked",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "delivered" => Some(Self::Delivered),
            "failed" => Some(Self::Failed),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// What the sender tells the store about one attempt. The reason is a fixed code, never a
/// response body or an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// How it ended.
    pub outcome: AttemptOutcome,
    /// The HTTP status of the answer, if there was one.
    pub http_status: Option<u16>,
    /// A fixed reason code for a failure; `None` after a delivery.
    pub error: Option<&'static str>,
    /// When to try again, Unix seconds; `None` after a delivery or to give up.
    pub retry_at: Option<i64>,
}

/// A notice that is due for delivery, with what the sender needs to build its message.
/// Built from the verified lifecycle: a notice whose expiry no longer matches is not offered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingNotice {
    /// The notice, with the attempts made so far.
    pub notice: Notice,
    /// The message id (`evt_` and 26 characters), the same on every retry.
    pub event_id: String,
}

impl PendingNotice {
    /// The event type: `variable.expired` or `variable.expiring`.
    #[must_use]
    pub const fn event_type(&self) -> &'static str {
        if self.notice.is_expiry() {
            "variable.expired"
        } else {
            "variable.expiring"
        }
    }

    /// What the history shows: `API_BASE_URL, 7 days`, or `API_BASE_URL, expired`.
    #[must_use]
    pub fn subject(&self) -> String {
        subject_text(&self.notice)
    }
}

fn subject_text(notice: &Notice) -> String {
    let name = notice.name.as_str();
    match notice.days {
        0 => format!("{name}, expired"),
        1 => format!("{name}, 1 day"),
        d => format!("{name}, {d} days"),
    }
}

/// One row of the delivery history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    /// When, Unix seconds.
    pub created_at: i64,
    /// The event type.
    pub event: String,
    /// The message id.
    pub event_id: String,
    /// What it was about, such as `API_BASE_URL, 7 days`; never a value.
    pub subject: String,
    /// How it ended.
    pub outcome: AttemptOutcome,
    /// The HTTP status, if the receiver answered.
    pub http_status: Option<u16>,
    /// A fixed reason code, if it failed.
    pub error: Option<String>,
}

/// What `webhook show` reports about delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookStatus {
    /// The newest attempt, if any.
    pub last: Option<DeliveryRecord>,
    /// When the next retry is due, Unix seconds, if a notice is waiting.
    pub next_attempt_at: Option<i64>,
    /// Attempts already made by the notice that owns `next_attempt_at` (the next one is
    /// number `next_attempts + 1` of [`MAX_ATTEMPTS`]); set together with it.
    pub next_attempts: Option<u32>,
    /// Notices that wait for delivery or a retry.
    pub pending: u32,
    /// Notices given up.
    pub failed: u32,
}

/// Where the delivery of one notice stands. No URL, no secret, no response body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryState {
    /// Attempts made so far.
    pub attempts: u32,
    /// How many attempts a notice gets before it is given up ([`MAX_ATTEMPTS`]).
    pub max_attempts: u32,
    /// When the next attempt is due, Unix seconds; `None` unless the notice is pending.
    pub next_attempt_at: Option<i64>,
    /// `Pending`, `Delivered`, `Failed` (given up), `Superseded`, or `None` (not queued).
    pub delivery: crate::notices::Delivery,
}

/// What [`Store::record_attempt`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// The notice's state was updated.
    Updated,
    /// The notice had changed meanwhile (superseded, replaced or removed): only the history
    /// was written.
    Stale,
}

/// `evt_` and the first 16 bytes of
/// `BLAKE2b-256(lp8("seraf/webhook-event") | 0x01 | lp8(type) | scope (u8) | lp8(repository)
/// | lp8(environment) | lp8(name) | expires_at (i64) | days (u32) | updated_at (i64))`
/// in Crockford base32. Unkeyed: it must be stable, not secret. `updated_at` is the
/// lifecycle row's, so a reset expiry gets a new id.
fn event_id(notice: &Notice, updated_at: i64) -> Result<String, StoreError> {
    let mut h = Blake2b256::new();
    let lp8 = |h: &mut Blake2b256, x: &[u8]| -> Result<(), StoreError> {
        let len = u8::try_from(x.len()).map_err(|_| StoreError::Integrity)?;
        blake2::digest::Update::update(h, &[len]);
        blake2::digest::Update::update(h, x);
        Ok(())
    };
    lp8(&mut h, EVENT_LABEL)?;
    blake2::digest::Update::update(&mut h, &[0x01]);
    let kind = if notice.is_expiry() {
        "variable.expired"
    } else {
        "variable.expiring"
    };
    lp8(&mut h, kind.as_bytes())?;
    blake2::digest::Update::update(
        &mut h,
        &[u8::try_from(scope_tag(notice.scope)).unwrap_or(0)],
    );
    lp8(
        &mut h,
        notice
            .repository
            .as_ref()
            .map_or("", RepositorySlug::as_str)
            .as_bytes(),
    )?;
    lp8(
        &mut h,
        notice
            .environment
            .as_ref()
            .map_or("", |e| e.as_str())
            .as_bytes(),
    )?;
    lp8(&mut h, notice.name.as_str().as_bytes())?;
    blake2::digest::Update::update(&mut h, &notice.expires_at.to_be_bytes());
    blake2::digest::Update::update(&mut h, &notice.days.to_be_bytes());
    blake2::digest::Update::update(&mut h, &updated_at.to_be_bytes());
    let digest = h.finalize();
    let mut first = [0_u8; 16];
    first.copy_from_slice(&digest[..16]);
    Ok(event_id_text(&first))
}

/// `evt_` and the 16 bytes in Crockford base32 without padding (26 characters).
fn event_id_text(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(4 + 26);
    out.push_str("evt_");
    let mut acc: u32 = 0;
    let mut bits = 0_u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(
                CROCKFORD[usize::try_from((acc >> bits) & 31).unwrap_or(0)],
            ));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(
            CROCKFORD[usize::try_from((acc << (5 - bits)) & 31).unwrap_or(0)],
        ));
    }
    out
}

/// A random message id for a test event.
///
/// # Errors
///
/// [`StoreError::Random`] if the system has no random bytes.
pub fn random_event_id() -> Result<String, StoreError> {
    Ok(event_id_text(&random::<16>()?))
}

fn matches_entry(entry: &LifecycleEntry, notice: &Notice) -> bool {
    entry.scope == notice.scope
        && entry.repository == notice.repository
        && entry.environment == notice.environment
        && entry.name == notice.name
        && entry.lifecycle.expires_at == Some(notice.expires_at)
}

fn insert_history(
    conn: &Connection,
    now: i64,
    event: &str,
    event_id: &str,
    subject: &str,
    attempt: &Attempt,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO webhook_deliveries (created_at, event, event_id, subject, outcome, \
             http_status, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            now,
            event,
            event_id,
            subject,
            attempt.outcome.as_str(),
            attempt.http_status,
            attempt.error,
        ],
    )?;
    // Keep the newest HISTORY_LEN attempts.
    conn.execute(
        "DELETE FROM webhook_deliveries WHERE id <= \
         (SELECT id FROM webhook_deliveries ORDER BY id DESC LIMIT 1 OFFSET ?1)",
        params![HISTORY_LEN],
    )?;
    Ok(())
}

fn valid_attempt(attempt: &Attempt) -> bool {
    match attempt.outcome {
        AttemptOutcome::Delivered => attempt.error.is_none() && attempt.retry_at.is_none(),
        AttemptOutcome::Failed | AttemptOutcome::Blocked => attempt.error.is_some(),
    }
}

/// The text of an attempt's result for the audit log: the fixed code and the status.
fn result_text(attempt: &Attempt) -> String {
    let mut text = String::new();
    if let Some(code) = attempt.error {
        text.push_str("reason=");
        text.push_str(code);
    }
    if let Some(status) = attempt.http_status {
        if !text.is_empty() {
            text.push_str("; ");
        }
        text.push_str("http=");
        text.push_str(&status.to_string());
    }
    text
}

/// A reason code as the audit grammar wants it: `a-z` and `_` only. The sender's codes use
/// `-` (`http-status`), which becomes `_`; anything else unexpected becomes `other`.
fn audit_reason(code: &str) -> String {
    let text = code.replace('-', "_");
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        "other".to_owned()
    } else {
        text
    }
}

/// The text of a `webhook.delivery` entry: exactly
/// `result=<delivered|failed> attempts=<N> http=<code|none> reason=<code|none>`
/// (the grammar of `AuditDetail`; the admin UI parses it).
fn delivery_detail(given_up: bool, attempts: u32, attempt: &Attempt) -> String {
    format!(
        "result={} attempts={attempts} http={} reason={}",
        if given_up { "failed" } else { "delivered" },
        attempt
            .http_status
            .map_or_else(|| "none".to_owned(), |s| s.to_string()),
        attempt
            .error
            .map_or_else(|| "none".to_owned(), audit_reason),
    )
}

impl Store {
    /// The notices that wait for delivery and are due at `now`, oldest first, at most
    /// `limit`. A notice is offered only if the verified lifecycle still has the same expiry
    /// for its variable: what is sent is built from verified data.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`], [`AccessError::AccessIntegrity`] while the access data has
    /// failed its check, or a database error.
    pub fn pending_notices(&self, now: i64, limit: u32) -> Result<Vec<PendingNotice>, AccessError> {
        self.with_unsealed_as(|_, conn| {
            let entries = self.lifecycle_entries_ready()?;
            let mut stmt = conn
                .prepare(
                    "SELECT scope, repository, environment, name, expires_at, days, state, \
                            reason, delivery, attempts, created_at \
                     FROM variable_notices \
                     WHERE delivery = 'pending' AND next_attempt_at <= ?1 \
                     ORDER BY next_attempt_at, expires_at, days LIMIT ?2",
                )
                .map_err(StoreError::from)?;
            let rows = stmt
                .query_map(params![now, limit], read_notice)
                .map_err(StoreError::from)?;
            let mut out = Vec::new();
            for row in rows {
                let Some(notice) = row.map_err(StoreError::from)? else {
                    continue;
                };
                let Some(entry) = entries.iter().find(|e| matches_entry(e, &notice)) else {
                    continue;
                };
                // What is signed is built from the verified lifecycle: a row that the settings
                // do not produce now (a disabled variable, a removed reminder, a clock set
                // back, or a planted row) is not sent. The planner reports planted rows.
                let sent = notice.state == crate::notices::NoticeState::Sent;
                if !sent
                    || !crate::notices::row_is_genuine(
                        entry,
                        notice.expires_at,
                        notice.days,
                        true,
                        now,
                    )
                {
                    tracing::debug!(
                        variable = %notice.name.as_str(),
                        "webhook: a notice is not sent now: the variable is disabled or the notice does not fit the current expiry settings"
                    );
                    continue;
                }
                let event_id = event_id(&notice, entry.updated_at)?;
                out.push(PendingNotice { notice, event_id });
            }
            Ok(out)
        })
    }

    /// The delivery state of one notice, or `None` if the store has no such notice.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`], [`StoreError::Integrity`] for a row that does not parse, or a
    /// database error.
    pub fn webhook_delivery_state(
        &self,
        notice: &Notice,
    ) -> Result<Option<DeliveryState>, StoreError> {
        self.with_unsealed(|_, conn| {
            let row: Option<(String, i64, Option<i64>)> = conn
                .query_row(
                    "SELECT delivery, attempts, next_attempt_at FROM variable_notices \
                     WHERE scope = ?1 AND repository = ?2 AND environment = ?3 AND name = ?4 \
                       AND expires_at = ?5 AND days = ?6",
                    params![
                        scope_tag(notice.scope),
                        notice
                            .repository
                            .as_ref()
                            .map_or("", RepositorySlug::as_str),
                        notice.environment.as_ref().map_or("", |e| e.as_str()),
                        notice.name.as_str(),
                        notice.expires_at,
                        notice.days,
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            row.map(
                |(delivery, attempts, next_attempt_at): (String, i64, Option<i64>)| {
                    let delivery =
                        crate::notices::Delivery::parse(&delivery).ok_or(StoreError::Integrity)?;
                    Ok(DeliveryState {
                        attempts: u32::try_from(attempts).map_err(|_| StoreError::Integrity)?,
                        max_attempts: MAX_ATTEMPTS,
                        // A retry time means something only while the notice is pending.
                        next_attempt_at: if delivery == crate::notices::Delivery::Pending {
                            next_attempt_at
                        } else {
                            None
                        },
                        delivery,
                    })
                },
            )
            .transpose()
        })
    }

    /// Records what happened to one attempt: the history, the notice's state, and for a
    /// delivery or a give-up the audit entry `webhook.delivery` (actor `system`; the variable
    /// as subject; the fixed reason and the status, never a response body).
    ///
    /// - `Delivered`: the notice becomes `delivered`.
    /// - A failure with `retry_at`: the notice stays `pending` and is offered again then.
    /// - A failure without it: the notice becomes `failed`.
    ///
    /// If the notice is no longer pending with the attempts the sender saw, only the history
    /// is written ([`Recorded::Stale`]).
    ///
    /// # Errors
    ///
    /// [`AccessError::Store`] with [`StoreError::Integrity`] for an attempt that does not make
    /// sense (a delivery with a reason, a failure without one), or a database error.
    pub fn record_attempt(
        &self,
        pending: &PendingNotice,
        attempt: &Attempt,
        now: i64,
    ) -> Result<Recorded, AccessError> {
        if !valid_attempt(attempt) {
            return Err(StoreError::Integrity.into());
        }
        let notice = &pending.notice;
        self.with_unsealed_as(|_, conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(StoreError::from)?;
            insert_history(
                &tx,
                now,
                pending.event_type(),
                &pending.event_id,
                &subject_text(notice),
                attempt,
            )?;
            let attempts = notice.attempts.saturating_add(1);
            let (state, next) = match (attempt.outcome, attempt.retry_at) {
                (AttemptOutcome::Delivered, _) => ("delivered", None),
                (_, Some(at)) if attempts < MAX_ATTEMPTS => ("pending", Some(at)),
                _ => ("failed", None),
            };
            let changed = tx
                .execute(
                    "UPDATE variable_notices SET delivery = ?1, attempts = ?2, \
                         next_attempt_at = ?3, last_attempt_at = ?4, last_http_status = ?5, \
                         last_error = ?6 \
                     WHERE scope = ?7 AND repository = ?8 AND environment = ?9 AND name = ?10 \
                       AND expires_at = ?11 AND days = ?12 AND delivery = 'pending' \
                       AND attempts = ?13",
                    params![
                        state,
                        attempts,
                        next,
                        now,
                        attempt.http_status,
                        attempt.error,
                        scope_tag(notice.scope),
                        notice
                            .repository
                            .as_ref()
                            .map_or("", RepositorySlug::as_str),
                        notice.environment.as_ref().map_or("", |e| e.as_str()),
                        notice.name.as_str(),
                        notice.expires_at,
                        notice.days,
                        notice.attempts,
                    ],
                )
                .map_err(StoreError::from)?;
            if changed == 1 && state != "pending" {
                let given_up = state == "failed";
                let detail = delivery_detail(given_up, attempts, attempt);
                audit::record_full(
                    &tx,
                    now,
                    audit::ACTOR_SYSTEM,
                    action::WEBHOOK_DELIVERY,
                    if given_up {
                        AuditOutcome::Error
                    } else {
                        AuditOutcome::Success
                    },
                    &detail,
                    Some(&notice.subject()),
                )?;
            }
            tx.commit().map_err(StoreError::from)?;
            Ok(if changed == 1 {
                Recorded::Updated
            } else {
                Recorded::Stale
            })
        })
    }

    /// Records a test message in the history, with the audit entry `webhook.test` (the actor
    /// that asked; the outcome and the fixed reason).
    ///
    /// # Errors
    ///
    /// [`StoreError::Integrity`] for an attempt that does not make sense, or a store error.
    pub fn record_test_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        event_id: &str,
        attempt: &Attempt,
    ) -> Result<(), StoreError> {
        if !valid_attempt(attempt) || event_id.is_empty() || event_id.len() > 64 {
            return Err(StoreError::Integrity);
        }
        let actor: Acting<'_> = actor.into();
        let (who, suffix) = (actor.actor_text(), actor.suffix());
        self.with_unsealed(|_, conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = wall_clock();
            insert_history(&tx, now, "webhook.test", event_id, "test", attempt)?;
            let result = result_text(attempt);
            audit::record_as(
                &tx,
                &who,
                action::WEBHOOK_TEST,
                if attempt.outcome == AttemptOutcome::Delivered {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Error
                },
                &format!(
                    "{}{}{suffix}",
                    attempt.outcome.as_str(),
                    if result.is_empty() {
                        String::new()
                    } else {
                        format!("; {result}")
                    }
                ),
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// The newest `limit` delivery attempts, newest first.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or a database error.
    pub fn deliveries(&self, limit: u32) -> Result<Vec<DeliveryRecord>, StoreError> {
        self.with_unsealed(|_, conn| {
            let mut stmt = conn.prepare(
                "SELECT created_at, event, event_id, subject, outcome, http_status, error \
                 FROM webhook_deliveries ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (created_at, event, event_id, subject, outcome, status, error) = row?;
                out.push(DeliveryRecord {
                    created_at,
                    event,
                    event_id,
                    subject,
                    outcome: AttemptOutcome::parse(&outcome).ok_or(StoreError::Integrity)?,
                    http_status: status.and_then(|s| u16::try_from(s).ok()),
                    error,
                });
            }
            Ok(out)
        })
    }

    /// The delivery state `webhook show` and `status` report.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sealed`] or a database error.
    pub fn webhook_status(&self) -> Result<WebhookStatus, StoreError> {
        let last = self.deliveries(1)?.pop();
        self.with_unsealed(|_, conn| {
            let (pending, next, failed): (i64, Option<i64>, i64) = conn.query_row(
                "SELECT COALESCE(SUM(delivery = 'pending'), 0), \
                        MIN(CASE WHEN delivery = 'pending' THEN next_attempt_at END), \
                        COALESCE(SUM(delivery = 'failed'), 0) \
                 FROM variable_notices",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            // One statement, so the time and the count describe the same notice.
            let first: Option<(i64, i64)> = conn
                .query_row(
                    "SELECT next_attempt_at, attempts FROM variable_notices \
                     WHERE delivery = 'pending' \
                     ORDER BY next_attempt_at, expires_at, days LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            Ok(WebhookStatus {
                last,
                next_attempt_at: first.map(|f| f.0).or(next),
                next_attempts: first.map(|f| u32::try_from(f.1).unwrap_or(u32::MAX)),
                pending: u32::try_from(pending).unwrap_or(u32::MAX),
                failed: u32::try_from(failed).unwrap_or(u32::MAX),
            })
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_config_round_trips_and_refuses_what_is_not_its_format() {
        let config = Config {
            enabled: true,
            allow_internal: true,
            secret: Zeroizing::new([7; SECRET_LEN]),
            url: Zeroizing::new("https://hooks.example.com/a?t=1".to_owned()),
        };
        let bytes = config.encode().unwrap();
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[1], 3);
        let back = Config::decode(&bytes).unwrap();
        assert!(back.enabled && back.allow_internal);
        assert_eq!(*back.secret, [7; SECRET_LEN]);
        assert_eq!(&*back.url, "https://hooks.example.com/a?t=1");
        // Unknown version, unknown flag bits, short, trailing bytes, empty URL.
        let mut v = bytes.to_vec();
        v[0] = 2;
        assert!(Config::decode(&v).is_err());
        let mut v = bytes.to_vec();
        v[1] = 4;
        assert!(Config::decode(&v).is_err());
        assert!(Config::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut v = bytes.to_vec();
        v.push(0);
        assert!(Config::decode(&v).is_err());
        assert!(Config::decode(&bytes[..2 + SECRET_LEN + 2]).is_err());
        assert!(Config::decode(&[]).is_err());
    }

    #[test]
    fn the_context_is_lp8_of_the_label() {
        let ctx = context();
        assert_eq!(ctx[0], 14);
        assert_eq!(&ctx[1..], b"webhook-config");
    }

    #[test]
    fn the_origin_hides_the_path_the_query_and_user_information() {
        assert_eq!(
            origin_of("https://hooks.example.com/services/T0/B1/secret"),
            ("https://hooks.example.com".to_owned(), true)
        );
        assert_eq!(
            origin_of("https://hooks.example.com:8443?token=abc"),
            ("https://hooks.example.com:8443".to_owned(), true)
        );
        assert_eq!(
            origin_of("http://10.0.4.7/"),
            ("http://10.0.4.7".to_owned(), false)
        );
        assert_eq!(
            origin_of("https://user:pw@example.com/x"),
            ("https://example.com".to_owned(), true)
        );
        assert_eq!(origin_of("nonsense"), ("(invalid URL)".to_owned(), true));
    }

    #[test]
    fn the_key_id_is_eight_hex_characters_of_the_labelled_hash() {
        // sha256("seraf-webhook-key-id\0" + 32 bytes of 0x00), first 4 bytes.
        let id = key_id(&[0; SECRET_LEN]);
        assert_eq!(id.len(), 8);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_ne!(id, key_id(&[1; SECRET_LEN]));
        assert_eq!(id, key_id(&[0; SECRET_LEN]));
    }

    #[test]
    fn event_ids_are_26_crockford_characters() {
        let id = event_id_text(&[0xff; 16]);
        assert_eq!(id.len(), 30);
        assert!(id.starts_with("evt_"));
        assert!(id[4..].bytes().all(|b| CROCKFORD.contains(&b)));
        // 128 bits fill 25 characters and 3 bits of the 26th, padded with zeros.
        assert_eq!(&id[4..], "ZZZZZZZZZZZZZZZZZZZZZZZZZW");
        assert_eq!(event_id_text(&[0; 16]), format!("evt_{}", "0".repeat(26)));
    }

    #[test]
    fn the_secret_text_is_whsec_and_base64_and_hidden_from_debug() {
        let secret = NewSecret::new(&[9; SECRET_LEN]);
        assert!(secret.expose().starts_with("whsec_"));
        assert_eq!(secret.expose().len(), 6 + 44);
        let debug = format!("{secret:?}");
        assert!(!debug.contains("whsec_"), "{debug}");
        assert!(debug.contains(secret.key_id()));
    }

    #[test]
    fn delivery_entries_have_the_fixed_machine_readable_text() {
        let delivered = Attempt {
            outcome: AttemptOutcome::Delivered,
            http_status: Some(204),
            error: None,
            retry_at: None,
        };
        assert_eq!(
            delivery_detail(false, 1, &delivered),
            "result=delivered attempts=1 http=204 reason=none"
        );
        // Every code the sender can give (`Reason::code` in serafd), with and without a status.
        let codes = [
            ("blocked-address", "blocked_address"),
            ("dns-failed", "dns_failed"),
            ("connect-failed", "connect_failed"),
            ("timeout", "timeout"),
            ("tls-failed", "tls_failed"),
            ("bad-response", "bad_response"),
            ("http-status", "http_status"),
            ("redirect", "redirect"),
            ("url-invalid", "url_invalid"),
            ("internal", "internal"),
        ];
        for (code, text) in codes {
            let failed = Attempt {
                outcome: AttemptOutcome::Failed,
                http_status: Some(500),
                error: Some(code),
                retry_at: None,
            };
            let detail = delivery_detail(true, 6, &failed);
            assert_eq!(
                detail,
                format!("result=failed attempts=6 http=500 reason={text}")
            );
            let none = delivery_detail(
                true,
                6,
                &Attempt {
                    http_status: None,
                    ..failed
                },
            );
            assert_eq!(
                none,
                format!("result=failed attempts=6 http=none reason={text}")
            );
            // Four pairs, valid under the rules of `AuditDetail`.
            let pairs: Vec<(&str, &str)> = none
                .split(' ')
                .map(|p| p.split_once('=').unwrap())
                .collect();
            assert_eq!(pairs.len(), 4);
            crate::AuditDetail::new(pairs).unwrap();
        }
        // A code that is not `a-z` and `-` never reaches the log as it is.
        assert_eq!(audit_reason("Bad Code"), "other");
        assert_eq!(audit_reason(""), "other");
    }

    #[test]
    fn an_attempt_must_make_sense() {
        let delivered = Attempt {
            outcome: AttemptOutcome::Delivered,
            http_status: Some(200),
            error: None,
            retry_at: None,
        };
        assert!(valid_attempt(&delivered));
        assert!(!valid_attempt(&Attempt {
            error: Some("x"),
            ..delivered
        }));
        assert!(!valid_attempt(&Attempt {
            outcome: AttemptOutcome::Failed,
            error: None,
            ..delivered
        }));
    }
}
