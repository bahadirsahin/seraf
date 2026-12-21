//! The UI's view of runner and personal identities: a list, enrollment tokens and revoking.

use seraf_auth::audit::Actor;
use seraf_core::IdentityName;
use zeroize::Zeroizing;

/// Who makes a UI write, for the store's audit row: the actor, and which tunnel peer and
/// session it came through.
///
/// The session is the public short id that the UI's own audit rows record, never the cookie
/// or any token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiActor {
    /// The actor written to the audit row.
    pub actor: Actor,
    /// The uid of the tunnel peer, if known.
    pub peer_uid: Option<u32>,
    /// The short public session id. `None` writes the row without a session detail.
    pub session: Option<String>,
}

impl UiActor {
    /// An actor with no peer or session.
    #[must_use]
    pub const fn bare(actor: Actor) -> Self {
        Self {
            actor,
            peer_uid: None,
            session: None,
        }
    }
}

impl std::fmt::Display for UiActor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.actor.fmt(f)
    }
}

/// Whether an identity is a machine or a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerKind {
    /// A CI runner.
    Runner,
    /// A person's identity.
    Personal,
}

impl RunnerKind {
    /// The word shown in the table.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Runner => "runner",
            Self::Personal => "personal",
        }
    }
}

/// Where an identity is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerStatus {
    /// Created, not enrolled yet.
    Pending,
    /// Enrolled.
    Active,
    /// Revoked.
    Revoked,
}

impl RunnerStatus {
    /// The word shown in the table.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

/// What one access rule covers. A name of `*` means any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerScope {
    /// Everything.
    Global,
    /// One repository (or `*`).
    Repository(String),
    /// One environment of a repository; the flag is `allow_protected`.
    Environment(String, String, bool),
}

impl RunnerScope {
    /// `Global`, `repo` or `repo / env`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Global => "Global".to_owned(),
            Self::Repository(r) => r.clone(),
            Self::Environment(r, e, false) => format!("{r} / {e}"),
            Self::Environment(r, e, true) => format!("{r} / {e} (protected)"),
        }
    }
}

/// One identity as the UI sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerRow {
    /// Name.
    pub name: String,
    /// Machine or person.
    pub kind: RunnerKind,
    /// Status.
    pub status: RunnerStatus,
    /// Serial of the current certificate, as hex.
    pub serial: Option<String>,
    /// When the current certificate expires, Unix seconds.
    pub certificate_not_after: Option<i64>,
    /// When a request last used the identity, Unix seconds.
    pub last_seen_at: Option<i64>,
    /// False when the row failed its integrity check.
    pub verified: bool,
    /// The rules of the identity.
    pub scopes: Vec<RunnerScope>,
}

/// Why the store refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RunnerStoreError {
    /// The store is sealed.
    #[error("the store is sealed")]
    Sealed,
    /// No such identity.
    #[error("no such identity")]
    NotFound,
    /// An identity with this name exists.
    #[error("the identity exists")]
    Exists,
    /// The server has no certificate authority yet.
    #[error("no certificate authority")]
    NoCa,
    /// The lifetime is outside what a token may have.
    #[error("the lifetime is not allowed")]
    BadTtl,
    /// The token could not be made after this request had created the identity; the
    /// identity was removed again, so nothing is left behind.
    #[error("the token could not be made; the new identity was removed")]
    NewIdentityRemoved,
    /// The token could not be made (or its identity changed) after this request had created
    /// the identity, and the identity could not be removed safely: it was left in place.
    #[error("the token could not be made; the new identity was left in place")]
    NewIdentityLeft,
    /// The access data holds as many rows as it may.
    #[error("the access data is full")]
    Full {
        /// The rows the change would have left.
        rows: u64,
        /// The most rows the access data may hold.
        max: u64,
    },
    /// Any other failure.
    #[error("the store is unavailable")]
    Unavailable,
}

/// For whom a token is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenFor {
    /// An identity that exists.
    Existing(IdentityName),
    /// A new identity, made together with the token. It has no rules.
    New(IdentityName, RunnerKind),
}

/// A token just made. The token is in zeroizing memory and `Debug` hides it.
pub struct IssuedToken {
    /// The identity.
    pub name: String,
    /// The identity was made by this request.
    pub created: bool,
    /// The token's written form. Shown once.
    pub token: Zeroizing<String>,
    /// The token's id (not secret).
    pub token_id: String,
    /// When it stops working, Unix seconds.
    pub expires_at: i64,
    /// The CA's pin.
    pub pin: String,
    /// The first server name of the daemon; empty if there is none.
    pub server_name: String,
}

impl std::fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedToken")
            .field("name", &self.name)
            .field("token", &"[REDACTED]")
            .field("token_id", &self.token_id)
            .finish_non_exhaustive()
    }
}

/// Synchronous access to identities. The UI calls it on blocking threads.
///
/// Rules are not written here: they stay with `serafd rule`.
pub trait RunnerStore: Send + Sync {
    /// All identities, sorted by name.
    fn list(&self) -> Result<Vec<RunnerRow>, RunnerStoreError>;
    /// Makes an enrollment token, and the identity first if it is new, as `serafd identity add`
    /// and `serafd token create` do. A new token replaces the identity's unused one.
    ///
    /// The store writes the one audit row of each change, with `actor` as the actor.
    fn issue_token(
        &self,
        actor: &UiActor,
        who: &TokenFor,
        ttl_secs: u32,
    ) -> Result<IssuedToken, RunnerStoreError>;
    /// Revokes an identity: its certificates and unused token stop working; its rules stay.
    /// The store writes the audit row, with `actor` as the actor.
    fn revoke(&self, actor: &UiActor, name: &IdentityName) -> Result<(), RunnerStoreError>;
}

/// The lifetimes the token form offers, in seconds.
pub const TTL_CHOICES: [(u32, &str); 4] = [
    (900, "15 minutes"),
    (1800, "30 minutes"),
    (3600, "1 hour"),
    (86_400, "24 hours"),
];

/// `first4…last4` of a hex serial; a short one is shown whole.
#[must_use]
pub fn short_serial(serial: &str) -> String {
    let n = serial.chars().count();
    if n <= 8 {
        return serial.to_owned();
    }
    let head: String = serial.chars().take(4).collect();
    let tail: String = serial.chars().skip(n - 4).collect();
    format!("{head}\u{2026}{tail}")
}

#[cfg(any(test, feature = "test-util"))]
pub use memory::{FAKE_TOKEN, MemoryRunners};

#[cfg(any(test, feature = "test-util"))]
mod memory {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::UiActor;
    use seraf_core::IdentityName;
    use zeroize::Zeroizing;

    use super::{
        IssuedToken, RunnerRow, RunnerStatus, RunnerStore, RunnerStoreError, TTL_CHOICES, TokenFor,
    };

    /// Identities in memory, for tests. Tokens are fake.
    pub struct MemoryRunners {
        rows: Mutex<Vec<RunnerRow>>,
        fail: Mutex<Option<RunnerStoreError>>,
        issue_fail: Mutex<Option<RunnerStoreError>>,
        log: Mutex<Vec<String>>,
    }

    impl Default for MemoryRunners {
        fn default() -> Self {
            Self::new()
        }
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The token every call makes. Tests look for it in places it must not be.
    pub const FAKE_TOKEN: &str =
        "seraf_enr_7QX2M9XD4TPAH3RW8YNC2VBEQ5ZJ6MFA7QX2M9XD4TPAH3RW8YNC2VBE";

    impl MemoryRunners {
        /// An empty list.
        #[must_use]
        pub fn new() -> Self {
            Self {
                rows: Mutex::new(Vec::new()),
                fail: Mutex::new(None),
                issue_fail: Mutex::new(None),
                log: Mutex::new(Vec::new()),
            }
        }

        /// Replaces the identities.
        pub fn set(&self, rows: Vec<RunnerRow>) {
            *lock(&self.rows) = rows;
        }

        /// Makes every call fail (or work again with `None`).
        pub fn set_error(&self, e: Option<RunnerStoreError>) {
            *lock(&self.fail) = e;
        }

        /// Makes only `issue_token` fail (or work again with `None`).
        pub fn set_issue_error(&self, e: Option<RunnerStoreError>) {
            *lock(&self.issue_fail) = e;
        }

        /// What the write calls did, as `issue:<name>:<new|existing>:<ttl>` and `revoke:<name>`.
        #[must_use]
        pub fn log(&self) -> Vec<String> {
            lock(&self.log).clone()
        }

        fn failing(&self) -> Result<(), RunnerStoreError> {
            lock(&self.fail).map_or(Ok(()), Err)
        }
    }

    impl RunnerStore for MemoryRunners {
        fn list(&self) -> Result<Vec<RunnerRow>, RunnerStoreError> {
            self.failing()?;
            Ok(lock(&self.rows).clone())
        }

        fn issue_token(
            &self,
            actor: &UiActor,
            who: &TokenFor,
            ttl_secs: u32,
        ) -> Result<IssuedToken, RunnerStoreError> {
            self.failing()?;
            if let Some(e) = *lock(&self.issue_fail) {
                return Err(e);
            }
            if !TTL_CHOICES.iter().any(|(s, _)| *s == ttl_secs) {
                return Err(RunnerStoreError::BadTtl);
            }
            let mut rows = lock(&self.rows);
            let (name, created) = match who {
                TokenFor::Existing(n) => {
                    if !rows.iter().any(|r| r.name == n.as_str()) {
                        return Err(RunnerStoreError::NotFound);
                    }
                    (n.as_str().to_owned(), false)
                }
                TokenFor::New(n, kind) => {
                    if rows.iter().any(|r| r.name == n.as_str()) {
                        return Err(RunnerStoreError::Exists);
                    }
                    rows.push(RunnerRow {
                        name: n.as_str().to_owned(),
                        kind: *kind,
                        status: RunnerStatus::Pending,
                        serial: None,
                        certificate_not_after: None,
                        last_seen_at: None,
                        verified: true,
                        scopes: Vec::new(),
                    });
                    (n.as_str().to_owned(), true)
                }
            };
            drop(rows);
            lock(&self.log).push(format!(
                "issue:{actor}:{name}:{}:{ttl_secs}",
                if created { "new" } else { "existing" }
            ));
            Ok(IssuedToken {
                name,
                created,
                token: Zeroizing::new(FAKE_TOKEN.to_owned()),
                token_id: "00000000000000000042".to_owned(),
                expires_at: 1_700_000_010 + i64::from(ttl_secs),
                pin: "sha256:9c1e4b00d07f".to_owned(),
                server_name: "seraf.example.internal".to_owned(),
            })
        }

        fn revoke(&self, actor: &UiActor, name: &IdentityName) -> Result<(), RunnerStoreError> {
            self.failing()?;
            let mut rows = lock(&self.rows);
            let row = rows
                .iter_mut()
                .find(|r| r.name == name.as_str())
                .ok_or(RunnerStoreError::NotFound)?;
            row.status = RunnerStatus::Revoked;
            drop(rows);
            lock(&self.log).push(format!("revoke:{actor}:{name}"));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::short_serial;

    #[test]
    fn serials_are_shortened_to_first_and_last_four() {
        assert_eq!(short_serial(""), "");
        assert_eq!(short_serial("abcd"), "abcd");
        assert_eq!(short_serial("abcdefgh"), "abcdefgh");
        assert_eq!(short_serial("abcdefghi"), "abcd\u{2026}fghi");
        assert_eq!(short_serial("0123456789ab"), "0123\u{2026}89ab");
        // Characters, not bytes: no split inside a multibyte character.
        assert_eq!(
            short_serial("ééééé\u{00e8}\u{00e8}\u{00e8}\u{00e8}"),
            "éééé\u{2026}\u{00e8}\u{00e8}\u{00e8}\u{00e8}"
        );
    }
}
