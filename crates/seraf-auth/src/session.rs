//! Sessions, session tokens and CSRF tokens.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use blake2::Blake2b;
use blake2::digest::Digest;
use blake2::digest::typenum::U32;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::consts::{LABEL_SESSION, MAX_SESSIONS, MAX_SESSIONS_PER_USER, SESSION_IDLE, SETUP_IDLE};
use crate::password::PasswordHash;
use crate::rand::{self, RandomError};
use crate::store::{SessionStore, StorageError};
use crate::totp::TotpSecret;
use crate::types::UserId;

const TOKEN_BYTES: usize = 32;
const TOKEN_CHARS: usize = 43;

/// The secret in the cookie: 32 random bytes, base64url without padding.
pub struct SessionToken(Zeroizing<String>);

impl SessionToken {
    /// A new random token.
    pub fn generate() -> Result<Self, RandomError> {
        let raw = rand::bytes::<TOKEN_BYTES>()?;
        Ok(Self(Zeroizing::new(Base64UrlUnpadded::encode_string(
            &*raw,
        ))))
    }

    /// Parses a cookie value. `None` unless it has the exact shape of a token.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        if s.len() != TOKEN_CHARS {
            return None;
        }
        let mut raw = Zeroizing::new([0_u8; TOKEN_BYTES + 1]);
        let n = Base64UrlUnpadded::decode(s, &mut *raw).ok()?.len();
        (n == TOKEN_BYTES).then(|| Self(Zeroizing::new(s.to_owned())))
    }

    /// The cookie value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The store key: `BLAKE2b-256(lp8("seraf/ui-session") | 0x01 | token)`.
    #[must_use]
    pub fn id(&self) -> SessionId {
        let mut h = Blake2b::<U32>::new();
        h.update([u8::try_from(LABEL_SESSION.len()).unwrap_or(0)]);
        h.update(LABEL_SESSION);
        h.update([0x01]);
        h.update(self.0.as_bytes());
        SessionId(h.finalize().into())
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(..)")
    }
}

/// The server-side key of a session (a hash of the token).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; 32]);

impl SessionId {
    /// The first 8 hex characters, for audit details.
    #[must_use]
    pub fn short(&self) -> String {
        use std::fmt::Write as _;
        self.0
            .iter()
            .take(4)
            .fold(String::with_capacity(8), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionId({})", self.short())
    }
}

/// The synchronizer token of a session: 32 random bytes.
#[derive(Clone)]
pub struct CsrfToken(Zeroizing<[u8; 32]>);

impl CsrfToken {
    /// A new random token.
    pub fn generate() -> Result<Self, RandomError> {
        Ok(Self(Zeroizing::new(*rand::bytes::<32>()?)))
    }

    /// The value for `hx-headers`, base64url without padding.
    #[must_use]
    pub fn encode(&self) -> String {
        Base64UrlUnpadded::encode_string(&*self.0)
    }

    /// Constant-time comparison with a submitted value.
    #[must_use]
    pub fn matches(&self, submitted: &str) -> bool {
        let expected = Zeroizing::new(self.encode());
        expected.len() == submitted.len()
            && bool::from(expected.as_bytes().ct_eq(submitted.as_bytes()))
    }
}

impl fmt::Debug for CsrfToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CsrfToken(..)")
    }
}

/// How far a session has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    /// Temporary password accepted; a new password is due.
    SetupPassword,
    /// New password chosen; the TOTP key must be confirmed.
    SetupTotp,
    /// A new TOTP key must be confirmed. `forced` after a recovery-code sign-in.
    ReenrollTotp {
        /// True if it cannot be cancelled.
        forced: bool,
    },
    /// Recovery codes must be saved.
    RecoveryCodes,
    /// A full session.
    Full,
}

/// Idle limit of a stage, in seconds.
#[must_use]
pub const fn idle_secs(stage: Stage) -> i64 {
    match stage {
        Stage::Full | Stage::ReenrollTotp { forced: false } => SESSION_IDLE,
        _ => SETUP_IDLE,
    }
}

/// A server-side session.
#[derive(Clone)]
pub struct Session {
    /// Key (hash of the token).
    pub id: SessionId,
    /// The user.
    pub user: UserId,
    /// The user's `auth_epoch` when this session was issued.
    pub auth_epoch: u32,
    /// Current stage.
    pub stage: Stage,
    /// Synchronizer token.
    pub csrf: CsrfToken,
    /// Uid of the peer that created the session.
    pub peer_uid: Option<u32>,
    /// Creation (or stage start) time.
    pub created_at: i64,
    /// Last request time.
    pub last_seen_at: i64,
    /// Absolute end.
    pub expires_at: i64,
    /// Last successful step-up.
    pub reauth_at: Option<i64>,
    /// Failed step-ups.
    pub failed_reauth: u8,
    /// Wrong codes during TOTP setup.
    pub failed_confirm: u8,
    /// A new password hash kept until setup completes.
    pub pending_password: Option<PasswordHash>,
    /// A new TOTP key kept until setup completes.
    pub pending_totp: Option<Arc<TotpSecret>>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("user", &self.user)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

/// Sessions in memory. This is also the production store.
pub struct MemorySessionStore {
    inner: Mutex<Inner>,
    #[cfg(any(test, feature = "test-util"))]
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    per_user: usize,
    total: usize,
}

/// Revocation counters read at the start of a sign-in.
///
/// `global` is raised only by [`SessionStore::remove_all`]; `user` is raised by
/// removing a user's sessions without keeping one, and by `replace_user`.
/// Signing out one's *other* sessions raises nothing, so it cannot disturb anybody.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Generation {
    /// The store-wide counter.
    pub global: u64,
    /// The counter of one user.
    pub user: u64,
}

#[derive(Default)]
struct Inner {
    map: HashMap<SessionId, Session>,
    global: u64,
    users: HashMap<UserId, u64>,
}

impl Inner {
    fn generation(&self, user: UserId) -> Generation {
        Generation {
            global: self.global,
            user: self.users.get(&user).copied().unwrap_or(0),
        }
    }

    fn raise_user(&mut self, user: UserId) {
        *self.users.entry(user).or_insert(0) += 1;
    }
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inner")
            .field("sessions", &self.map.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for MemorySessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySessionStore").finish_non_exhaustive()
    }
}

impl Default for MemorySessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemorySessionStore {
    /// A store with the ADR's limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(MAX_SESSIONS_PER_USER, MAX_SESSIONS)
    }

    /// A store with explicit limits.
    #[must_use]
    pub fn with_limits(per_user: usize, total: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            #[cfg(any(test, feature = "test-util"))]
            hook: Mutex::new(None),
            per_user,
            total,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` once, just before the next generation check: a revocation that arrives
    /// while a sign-in is in flight.
    #[cfg(any(test, feature = "test-util"))]
    pub fn on_next_generation_check(&self, f: Box<dyn FnOnce() + Send>) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    #[cfg(any(test, feature = "test-util"))]
    fn run_check_hook(&self) {
        let f = self
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(f) = f {
            f();
        }
    }

    /// Number of sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().map.len()
    }

    /// Whether there are no sessions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().map.is_empty()
    }

    fn add(&self, map: &mut HashMap<SessionId, Session>, s: Session) {
        while map.values().filter(|x| x.user == s.user).count() >= self.per_user {
            match oldest(map.values().filter(|x| x.user == s.user)) {
                Some(id) => map.remove(&id),
                None => break,
            };
        }
        while map.len() >= self.total {
            match oldest(map.values()) {
                Some(id) => map.remove(&id),
                None => break,
            };
        }
        map.insert(s.id, s);
    }
}

fn oldest<'a>(it: impl Iterator<Item = &'a Session>) -> Option<SessionId> {
    it.min_by_key(|s| (s.created_at, s.last_seen_at))
        .map(|s| s.id)
}

impl SessionStore for MemorySessionStore {
    fn generation(&self, user: UserId) -> Result<Generation, StorageError> {
        Ok(self.lock().generation(user))
    }

    fn generation_ok(&self, user: UserId, expected: &Generation) -> Result<bool, StorageError> {
        #[cfg(any(test, feature = "test-util"))]
        self.run_check_hook();
        Ok(self.lock().generation(user) == *expected)
    }

    fn insert(&self, s: Session, expected: &Generation) -> Result<(), StorageError> {
        let mut g = self.lock();
        if g.generation(s.user) != *expected {
            return Err(StorageError::Conflict);
        }
        self.add(&mut g.map, s);
        Ok(())
    }

    fn replace(&self, old: &SessionId, new: Session) -> Result<(), StorageError> {
        let mut g = self.lock();
        if g.map.remove(old).is_none() {
            return Err(StorageError::Conflict);
        }
        self.add(&mut g.map, new);
        Ok(())
    }

    fn replace_user(&self, old: &SessionId, new: Session) -> Result<(), StorageError> {
        let mut g = self.lock();
        if !g.map.contains_key(old) {
            return Err(StorageError::Conflict);
        }
        g.raise_user(new.user);
        g.map.retain(|_, s| s.user != new.user);
        self.add(&mut g.map, new);
        Ok(())
    }

    fn get(&self, id: &SessionId) -> Result<Option<Session>, StorageError> {
        Ok(self.lock().map.get(id).cloned())
    }

    fn modify(
        &self,
        id: &SessionId,
        f: &mut dyn FnMut(&mut Session),
    ) -> Result<bool, StorageError> {
        let mut g = self.lock();
        match g.map.get_mut(id) {
            Some(s) => {
                f(s);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn remove(&self, id: &SessionId) -> Result<Option<Session>, StorageError> {
        Ok(self.lock().map.remove(id))
    }

    fn remove_user(&self, user: UserId, keep: Option<&SessionId>) -> Result<usize, StorageError> {
        let mut g = self.lock();
        if keep.is_none() {
            g.raise_user(user);
        }
        let before = g.map.len();
        g.map.retain(|id, s| s.user != user || Some(id) == keep);
        Ok(before - g.map.len())
    }

    fn remove_all(&self) -> Result<usize, StorageError> {
        let mut g = self.lock();
        g.global += 1;
        let n = g.map.len();
        g.map.clear();
        Ok(n)
    }

    fn list_user(&self, user: UserId) -> Result<Vec<Session>, StorageError> {
        Ok(self
            .lock()
            .map
            .values()
            .filter(|s| s.user == user)
            .cloned()
            .collect())
    }

    fn remove_expired(&self, now: i64) -> Result<usize, StorageError> {
        let mut g = self.lock();
        let before = g.map.len();
        g.map
            .retain(|_, s| now < s.expires_at && now - s.last_seen_at < idle_secs(s.stage));
        Ok(before - g.map.len())
    }
}
