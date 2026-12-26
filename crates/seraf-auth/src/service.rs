//! The authenticator: sign-in, setup, sessions, step-up and container commands.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use crate::audit::{Actor, AuditOutcome, AuditRecord, Detail, action};
use crate::clock::Clock;
use crate::consts::{
    ENROLL_MAX_WRONG, REAUTH_MAX_WRONG, REAUTH_VALID, RECOVERY_CODE_CHARS, SESSION_MAX, SETUP_MAX,
    TEMP_MAX, TEMP_MIN, TEMP_PASSWORD_CHARS,
};
use crate::crockford;
use crate::error::{AuthError, SessionEnd};
use crate::password::{
    Hasher, PasswordHash, PasswordParams, PasswordPolicyError, check_new_password,
    normalize_password,
};
use crate::permission::{Permission, allows};
use crate::ratelimit::LoginLimiter;
use crate::recovery::{self, RecoveryCodes};
use crate::session::{CsrfToken, Generation, Session, SessionToken, Stage, idle_secs};
use crate::store::{AuditSink, SessionStore, StorageError, UserStore};
use crate::temp::TempPassword;
use crate::totp::{self, TotpEnrollment, TotpSecret};
use crate::turn::Turn;
use crate::types::{
    CredentialUpdate, NewUser, Role, TempCredential, TotpUpdate, User, UserId, UserState, Username,
};

/// Settings of the authenticator.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Argon2id parameters for new hashes.
    pub password_params: PasswordParams,
    /// Name shown in authenticator apps.
    pub issuer: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            password_params: PasswordParams::RECOMMENDED,
            issuer: "Seraf".to_owned(),
        }
    }
}

/// What the authenticator knows about one request.
#[derive(Clone, Default)]
pub struct RequestContext {
    /// Uid of the peer on the UI socket.
    pub peer_uid: Option<u32>,
    /// The `User-Agent` header, if any (sanitized before it is audited).
    pub user_agent: Option<String>,
    /// Every session cookie value the request carried; sign-in deletes these sessions.
    /// They are zeroized on drop and never printed.
    pub presented_tokens: Vec<Zeroizing<String>>,
}

impl fmt::Debug for RequestContext {
    /// Prints the peer uid and the number of presented tokens, never their values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestContext")
            .field("peer_uid", &self.peer_uid)
            .field("presented_tokens", &self.presented_tokens.len())
            .finish_non_exhaustive()
    }
}

/// Whether a request refreshes the idle timer of its session.
///
/// The web layer passes `NoRefresh` for requests with `Sec-Fetch-Site: same-site` or
/// `cross-site`, so another site cannot keep a session alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Update `last_seen_at`.
    Refresh,
    /// Leave it alone.
    NoRefresh,
}

/// The sign-in form.
pub struct LoginForm {
    /// Username as typed.
    pub username: String,
    /// Password (or the temporary password).
    pub password: Zeroizing<String>,
    /// TOTP code (ignored for a temporary password).
    pub code: String,
}

impl fmt::Debug for LoginForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginForm(..)")
    }
}

/// The recovery-code sign-in form.
pub struct RecoveryLoginForm {
    /// Username as typed.
    pub username: String,
    /// Password.
    pub password: Zeroizing<String>,
    /// One recovery code.
    pub recovery_code: Zeroizing<String>,
}

impl fmt::Debug for RecoveryLoginForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryLoginForm(..)")
    }
}

/// A new session and its cookie value.
pub struct Issued {
    /// The cookie value (shown once).
    pub token: SessionToken,
    /// The stored session.
    pub session: Session,
}

impl fmt::Debug for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

/// An authenticated request.
#[derive(Debug, Clone)]
pub struct Authed {
    /// The session as it is now.
    pub session: Session,
    /// The user as freshly read.
    pub user: User,
}

struct Mint {
    user: UserId,
    epoch: u32,
    stage: Stage,
    created_at: i64,
    expires_at: i64,
    reauth_at: Option<i64>,
    pending_password: Option<PasswordHash>,
    pending_totp: Option<Arc<TotpSecret>>,
}

impl Mint {
    /// Same user, epoch and lifetime as `s`, with no pending data.
    fn like(s: &Session, stage: Stage) -> Self {
        Self {
            user: s.user,
            epoch: s.auth_epoch,
            stage,
            created_at: s.created_at,
            expires_at: s.expires_at,
            reauth_at: None,
            pending_password: None,
            pending_totp: None,
        }
    }
}

/// Sign-in, sessions and account changes. All methods are synchronous.
pub struct Authenticator {
    cfg: AuthConfig,
    users: Arc<dyn UserStore>,
    sessions: Arc<dyn SessionStore>,
    audit: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
    hasher: Hasher,
    limiter: Mutex<LoginLimiter>,
    dummy_totp: TotpSecret,
}

impl fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Authenticator(..)")
    }
}

fn limiter_key(username: &str) -> String {
    username
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(64)
        .collect()
}

fn epoch_err(e: StorageError) -> AuthError {
    match e {
        StorageError::Conflict => AuthError::SessionInvalid(SessionEnd::Revoked),
        other => other.into(),
    }
}

impl Authenticator {
    /// Creates the authenticator and its dummy hash.
    pub fn new(
        cfg: AuthConfig,
        users: Arc<dyn UserStore>,
        sessions: Arc<dyn SessionStore>,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AuthError> {
        Self::new_sharing(cfg, users, sessions, audit, clock, Arc::default())
    }

    /// Like [`Self::new`], with the turn for large memory that the store's key derivations
    /// share.
    pub fn new_sharing(
        cfg: AuthConfig,
        users: Arc<dyn UserStore>,
        sessions: Arc<dyn SessionStore>,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
        turn: Arc<Turn>,
    ) -> Result<Self, AuthError> {
        let hasher = Hasher::new_sharing(cfg.password_params, turn)?;
        let now = clock.now();
        Ok(Self {
            cfg,
            users,
            sessions,
            audit,
            clock,
            hasher,
            limiter: Mutex::new(LoginLimiter::new(now)),
            dummy_totp: TotpSecret::generate()?,
        })
    }

    /// The password hasher (tests read its run counter).
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub const fn hasher(&self) -> &Hasher {
        &self.hasher
    }

    /// Replaces the sign-in limiter, for tests that need a small table.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_limiter(&self, l: LoginLimiter) {
        *self.limiter() = l;
    }

    fn now(&self) -> i64 {
        self.clock.now()
    }

    fn limiter(&self) -> MutexGuard<'_, LoginLimiter> {
        self.limiter.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(
        &self,
        actor: Actor,
        action: &'static str,
        outcome: AuditOutcome,
        detail: String,
    ) -> AuditRecord {
        AuditRecord {
            at: self.now(),
            actor,
            action,
            outcome,
            detail,
        }
    }

    fn emit(&self, actor: Actor, action: &'static str, outcome: AuditOutcome, detail: String) {
        self.audit
            .record(&self.record(actor, action, outcome, detail));
    }

    fn base_detail(ctx: &RequestContext) -> Detail {
        Detail::new().peer(ctx.peer_uid)
    }

    fn drop_presented(&self, ctx: &RequestContext) {
        for t in &ctx.presented_tokens {
            if let Some(tok) = SessionToken::parse(t.as_str())
                && let Err(e) = self.sessions.remove(&tok.id())
            {
                tracing::warn!(error = %e, "could not delete a presented session");
            }
        }
    }

    fn gate(
        &self,
        ctx: &RequestContext,
        key: &str,
        now: i64,
        action: &'static str,
        actor: Actor,
    ) -> Result<(), AuthError> {
        let r = self.limiter().check(key, ctx.peer_uid, now);
        match r {
            Ok(()) => Ok(()),
            Err(refused) => {
                if let Some(note) = refused.note {
                    let d = Self::base_detail(ctx)
                        .kv("reason", "rate_limited")
                        .kv("limit", note.limit)
                        .num("failures", u64::from(note.failures))
                        .ua(ctx.user_agent.as_deref())
                        .build();
                    self.emit(actor, action, AuditOutcome::Denied, d);
                }
                Err(AuthError::RetryAfter(refused.retry.0))
            }
        }
    }

    fn lookup(
        &self,
        name: Option<&Username>,
    ) -> Result<Option<(User, crate::types::Credentials)>, AuthError> {
        let Some(name) = name else { return Ok(None) };
        let Some(user) = self.users.find(name)? else {
            return Ok(None);
        };
        let Some(creds) = self.users.credentials(user.id)? else {
            return Ok(None);
        };
        Ok(Some((user, creds)))
    }

    fn check_password(
        &self,
        candidate: Option<&str>,
        hash: Option<&PasswordHash>,
    ) -> Result<bool, AuthError> {
        if let (Some(c), Some(h)) = (candidate, hash) {
            Ok(self.hasher.verify(c, h)?)
        } else {
            self.hasher.verify_dummy(candidate.unwrap_or(""))?;
            Ok(false)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn deny_login(
        &self,
        ctx: &RequestContext,
        key: &str,
        now: i64,
        user: Option<&User>,
        method: &str,
        reason: &str,
        count: bool,
        err: AuthError,
    ) -> AuthError {
        if count {
            self.limiter().failure(key, ctx.peer_uid, now);
        }
        let mut d = Self::base_detail(ctx)
            .kv("method", method)
            .kv("reason", reason);
        if let Some(u) = user {
            d = d.kv("account", u.username.as_str());
        }
        let d = d.ua(ctx.user_agent.as_deref()).build();
        self.emit(Actor::Anonymous, action::LOGIN, AuditOutcome::Denied, d);
        err
    }

    fn build(&self, ctx: &RequestContext, m: Mint) -> Result<Issued, AuthError> {
        let token = SessionToken::generate()?;
        let now = self.now();
        let session = Session {
            id: token.id(),
            user: m.user,
            auth_epoch: m.epoch,
            stage: m.stage,
            csrf: CsrfToken::generate()?,
            peer_uid: ctx.peer_uid,
            created_at: m.created_at,
            last_seen_at: now,
            expires_at: m.expires_at,
            reauth_at: m.reauth_at,
            failed_reauth: 0,
            failed_confirm: 0,
            pending_password: m.pending_password,
            pending_totp: m.pending_totp,
        };
        Ok(Issued { token, session })
    }

    /// Fails with `SessionInvalid(Revoked)` if sessions were revoked since the request
    /// began. Called before a one-time credential is spent.
    fn check_generation(&self, user: UserId, g: &Generation) -> Result<(), AuthError> {
        if self.sessions.generation_ok(user, g)? {
            Ok(())
        } else {
            Err(AuthError::SessionInvalid(SessionEnd::Revoked))
        }
    }

    /// Replaces `old` atomically; `SessionInvalid(Revoked)` if it is already gone.
    fn rotate(&self, ctx: &RequestContext, old: &Session, m: Mint) -> Result<Issued, AuthError> {
        let issued = self.build(ctx, m)?;
        self.sessions
            .replace(&old.id, issued.session.clone())
            .map_err(epoch_err)?;
        Ok(issued)
    }

    /// Like [`Self::rotate`], and ends every other session of the user in the same step.
    fn rotate_user(
        &self,
        ctx: &RequestContext,
        old: &Session,
        m: Mint,
    ) -> Result<Issued, AuthError> {
        let issued = self.build(ctx, m)?;
        self.sessions
            .replace_user(&old.id, issued.session.clone())
            .map_err(epoch_err)?;
        Ok(issued)
    }

    fn session_detail(ctx: &RequestContext, s: &Session) -> Detail {
        Self::base_detail(ctx).session(&s.id)
    }

    // ---- sign-in ----------------------------------------------------------

    /// Signs in with username, password and TOTP code, or with a temporary password.
    #[allow(clippy::too_many_lines)]
    pub fn login(&self, ctx: &RequestContext, form: &LoginForm) -> Result<Issued, AuthError> {
        self.drop_presented(ctx);
        let now = self.now();
        let key = limiter_key(&form.username);
        self.gate(ctx, &key, now, action::LOGIN, Actor::Anonymous)?;
        let name = Username::parse(form.username.trim()).ok();
        let found = self.lookup(name.as_ref())?;
        let uid = found.as_ref().map_or(UserId(0), |(u, _)| u.id);
        let generation = self.sessions.generation(uid)?;
        let pending = found
            .as_ref()
            .is_some_and(|(u, _)| u.state == UserState::PendingSetup);

        let candidate: Option<Zeroizing<String>> = if pending {
            crockford::canonicalize(&form.password, TEMP_PASSWORD_CHARS)
        } else {
            normalize_password(&form.password).ok()
        };
        let pw_ok = self.check_password(
            candidate.as_deref().map(String::as_str),
            found.as_ref().map(|(_, c)| &c.password_hash),
        )?;
        let step = match &found {
            Some((_, c)) if !pending => c
                .totp
                .as_ref()
                .and_then(|s| totp::verify(s, &form.code, now)),
            Some(_) => None,
            None => {
                let _ = totp::verify(&self.dummy_totp, &form.code, now);
                None
            }
        };
        let method = if pending {
            "temporary_password"
        } else {
            "password_totp"
        };
        let fail = |user: Option<&User>| {
            self.deny_login(
                ctx,
                &key,
                now,
                user,
                method,
                "invalid_credentials",
                true,
                AuthError::InvalidCredentials,
            )
        };
        let Some((user, creds)) = found else {
            return Err(fail(None));
        };
        if !pw_ok || (!pending && step.is_none()) {
            return Err(fail(Some(&user)));
        }

        // Every supplied factor is verified; specific messages are allowed from here.
        let stage;
        let expires_at;
        if pending {
            let deny = |reason: &str, err: AuthError| {
                Err(self.deny_login(ctx, &key, now, Some(&user), method, reason, false, err))
            };
            if user.temp_used_at.is_some() {
                return deny("temporary_password_used", AuthError::TemporaryPasswordUsed);
            }
            let Some(temp_end) = user.temp_expires_at.filter(|e| now < *e) else {
                return deny(
                    "temporary_password_expired",
                    AuthError::TemporaryPasswordExpired,
                );
            };
            if user.disabled {
                return deny("account_disabled", AuthError::AccountDisabled);
            }
            self.check_generation(user.id, &generation)?;
            stage = Stage::SetupPassword;
            expires_at = (now + SETUP_MAX).min(temp_end);
        } else {
            if user.disabled {
                return Err(self.deny_login(
                    ctx,
                    &key,
                    now,
                    Some(&user),
                    method,
                    "account_disabled",
                    false,
                    AuthError::AccountDisabled,
                ));
            }
            let Some(step) = step else {
                return Err(fail(Some(&user)));
            };
            self.check_generation(user.id, &generation)?;
            if !self.users.accept_totp_step(user.id, step)? {
                return Err(fail(Some(&user)));
            }
            if user.state == UserState::Active {
                stage = Stage::Full;
                expires_at = now + SESSION_MAX;
            } else {
                stage = Stage::RecoveryCodes;
                expires_at = now + SETUP_MAX;
            }
            self.maybe_rehash(
                &user,
                &creds.password_hash,
                candidate.as_deref().map(String::as_str),
            );
        }

        // The session is built first so the audit entry can carry its id. For a
        // temporary password the entry is written in the same transaction that spends
        // the credential; otherwise it is written after the session is stored.
        let issued = self.build(
            ctx,
            Mint {
                user: user.id,
                epoch: user.auth_epoch,
                stage,
                created_at: now,
                expires_at,
                reauth_at: None,
                pending_password: None,
                pending_totp: None,
            },
        )?;
        let d = Self::session_detail(ctx, &issued.session)
            .kv("method", method)
            .ua(ctx.user_agent.as_deref())
            .build();
        let record = self.record(
            Actor::User(user.username.clone()),
            action::LOGIN,
            AuditOutcome::Success,
            d,
        );
        if pending && !self.users.consume_temp_password(user.id, now, &record)? {
            return Err(self.deny_login(
                ctx,
                &key,
                now,
                Some(&user),
                method,
                "temporary_password_used",
                false,
                AuthError::TemporaryPasswordUsed,
            ));
        }
        self.limiter().success(&key);
        if let Err(e) = self.users.record_login(user.id, now) {
            tracing::warn!(error = %e, "could not record the sign-in time");
        }
        self.insert_after_spend(ctx, &issued, &generation, &user.username, method)?;
        if !pending {
            self.audit.record(&record);
        }
        Ok(issued)
    }

    fn maybe_rehash(&self, user: &User, current: &PasswordHash, password: Option<&str>) {
        let Some(pw) = password else { return };
        if !self.hasher.needs_rehash(current) {
            return;
        }
        match self.hasher.hash(pw) {
            Ok(h) => {
                if let Err(e) = self.users.rehash_password(user.id, user.auth_epoch, &h) {
                    tracing::warn!(error = %e, "could not store the rehashed password");
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not rehash the password"),
        }
    }

    /// Signs in with a recovery code. The session must then set up a new TOTP key.
    pub fn login_recovery(
        &self,
        ctx: &RequestContext,
        form: &RecoveryLoginForm,
    ) -> Result<Issued, AuthError> {
        self.drop_presented(ctx);
        let now = self.now();
        let key = limiter_key(&form.username);
        self.gate(ctx, &key, now, action::LOGIN, Actor::Anonymous)?;
        let name = Username::parse(form.username.trim()).ok();
        let found = self.lookup(name.as_ref())?;
        let uid = found.as_ref().map_or(UserId(0), |(u, _)| u.id);
        let generation = self.sessions.generation(uid)?;
        let candidate = normalize_password(&form.password).ok();
        let pw_ok = self.check_password(
            candidate.as_deref().map(String::as_str),
            found.as_ref().map(|(_, c)| &c.password_hash),
        )?;
        let method = "recovery_code";
        let existing = found.as_ref().map(|(u, _)| u);
        let fail = || {
            self.deny_login(
                ctx,
                &key,
                now,
                existing,
                method,
                "invalid_credentials",
                true,
                AuthError::InvalidCredentials,
            )
        };
        // The same read-only lookup runs whatever the password or the account was, so
        // timing does not show that the password was right. A disabled or inactive
        // account gets the generic error: the code is not checked first.
        let usable = found
            .as_ref()
            .filter(|(u, _)| u.state == UserState::Active && !u.disabled);
        let lookup_id = usable.map_or(UserId(0), |(u, _)| u.id);
        let canonical = recovery::canonicalize(&form.recovery_code);
        let code_ok = canonical.is_some();
        let code = canonical.unwrap_or_else(|| Zeroizing::new("0".repeat(RECOVERY_CODE_CHARS)));
        let exists = self.users.has_recovery_code(lookup_id, &code)?;
        let (true, true, true, Some((user, _))) = (pw_ok, code_ok, exists, usable) else {
            return Err(fail());
        };
        self.check_generation(user.id, &generation)?;
        // The session is built first so the audit entry can carry its id; the entry is
        // written in the same transaction that spends the code.
        let issued = self.build(
            ctx,
            Mint {
                user: user.id,
                epoch: user.auth_epoch,
                stage: Stage::ReenrollTotp { forced: true },
                created_at: now,
                expires_at: now + SETUP_MAX,
                reauth_at: None,
                pending_password: None,
                pending_totp: Some(Arc::new(TotpSecret::generate()?)),
            },
        )?;
        let d = Self::session_detail(ctx, &issued.session)
            .kv("method", method)
            .ua(ctx.user_agent.as_deref())
            .build();
        let record = self.record(
            Actor::User(user.username.clone()),
            action::LOGIN,
            AuditOutcome::Success,
            d,
        );
        if self
            .users
            .consume_recovery_code(user.id, &code, &record)?
            .is_none()
        {
            return Err(fail());
        }
        self.limiter().success(&key);
        if let Err(e) = self.users.record_login(user.id, now) {
            tracing::warn!(error = %e, "could not record the sign-in time");
        }
        self.insert_after_spend(ctx, &issued, &generation, &user.username, "recovery_code")?;
        Ok(issued)
    }

    /// Stores the new session after a one-time credential was spent and its success entry
    /// written. If sessions were revoked in between, the failure is recorded (best effort)
    /// next to that entry, with the same session id.
    fn insert_after_spend(
        &self,
        ctx: &RequestContext,
        issued: &Issued,
        generation: &Generation,
        username: &Username,
        method: &str,
    ) -> Result<(), AuthError> {
        self.sessions
            .insert(issued.session.clone(), generation)
            .map_err(|e| {
                let d = Self::session_detail(ctx, &issued.session)
                    .kv("method", method)
                    .kv("reason", "session_revoked_during_login")
                    .ua(ctx.user_agent.as_deref())
                    .build();
                self.emit(
                    Actor::User(username.clone()),
                    action::LOGIN,
                    AuditOutcome::Error,
                    d,
                );
                epoch_err(e)
            })
    }

    // ---- requests ---------------------------------------------------------

    /// Finds the valid session among the presented cookie values. Only a session
    /// bound to this peer is used; unknown tokens are never adopted.
    pub fn authenticate(
        &self,
        ctx: &RequestContext,
        tokens: &[&str],
        freshness: Freshness,
    ) -> Result<Authed, AuthError> {
        let mut first = None;
        for t in tokens {
            match self.authenticate_one(ctx, t, freshness) {
                Ok(a) => return Ok(a),
                Err(e @ AuthError::SessionInvalid(_)) => {
                    first.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(first.unwrap_or(AuthError::SessionInvalid(SessionEnd::Unknown)))
    }

    fn authenticate_one(
        &self,
        ctx: &RequestContext,
        token: &str,
        freshness: Freshness,
    ) -> Result<Authed, AuthError> {
        let unknown = AuthError::SessionInvalid(SessionEnd::Unknown);
        let revoked = AuthError::SessionInvalid(SessionEnd::Revoked);
        let Some(tok) = SessionToken::parse(token) else {
            return Err(unknown);
        };
        let Some(s) = self.sessions.get(&tok.id())? else {
            return Err(unknown);
        };
        if s.peer_uid != ctx.peer_uid {
            return Err(unknown);
        }
        let now = self.now();
        if now >= s.expires_at {
            return Err(AuthError::SessionInvalid(SessionEnd::Expired));
        }
        if now - s.last_seen_at >= idle_secs(s.stage) {
            return Err(AuthError::SessionInvalid(SessionEnd::Idle));
        }
        let user = self.users.get(s.user)?;
        let Some(user) = user.filter(|u| {
            !u.disabled && u.auth_epoch == s.auth_epoch && stage_matches(s.stage, u.state)
        }) else {
            self.sessions.remove(&s.id)?;
            return Err(revoked);
        };
        // Only the idle timer changes, under the store's lock; the rest of the session is
        // never written back from this copy.
        let mut fresh = None;
        let present = self.sessions.modify(&s.id, &mut |stored| {
            if freshness == Freshness::Refresh {
                stored.last_seen_at = now;
            }
            fresh = Some(stored.clone());
        })?;
        match (present, fresh) {
            (true, Some(session)) => Ok(Authed { session, user }),
            _ => Err(unknown),
        }
    }

    /// Ends the session.
    pub fn logout(&self, ctx: &RequestContext, a: &Authed) -> Result<(), AuthError> {
        self.sessions.remove(&a.session.id)?;
        let d = Self::session_detail(ctx, &a.session).build();
        self.emit(
            Actor::User(a.user.username.clone()),
            action::LOGOUT,
            AuditOutcome::Success,
            d,
        );
        Ok(())
    }

    /// Whether the submitted CSRF token is this session's.
    #[must_use]
    pub fn check_csrf(&self, a: &Authed, submitted: &str) -> bool {
        a.session.csrf.matches(submitted)
    }

    /// Requires a full session whose role holds `perm`.
    pub fn require(&self, a: &Authed, perm: Permission) -> Result<(), AuthError> {
        if a.session.stage != Stage::Full {
            return Err(AuthError::WrongStage(a.session.stage));
        }
        if allows(a.user.role, perm) {
            Ok(())
        } else {
            Err(AuthError::Forbidden {
                permission: perm,
                role: a.user.role,
            })
        }
    }

    // ---- setup ------------------------------------------------------------

    fn need_stage(a: &Authed, ok: bool) -> Result<(), AuthError> {
        if ok {
            Ok(())
        } else {
            Err(AuthError::WrongStage(a.session.stage))
        }
    }

    fn new_password_pair(
        new: &str,
        confirm: &str,
        username: &Username,
    ) -> Result<Zeroizing<String>, AuthError> {
        let n = normalize_password(new)?;
        let c = normalize_password(confirm)?;
        if *n != *c {
            return Err(PasswordPolicyError::Mismatch.into());
        }
        check_new_password(&n, username)?;
        Ok(n)
    }

    /// Setup step 1: chooses the new password. Nothing is stored yet.
    pub fn setup_password(
        &self,
        ctx: &RequestContext,
        a: &Authed,
        new: &str,
        confirm: &str,
    ) -> Result<Issued, AuthError> {
        Self::need_stage(a, a.session.stage == Stage::SetupPassword)?;
        let n = Self::new_password_pair(new, confirm, &a.user.username)?;
        // Compared against the temporary password's hash; the plaintext is not kept.
        let creds = self
            .users
            .credentials(a.user.id)?
            .ok_or(AuthError::Internal)?;
        if self.hasher.verify(&n, &creds.password_hash)? {
            return Err(PasswordPolicyError::SameAsTemporary.into());
        }
        if let Some(c) = crockford::canonicalize(&n, TEMP_PASSWORD_CHARS)
            && self.hasher.verify(&c, &creds.password_hash)?
        {
            return Err(PasswordPolicyError::SameAsTemporary.into());
        }
        let hash = self.hasher.hash(&n)?;
        let secret = Arc::new(TotpSecret::generate()?);
        self.rotate(
            ctx,
            &a.session,
            Mint {
                pending_password: Some(hash),
                pending_totp: Some(secret),
                ..Mint::like(&a.session, Stage::SetupTotp)
            },
        )
    }

    /// The pending TOTP key and URI to show.
    pub fn pending_totp(&self, a: &Authed) -> Result<TotpEnrollment, AuthError> {
        Self::need_stage(
            a,
            matches!(
                a.session.stage,
                Stage::SetupTotp | Stage::ReenrollTotp { .. }
            ),
        )?;
        let secret = a.session.pending_totp.as_ref().ok_or(AuthError::Internal)?;
        Ok(TotpEnrollment::new(
            &self.cfg.issuer,
            a.user.username.as_str(),
            secret,
        ))
    }

    /// Setup step 2: a correct code saves everything in one transaction.
    ///
    /// For a forced re-enrollment (after a recovery-code sign-in) the sign-in counts
    /// as the step-up; a full session must have used [`Self::start_reenrollment`].
    pub fn confirm_totp(
        &self,
        ctx: &RequestContext,
        a: &Authed,
        code: &str,
    ) -> Result<(Issued, RecoveryCodes), AuthError> {
        let stage = a.session.stage;
        Self::need_stage(
            a,
            matches!(stage, Stage::SetupTotp | Stage::ReenrollTotp { .. }),
        )?;
        let now = self.now();
        let secret = a.session.pending_totp.clone().ok_or(AuthError::Internal)?;
        let Some(step) = totp::verify(&secret, code, now) else {
            // Counted under the store's lock, so parallel requests cannot undo the reset.
            let replacement = Arc::new(TotpSecret::generate()?);
            let present = self.sessions.modify(&a.session.id, &mut |s| {
                s.failed_confirm = s.failed_confirm.saturating_add(1);
                if s.failed_confirm >= ENROLL_MAX_WRONG {
                    s.failed_confirm = 0;
                    s.pending_totp = Some(replacement.clone());
                }
            })?;
            if !present {
                return Err(AuthError::SessionInvalid(SessionEnd::Revoked));
            }
            let d = Self::session_detail(ctx, &a.session)
                .kv("reason", "wrong_code")
                .build();
            self.emit(
                Actor::User(a.user.username.clone()),
                action::TOTP_CONFIRM,
                AuditOutcome::Denied,
                d,
            );
            return Err(AuthError::WrongCode);
        };
        // Do not change the account if this session was already revoked.
        if self.sessions.get(&a.session.id)?.is_none() {
            return Err(AuthError::SessionInvalid(SessionEnd::Revoked));
        }
        let codes = recovery::generate()?;
        let d = Self::session_detail(ctx, &a.session).build();
        let new_epoch = if stage == Stage::SetupTotp {
            let hash = a
                .session
                .pending_password
                .clone()
                .ok_or(AuthError::Internal)?;
            let audit = self.record(
                Actor::User(a.user.username.clone()),
                action::SETUP_COMPLETE,
                AuditOutcome::Success,
                d,
            );
            self.users.complete_setup(
                a.user.id,
                a.session.auth_epoch,
                &CredentialUpdate {
                    password_hash: hash,
                    totp_secret: (*secret).clone(),
                    totp_step: step,
                    recovery_codes: &codes,
                },
                &audit,
            )
        } else {
            let audit = self.record(
                Actor::User(a.user.username.clone()),
                action::TOTP_REENROLL,
                AuditOutcome::Success,
                d,
            );
            self.users.replace_totp(
                a.user.id,
                a.session.auth_epoch,
                &TotpUpdate {
                    totp_secret: (*secret).clone(),
                    totp_step: step,
                    recovery_codes: &codes,
                },
                &audit,
            )
        }
        .map_err(epoch_err)?;
        // The epoch rose: every session of the user ends and the new one takes the new
        // epoch, in one step. It keeps the old lifetime, so a setup lasts 20 minutes in total.
        let issued = self.rotate_user(
            ctx,
            &a.session,
            Mint {
                epoch: new_epoch,
                ..Mint::like(&a.session, Stage::RecoveryCodes)
            },
        )?;
        Ok((issued, codes))
    }

    /// Creates a new set of recovery codes at the `RecoveryCodes` stage.
    pub fn issue_setup_codes(
        &self,
        ctx: &RequestContext,
        a: &Authed,
    ) -> Result<RecoveryCodes, AuthError> {
        Self::need_stage(a, a.session.stage == Stage::RecoveryCodes)?;
        self.store_new_codes(ctx, a)
    }

    fn store_new_codes(
        &self,
        ctx: &RequestContext,
        a: &Authed,
    ) -> Result<RecoveryCodes, AuthError> {
        let codes = recovery::generate()?;
        let audit = self.record(
            Actor::User(a.user.username.clone()),
            action::RECOVERY_ISSUE,
            AuditOutcome::Success,
            Self::session_detail(ctx, &a.session).build(),
        );
        self.users
            .replace_recovery_codes(a.user.id, a.session.auth_epoch, &codes, &audit)
            .map_err(epoch_err)?;
        Ok(codes)
    }

    /// Setup step 3: "I have saved them". The user becomes active.
    pub fn confirm_codes_saved(
        &self,
        ctx: &RequestContext,
        a: &Authed,
    ) -> Result<Issued, AuthError> {
        Self::need_stage(a, a.session.stage == Stage::RecoveryCodes)?;
        let now = self.now();
        let audit = self.record(
            Actor::User(a.user.username.clone()),
            action::RECOVERY_CONFIRM,
            AuditOutcome::Success,
            Self::session_detail(ctx, &a.session).build(),
        );
        self.users
            .mark_active(a.user.id, a.session.auth_epoch, &audit)
            .map_err(epoch_err)?;
        self.rotate(
            ctx,
            &a.session,
            Mint {
                created_at: now,
                expires_at: now + SESSION_MAX,
                ..Mint::like(&a.session, Stage::Full)
            },
        )
    }

    /// Gives up a re-enrollment that was started from a full session.
    pub fn cancel_reenrollment(
        &self,
        ctx: &RequestContext,
        a: &Authed,
    ) -> Result<Issued, AuthError> {
        Self::need_stage(
            a,
            a.session.stage == (Stage::ReenrollTotp { forced: false }),
        )?;
        self.rotate(ctx, &a.session, Mint::like(&a.session, Stage::Full))
    }

    // ---- account ----------------------------------------------------------

    /// Password plus a fresh code. Counts failures; five end the session.
    fn step_up(
        &self,
        ctx: &RequestContext,
        a: &Authed,
        password: &str,
        code: &str,
    ) -> Result<(), AuthError> {
        Self::need_stage(a, a.session.stage == Stage::Full)?;
        let now = self.now();
        let key = a.user.username.as_str().to_owned();
        self.gate(
            ctx,
            &key,
            now,
            action::REAUTH,
            Actor::User(a.user.username.clone()),
        )?;
        let creds = self
            .users
            .credentials(a.user.id)?
            .ok_or(AuthError::Internal)?;
        let candidate = normalize_password(password).ok();
        let pw_ok = self.check_password(
            candidate.as_deref().map(String::as_str),
            Some(&creds.password_hash),
        )?;
        let step = creds.totp.as_ref().and_then(|s| totp::verify(s, code, now));
        if pw_ok
            && let Some(step) = step
            && self.users.accept_totp_step(a.user.id, step)?
        {
            // A revoked session must not be used for account changes.
            if !self.sessions.modify(&a.session.id, &mut |_| {})? {
                return Err(AuthError::SessionInvalid(SessionEnd::Revoked));
            }
            self.limiter().success(&key);
            return Ok(());
        }
        self.limiter().failure(&key, ctx.peer_uid, now);
        let mut failed = 0_u8;
        let present = self.sessions.modify(&a.session.id, &mut |s| {
            s.failed_reauth = s.failed_reauth.saturating_add(1);
            failed = s.failed_reauth;
        })?;
        if !present {
            return Err(AuthError::SessionInvalid(SessionEnd::Revoked));
        }
        let d = Self::session_detail(ctx, &a.session)
            .kv("reason", "invalid_credentials")
            .build();
        self.emit(
            Actor::User(a.user.username.clone()),
            action::REAUTH,
            AuditOutcome::Denied,
            d,
        );
        if failed >= REAUTH_MAX_WRONG {
            self.sessions.remove(&a.session.id)?;
            return Err(AuthError::SessionInvalid(SessionEnd::Revoked));
        }
        Err(AuthError::InvalidCredentials)
    }

    /// Step-up: checks the password and a fresh code and remembers it for five minutes.
    pub fn reauthenticate(
        &self,
        ctx: &RequestContext,
        a: &Authed,
        password: &str,
        code: &str,
    ) -> Result<(), AuthError> {
        self.step_up(ctx, a, password, code)?;
        let now = self.now();
        let present = self.sessions.modify(&a.session.id, &mut |s| {
            s.reauth_at = Some(now);
            s.failed_reauth = 0;
        })?;
        if !present {
            return Err(AuthError::SessionInvalid(SessionEnd::Revoked));
        }
        let d = Self::session_detail(ctx, &a.session).build();
        self.emit(
            Actor::User(a.user.username.clone()),
            action::REAUTH,
            AuditOutcome::Success,
            d,
        );
        Ok(())
    }

    /// Whether a step-up happened in the last five minutes.
    #[must_use]
    pub fn recently_reauthenticated(&self, a: &Authed) -> bool {
        a.session
            .reauth_at
            .is_some_and(|t| self.now() - t < REAUTH_VALID)
    }

    /// Changes the password. Needs the current password and a fresh code.
    /// All sessions of the user end; the returned one is the only one left.
    pub fn change_password(
        &self,
        ctx: &RequestContext,
        a: &Authed,
        current: &str,
        code: &str,
        new: &str,
        confirm: &str,
    ) -> Result<Issued, AuthError> {
        Self::need_stage(a, a.session.stage == Stage::Full)?;
        let n = Self::new_password_pair(new, confirm, &a.user.username)?;
        if normalize_password(current).is_ok_and(|c| *c == *n) {
            return Err(PasswordPolicyError::SameAsCurrent.into());
        }
        self.step_up(ctx, a, current, code)?;
        let hash = self.hasher.hash(&n)?;
        let audit = self.record(
            Actor::User(a.user.username.clone()),
            action::PASSWORD_CHANGE,
            AuditOutcome::Success,
            Self::session_detail(ctx, &a.session).build(),
        );
        let epoch = self
            .users
            .set_password(a.user.id, a.session.auth_epoch, &hash, &audit)
            .map_err(epoch_err)?;
        self.rotate_user(
            ctx,
            &a.session,
            Mint {
                epoch,
                ..Mint::like(&a.session, Stage::Full)
            },
        )
    }

    /// New recovery codes. Needs the password and a fresh code.
    pub fn regenerate_codes(
        &self,
        ctx: &RequestContext,
        a: &Authed,
        password: &str,
        code: &str,
    ) -> Result<RecoveryCodes, AuthError> {
        self.step_up(ctx, a, password, code)?;
        self.store_new_codes(ctx, a)
    }

    /// Starts a new TOTP key from a full session. Needs the password and a fresh code.
    pub fn start_reenrollment(
        &self,
        ctx: &RequestContext,
        a: &Authed,
        password: &str,
        code: &str,
    ) -> Result<Issued, AuthError> {
        self.step_up(ctx, a, password, code)?;
        self.rotate(
            ctx,
            &a.session,
            Mint {
                pending_totp: Some(Arc::new(TotpSecret::generate()?)),
                ..Mint::like(&a.session, Stage::ReenrollTotp { forced: false })
            },
        )
    }

    /// Signs out the user's other sessions.
    pub fn revoke_other_sessions(
        &self,
        ctx: &RequestContext,
        a: &Authed,
    ) -> Result<usize, AuthError> {
        Self::need_stage(a, a.session.stage == Stage::Full)?;
        let n = self.sessions.remove_user(a.user.id, Some(&a.session.id))?;
        let d = Self::session_detail(ctx, &a.session)
            .num("revoked", n as u64)
            .build();
        self.emit(
            Actor::User(a.user.username.clone()),
            action::SESSIONS_REVOKE,
            AuditOutcome::Success,
            d,
        );
        Ok(n)
    }

    /// Unused recovery codes.
    pub fn codes_left(&self, a: &Authed) -> Result<u8, AuthError> {
        Self::need_stage(a, a.session.stage == Stage::Full)?;
        Ok(self.users.recovery_codes_left(a.user.id)?)
    }

    // ---- container commands ----------------------------------------------

    fn temp_credential(
        &self,
        valid_secs: i64,
    ) -> Result<(TempPassword, TempCredential), AuthError> {
        if !(TEMP_MIN..=TEMP_MAX).contains(&valid_secs) {
            return Err(AuthError::InvalidArgument("temporary password validity"));
        }
        let temp = TempPassword::generate()?;
        let hash = self.hasher.hash(temp.canonical())?;
        Ok((
            temp,
            TempCredential {
                hash,
                expires_at: self.now() + valid_secs,
            },
        ))
    }

    fn user_named(&self, name: &Username) -> Result<User, AuthError> {
        self.users
            .find(name)?
            .ok_or(AuthError::Storage(StorageError::NotFound))
    }

    /// Creates a user with a temporary password valid for `valid_secs`.
    pub fn add_user(
        &self,
        name: &Username,
        role: Role,
        valid_secs: i64,
    ) -> Result<(UserId, TempPassword), AuthError> {
        self.add_user_expiring(name, role, valid_secs)
            .map(|(id, temp, _)| (id, temp))
    }

    /// [`Self::add_user`], also returning when the temporary password expires (Unix
    /// seconds), the value that was stored.
    pub fn add_user_expiring(
        &self,
        name: &Username,
        role: Role,
        valid_secs: i64,
    ) -> Result<(UserId, TempPassword, i64), AuthError> {
        let (temp, cred) = self.temp_credential(valid_secs)?;
        let expires_at = cred.expires_at;
        let audit = self.record(
            Actor::Container,
            action::USER_ADD,
            AuditOutcome::Success,
            Detail::new()
                .kv("user", name.as_str())
                .kv("role", role.as_str())
                .build(),
        );
        let id = self.users.create(
            &NewUser {
                username: name.clone(),
                role,
                temp: cred,
                created_at: self.now(),
            },
            &audit,
        )?;
        Ok((id, temp, expires_at))
    }

    /// Issues a new temporary password and deletes the password, TOTP key and codes.
    pub fn reset_user(&self, name: &Username, valid_secs: i64) -> Result<TempPassword, AuthError> {
        self.reset_user_expiring(name, valid_secs)
            .map(|(temp, _)| temp)
    }

    /// [`Self::reset_user`], also returning when the temporary password expires (Unix
    /// seconds), the value that was stored.
    pub fn reset_user_expiring(
        &self,
        name: &Username,
        valid_secs: i64,
    ) -> Result<(TempPassword, i64), AuthError> {
        let user = self.user_named(name)?;
        let (temp, cred) = self.temp_credential(valid_secs)?;
        let expires_at = cred.expires_at;
        let audit = self.record(
            Actor::Container,
            action::USER_RESET,
            AuditOutcome::Success,
            Detail::new().kv("user", name.as_str()).build(),
        );
        let written = self.users.reset(user.id, &cred, &audit);
        // Also if the write was refused: a session must not outlive the attempt to end it.
        self.sessions.remove_user(user.id, None)?;
        written?;
        Ok((temp, expires_at))
    }

    /// Changes a role and ends the user's sessions.
    pub fn set_role(&self, name: &Username, role: Role) -> Result<(), AuthError> {
        let user = self.user_named(name)?;
        let audit = self.record(
            Actor::Container,
            action::USER_ROLE,
            AuditOutcome::Success,
            Detail::new()
                .kv("user", name.as_str())
                .kv("role", role.as_str())
                .build(),
        );
        let written = self.users.set_role(user.id, role, &audit);
        // Also if the write was refused: a session must not outlive the attempt to end it.
        self.sessions.remove_user(user.id, None)?;
        written?;
        Ok(())
    }

    /// Disables or enables a user and ends their sessions.
    pub fn set_disabled(&self, name: &Username, disabled: bool) -> Result<(), AuthError> {
        let user = self.user_named(name)?;
        let act = if disabled {
            action::USER_DISABLE
        } else {
            action::USER_ENABLE
        };
        let audit = self.record(
            Actor::Container,
            act,
            AuditOutcome::Success,
            Detail::new().kv("user", name.as_str()).build(),
        );
        let written = self.users.set_disabled(user.id, disabled, &audit);
        // Also if the write was refused: a session must not outlive the attempt to end it.
        self.sessions.remove_user(user.id, None)?;
        written?;
        Ok(())
    }

    /// Removes a user and their sessions.
    pub fn remove_user(&self, name: &Username) -> Result<bool, AuthError> {
        let user = self.user_named(name)?;
        let audit = self.record(
            Actor::Container,
            action::USER_REMOVE,
            AuditOutcome::Success,
            Detail::new().kv("user", name.as_str()).build(),
        );
        let written = self.users.remove(user.id, &audit);
        // Also if the write was refused: a session must not outlive the attempt to end it.
        self.sessions.remove_user(user.id, None)?;
        let existed = written?;
        Ok(existed)
    }

    /// Ends the sessions of one user, or of everybody.
    pub fn revoke_sessions(&self, name: Option<&Username>) -> Result<usize, AuthError> {
        let n = match name {
            Some(n) => {
                let u = self.user_named(n)?;
                self.sessions.remove_user(u.id, None)?
            }
            None => self.sessions.remove_all()?,
        };
        let d = match name {
            Some(n) => Detail::new().kv("user", n.as_str()),
            None => Detail::new().kv("user", "all"),
        }
        .num("revoked", n as u64)
        .build();
        self.emit(
            Actor::Container,
            action::SESSIONS_REVOKE_CMD,
            AuditOutcome::Success,
            d,
        );
        Ok(n)
    }

    // ---- lifecycle --------------------------------------------------------

    /// Ends every session; call when the store is sealed.
    pub fn on_sealed(&self) -> Result<usize, AuthError> {
        Ok(self.sessions.remove_all()?)
    }

    /// Deletes expired sessions.
    pub fn purge_expired(&self) -> Result<usize, AuthError> {
        Ok(self.sessions.remove_expired(self.now())?)
    }
}

const fn stage_matches(stage: Stage, user_state: UserState) -> bool {
    matches!(
        (stage, user_state),
        (
            Stage::SetupPassword | Stage::SetupTotp,
            UserState::PendingSetup
        ) | (Stage::RecoveryCodes, UserState::RecoveryCodesPending)
            | (Stage::ReenrollTotp { .. } | Stage::Full, UserState::Active)
    )
}
