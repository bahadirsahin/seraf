//! In-memory user store and audit sink for tests.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::audit::{AuditEntry, AuditRecord};
use crate::password::PasswordHash;
use zeroize::Zeroizing;

use crate::recovery::{self, RecoveryCodeHash, RecoveryCodes};
use crate::store::{AuditReader, AuditSink, StorageError, UserStore};
use crate::types::{
    CredentialUpdate, Credentials, NewUser, Role, TempCredential, TotpUpdate, User, UserId,
    UserState, Username,
};

/// Collects audit records.
#[derive(Debug, Default)]
pub struct MemoryAudit {
    records: Mutex<Vec<AuditRecord>>,
}

impl MemoryAudit {
    /// An empty log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Vec<AuditRecord>> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// All records, oldest first.
    #[must_use]
    pub fn records(&self) -> Vec<AuditRecord> {
        self.lock().clone()
    }

    pub(crate) fn push(&self, r: &AuditRecord) {
        self.lock().push(r.clone());
    }
}

impl AuditSink for MemoryAudit {
    fn record(&self, r: &AuditRecord) {
        self.push(r);
    }
}

impl AuditReader for MemoryAudit {
    fn recent(&self, limit: u32) -> Result<Vec<AuditEntry>, StorageError> {
        let all = self.lock();
        Ok(all
            .iter()
            .enumerate()
            .rev()
            .take(limit as usize)
            .map(|(i, r)| AuditEntry {
                id: i64::try_from(i).unwrap_or(i64::MAX),
                at: r.at,
                actor: r.actor.to_string(),
                action: r.action.to_owned(),
                outcome: r.outcome,
                detail: r.detail.clone(),
            })
            .collect())
    }
}

struct Row {
    user: User,
    creds: Credentials,
    codes: Vec<RecoveryCodeHash>,
}

#[derive(Default)]
struct State {
    next_id: i64,
    has_calls: usize,
    consume_calls: usize,
    rows: HashMap<UserId, Row>,
}

/// A user store in memory. User ids are never reused.
pub struct MemoryUserStore {
    state: Mutex<State>,
    audit: Arc<MemoryAudit>,
    sealed: AtomicBool,
    refuse_changes: AtomicBool,
    /// Random per store, like the real store's subkey: hashes from elsewhere do not match.
    code_key: Zeroizing<[u8; 32]>,
}

impl MemoryUserStore {
    /// A store that writes its audit records to `audit`.
    #[must_use]
    pub fn new(audit: Arc<MemoryAudit>) -> Self {
        Self {
            state: Mutex::new(State {
                next_id: 1,
                has_calls: 0,
                consume_calls: 0,
                rows: HashMap::new(),
            }),
            audit,
            sealed: AtomicBool::new(false),
            refuse_changes: AtomicBool::new(false),
            code_key: Zeroizing::new(
                *crate::rand::bytes::<32>().unwrap_or_else(|_| unreachable!("random bytes")),
            ),
        }
    }

    /// How often `has_recovery_code` and `consume_recovery_code` were called.
    #[must_use]
    pub fn recovery_calls(&self) -> (usize, usize) {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (s.has_calls, s.consume_calls)
    }

    /// Makes every method fail with `Sealed` (or lets them work again).
    pub fn set_sealed(&self, sealed: bool) {
        self.sealed.store(sealed, Ordering::SeqCst);
    }

    /// Makes the changes of an administrator fail while reads work, as the real store does when
    /// a restart would lose them.
    pub fn set_refuse_changes(&self, refuse: bool) {
        self.refuse_changes.store(refuse, Ordering::SeqCst);
    }

    fn lock_for_change(&self) -> Result<MutexGuard<'_, State>, StorageError> {
        if self.refuse_changes.load(Ordering::SeqCst) {
            return Err(StorageError::Backend("refused".to_owned()));
        }
        self.lock()
    }

    fn hashes(&self, id: UserId, codes: &RecoveryCodes) -> Vec<RecoveryCodeHash> {
        codes
            .canonical()
            .map(|c| recovery::keyed_hash(&self.code_key, id, c))
            .collect()
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, StorageError> {
        if self.sealed.load(Ordering::SeqCst) {
            return Err(StorageError::Sealed);
        }
        Ok(self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

fn row(s: &mut State, id: UserId) -> Result<&mut Row, StorageError> {
    s.rows.get_mut(&id).ok_or(StorageError::NotFound)
}

fn check_epoch(r: &Row, epoch: u32) -> Result<(), StorageError> {
    if r.user.auth_epoch == epoch {
        Ok(())
    } else {
        Err(StorageError::Conflict)
    }
}

fn bump(r: &mut Row) -> u32 {
    r.user.auth_epoch += 1;
    r.user.auth_epoch
}

impl UserStore for MemoryUserStore {
    fn create(&self, user: &NewUser, audit: &AuditRecord) -> Result<UserId, StorageError> {
        let mut s = self.lock()?;
        if s.rows.values().any(|r| r.user.username == user.username) {
            return Err(StorageError::Conflict);
        }
        let id = UserId(s.next_id);
        s.next_id += 1;
        s.rows.insert(
            id,
            Row {
                user: User {
                    id,
                    username: user.username.clone(),
                    role: user.role,
                    state: UserState::PendingSetup,
                    disabled: false,
                    auth_epoch: 0,
                    temp_expires_at: Some(user.temp.expires_at),
                    temp_used_at: None,
                    created_at: user.created_at,
                    last_login_at: None,
                },
                creds: Credentials {
                    password_hash: user.temp.hash.clone(),
                    totp: None,
                    totp_last_step: None,
                },
                codes: Vec::new(),
            },
        );
        self.audit.push(audit);
        Ok(id)
    }

    fn get(&self, id: UserId) -> Result<Option<User>, StorageError> {
        Ok(self.lock()?.rows.get(&id).map(|r| r.user.clone()))
    }

    fn find(&self, name: &Username) -> Result<Option<User>, StorageError> {
        Ok(self
            .lock()?
            .rows
            .values()
            .find(|r| &r.user.username == name)
            .map(|r| r.user.clone()))
    }

    fn list(&self) -> Result<Vec<User>, StorageError> {
        let mut v: Vec<User> = self.lock()?.rows.values().map(|r| r.user.clone()).collect();
        v.sort_by_key(|u| u.id);
        Ok(v)
    }

    fn credentials(&self, id: UserId) -> Result<Option<Credentials>, StorageError> {
        Ok(self.lock()?.rows.get(&id).map(|r| r.creds.clone()))
    }

    fn consume_temp_password(
        &self,
        id: UserId,
        now: i64,
        audit: &AuditRecord,
    ) -> Result<bool, StorageError> {
        let mut s = self.lock()?;
        let r = row(&mut s, id)?;
        let ok = r.user.state == UserState::PendingSetup
            && r.user.temp_used_at.is_none()
            && r.user.temp_expires_at.is_some_and(|e| now < e);
        if ok {
            r.user.temp_used_at = Some(now);
            self.audit.push(audit);
        }
        Ok(ok)
    }

    fn accept_totp_step(&self, id: UserId, step: u64) -> Result<bool, StorageError> {
        let mut s = self.lock()?;
        let r = row(&mut s, id)?;
        if r.creds.totp_last_step.is_some_and(|last| step <= last) {
            return Ok(false);
        }
        r.creds.totp_last_step = Some(step);
        Ok(true)
    }

    fn complete_setup(
        &self,
        id: UserId,
        epoch: u32,
        u: &CredentialUpdate<'_>,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        let mut s = self.lock()?;
        let r = row(&mut s, id)?;
        check_epoch(r, epoch)?;
        if r.user.state != UserState::PendingSetup {
            return Err(StorageError::Conflict);
        }
        r.creds = Credentials {
            password_hash: u.password_hash.clone(),
            totp: Some(u.totp_secret.clone()),
            totp_last_step: Some(u.totp_step),
        };
        r.codes = self.hashes(id, u.recovery_codes);
        r.user.state = UserState::RecoveryCodesPending;
        r.user.temp_expires_at = None;
        r.user.temp_used_at = None;
        let e = bump(r);
        self.audit.push(audit);
        Ok(e)
    }

    fn replace_totp(
        &self,
        id: UserId,
        epoch: u32,
        u: &TotpUpdate<'_>,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        let mut s = self.lock()?;
        let r = row(&mut s, id)?;
        check_epoch(r, epoch)?;
        if r.user.state != UserState::Active {
            return Err(StorageError::Conflict);
        }
        let last = r
            .creds
            .totp_last_step
            .map_or(u.totp_step, |l| l.max(u.totp_step));
        r.creds.totp = Some(u.totp_secret.clone());
        r.creds.totp_last_step = Some(last);
        r.codes = self.hashes(id, u.recovery_codes);
        r.user.state = UserState::RecoveryCodesPending;
        let e = bump(r);
        self.audit.push(audit);
        Ok(e)
    }

    fn set_password(
        &self,
        id: UserId,
        epoch: u32,
        hash: &PasswordHash,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        let mut s = self.lock()?;
        let r = row(&mut s, id)?;
        check_epoch(r, epoch)?;
        r.creds.password_hash = hash.clone();
        let e = bump(r);
        self.audit.push(audit);
        Ok(e)
    }

    fn rehash_password(
        &self,
        id: UserId,
        epoch: u32,
        hash: &PasswordHash,
    ) -> Result<(), StorageError> {
        let mut s = self.lock()?;
        let r = row(&mut s, id)?;
        check_epoch(r, epoch)?;
        r.creds.password_hash = hash.clone();
        Ok(())
    }

    fn mark_active(&self, id: UserId, epoch: u32, audit: &AuditRecord) -> Result<(), StorageError> {
        let mut s = self.lock()?;
        let r = row(&mut s, id)?;
        check_epoch(r, epoch)?;
        if r.user.state != UserState::RecoveryCodesPending {
            return Err(StorageError::Conflict);
        }
        r.user.state = UserState::Active;
        self.audit.push(audit);
        Ok(())
    }

    fn replace_recovery_codes(
        &self,
        id: UserId,
        epoch: u32,
        codes: &RecoveryCodes,
        audit: &AuditRecord,
    ) -> Result<(), StorageError> {
        let mut s = self.lock()?;
        let r = row(&mut s, id)?;
        check_epoch(r, epoch)?;
        if r.user.state == UserState::PendingSetup {
            return Err(StorageError::Conflict);
        }
        r.codes = self.hashes(id, codes);
        self.audit.push(audit);
        Ok(())
    }

    fn has_recovery_code(
        &self,
        id: UserId,
        code: &Zeroizing<String>,
    ) -> Result<bool, StorageError> {
        let mut s = self.lock()?;
        s.has_calls += 1;
        let code = recovery::keyed_hash(&self.code_key, id, code);
        let mut found = false;
        if let Some(r) = s.rows.get(&id) {
            for c in &r.codes {
                found |= c.ct_matches(&code);
            }
        }
        Ok(found)
    }

    fn consume_recovery_code(
        &self,
        id: UserId,
        code: &Zeroizing<String>,
        audit: &AuditRecord,
    ) -> Result<Option<u8>, StorageError> {
        let mut s = self.lock()?;
        s.consume_calls += 1;
        let code = recovery::keyed_hash(&self.code_key, id, code);
        let r = row(&mut s, id)?;
        let mut found = None;
        for (i, c) in r.codes.iter().enumerate() {
            if c.ct_matches(&code) {
                found = Some(i);
            }
        }
        let left = found.map(|i| {
            r.codes.remove(i);
            u8::try_from(r.codes.len()).unwrap_or(u8::MAX)
        });
        if left.is_some() {
            self.audit.push(audit);
        }
        Ok(left)
    }

    fn recovery_codes_left(&self, id: UserId) -> Result<u8, StorageError> {
        let mut s = self.lock()?;
        Ok(u8::try_from(row(&mut s, id)?.codes.len()).unwrap_or(u8::MAX))
    }

    fn record_login(&self, id: UserId, now: i64) -> Result<(), StorageError> {
        let mut s = self.lock()?;
        row(&mut s, id)?.user.last_login_at = Some(now);
        Ok(())
    }

    fn reset(
        &self,
        id: UserId,
        temp: &TempCredential,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        let mut s = self.lock_for_change()?;
        let r = row(&mut s, id)?;
        r.creds = Credentials {
            password_hash: temp.hash.clone(),
            totp: None,
            totp_last_step: None,
        };
        r.codes.clear();
        r.user.state = UserState::PendingSetup;
        r.user.temp_expires_at = Some(temp.expires_at);
        r.user.temp_used_at = None;
        let e = bump(r);
        self.audit.push(audit);
        Ok(e)
    }

    fn set_role(&self, id: UserId, role: Role, audit: &AuditRecord) -> Result<u32, StorageError> {
        let mut s = self.lock_for_change()?;
        let r = row(&mut s, id)?;
        r.user.role = role;
        let e = bump(r);
        self.audit.push(audit);
        Ok(e)
    }

    fn set_disabled(
        &self,
        id: UserId,
        disabled: bool,
        audit: &AuditRecord,
    ) -> Result<u32, StorageError> {
        let mut s = self.lock_for_change()?;
        let r = row(&mut s, id)?;
        r.user.disabled = disabled;
        let e = bump(r);
        self.audit.push(audit);
        Ok(e)
    }

    fn remove(&self, id: UserId, audit: &AuditRecord) -> Result<bool, StorageError> {
        let mut s = self.lock_for_change()?;
        let existed = s.rows.remove(&id).is_some();
        if existed {
            self.audit.push(audit);
        }
        Ok(existed)
    }
}
