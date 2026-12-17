//! Operator credentials during a master-key rotation (ADR 0020, ADR 0015 amendment of
//! 2026-12-16).
//!
//! * `operator_users.password_blob` and `totp_blob` are re-encrypted under the new master key
//!   with the same context.
//! * Recovery-code hashes are keyed with a subkey of the master key and cannot be re-keyed:
//!   they are all deleted. Every user who was `active` becomes `recovery_codes_pending` and
//!   gets a new set at the next sign-in.
//! * The authentication epoch of every user who is not `pending_setup` is raised, which ends
//!   their sessions. A `pending_setup` user keeps the temporary password (re-encrypted).

use std::str::FromStr;

use rusqlite::{Connection, Transaction, params};
use seraf_auth::types::{Role, UserId, UserState, Username};

use crate::auth::{FIELD_TOTP, credential_context, parse_state, password_field};
use crate::crypto::{MasterKey, open_value, reseal_value};
use crate::error::StoreError;
use crate::rekey::RekeyBlocker;

/// What the credential part of a rekey did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CredentialRekey {
    /// Accounts looked at.
    pub users: u32,
    /// Encrypted blobs re-encrypted.
    pub blobs: u32,
    /// Accounts signed out (every one that is not `pending_setup`), by username.
    pub signed_out: Vec<String>,
    /// Recovery-code hashes deleted.
    pub codes_deleted: u32,
}

/// An account row with its blobs still encrypted.
struct Account {
    id: i64,
    username: String,
    role: String,
    state: String,
    epoch: i64,
    password_blob: Vec<u8>,
    totp_blob: Option<Vec<u8>>,
}

struct Parsed {
    id: UserId,
    username: Username,
    role: Role,
    state: UserState,
}

fn accounts(conn: &Connection) -> Result<Vec<Account>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, username, role, state, auth_epoch, password_blob, totp_blob \
         FROM operator_users ORDER BY id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(Account {
            id: r.get(0)?,
            username: r.get(1)?,
            role: r.get(2)?,
            state: r.get(3)?,
            epoch: r.get(4)?,
            password_blob: r.get(5)?,
            totp_blob: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The blocker for an account. The name comes from the database: it is shown as it is only
/// if it is a valid username, otherwise escaped, so it cannot inject control characters.
fn blocker(a: &Account) -> RekeyBlocker {
    if Username::parse(&a.username).is_ok() {
        RekeyBlocker::Credential {
            username: a.username.clone(),
            resettable: true,
        }
    } else {
        RekeyBlocker::Credential {
            username: format!("{:?}", a.username),
            resettable: false,
        }
    }
}

fn parse(a: &Account) -> Option<Parsed> {
    Some(Parsed {
        id: UserId(a.id),
        username: Username::parse(&a.username).ok()?,
        role: Role::from_str(&a.role).ok()?,
        state: parse_state(&a.state).ok()?,
    })
}

fn context(p: &Parsed, field: &str) -> Option<Vec<u8>> {
    credential_context(p.id, &p.username, p.role, field).ok()
}

/// The `(field, blob)` pairs of an account that are encrypted.
fn blobs<'a>(a: &'a Account, p: &Parsed) -> Vec<(&'static str, &'a [u8])> {
    let mut out = vec![(password_field(p.state), a.password_blob.as_slice())];
    if let Some(totp) = &a.totp_blob {
        out.push((FIELD_TOTP, totp.as_slice()));
    }
    out
}

/// Decrypts every credential under `mk` and throws the plaintext away. Returns the number
/// of encrypted blobs, the accounts that do not decrypt, and the users a rekey signs out.
pub(crate) fn check_credentials(
    conn: &Connection,
    mk: &MasterKey,
) -> Result<(u32, Vec<RekeyBlocker>, Vec<String>), StoreError> {
    let mut count = 0_u32;
    let mut blockers = Vec::new();
    let mut signed_out = Vec::new();
    for a in accounts(conn)? {
        let Some(p) = parse(&a) else {
            blockers.push(blocker(&a));
            continue;
        };
        let mut ok = true;
        for (field, blob) in blobs(&a, &p) {
            match context(&p, field).map(|ctx| open_value(mk, &ctx, blob)) {
                Some(Ok(_)) => count = count.saturating_add(1),
                _ => ok = false,
            }
        }
        if !ok {
            blockers.push(blocker(&a));
        }
        if p.state != UserState::PendingSetup {
            signed_out.push(a.username.clone());
        }
    }
    Ok((count, blockers, signed_out))
}

fn reseal(
    old: &MasterKey,
    new: &MasterKey,
    p: &Parsed,
    a: &Account,
    field: &str,
    blob: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let ctx = context(p, field).ok_or_else(|| StoreError::RekeyRefused(blocker(a)))?;
    match reseal_value(old, new, &ctx, blob) {
        Ok(fresh) => Ok(fresh),
        Err(StoreError::Random) => Err(StoreError::Random),
        Err(_) => Err(StoreError::RekeyRefused(blocker(a))),
    }
}

/// Re-encrypts every credential from `old` to `new` inside `tx` and ends the recovery codes
/// and sessions as described in the module docs.
///
/// # Errors
///
/// [`StoreError::RekeyRefused`] with [`RekeyBlocker::Credential`] if an account does not
/// decrypt (or its epoch cannot be raised); the caller's transaction then rolls back.
pub(crate) fn rekey_credentials(
    tx: &Transaction<'_>,
    old: &MasterKey,
    new: &MasterKey,
) -> Result<CredentialRekey, StoreError> {
    let mut out = CredentialRekey::default();
    for a in accounts(tx)? {
        let p = parse(&a).ok_or_else(|| StoreError::RekeyRefused(blocker(&a)))?;
        let password = reseal(old, new, &p, &a, password_field(p.state), &a.password_blob)?;
        let totp = a
            .totp_blob
            .as_deref()
            .map(|b| reseal(old, new, &p, &a, FIELD_TOTP, b))
            .transpose()?;
        out.blobs = out.blobs.saturating_add(if totp.is_some() { 2 } else { 1 });

        let signed_out = p.state != UserState::PendingSetup;
        let epoch = if signed_out {
            u32::try_from(a.epoch)
                .ok()
                .and_then(|e| e.checked_add(1))
                .ok_or_else(|| StoreError::RekeyRefused(blocker(&a)))?
        } else {
            u32::try_from(a.epoch).map_err(|_| StoreError::RekeyRefused(blocker(&a)))?
        };
        let state = match p.state {
            UserState::Active => UserState::RecoveryCodesPending,
            other => other,
        };
        let changed = tx.execute(
            "UPDATE operator_users SET password_blob = ?1, totp_blob = ?2, state = ?3, \
             auth_epoch = ?4 WHERE id = ?5 AND auth_epoch = ?6",
            params![password, totp, state.as_str(), epoch, a.id, a.epoch],
        )?;
        if changed != 1 {
            return Err(StoreError::Integrity);
        }
        out.users = out.users.saturating_add(1);
        if signed_out {
            out.signed_out.push(a.username);
        }
    }
    let deleted = tx.execute("DELETE FROM operator_recovery_codes", [])?;
    out.codes_deleted = u32::try_from(deleted).unwrap_or(u32::MAX);
    Ok(out)
}
