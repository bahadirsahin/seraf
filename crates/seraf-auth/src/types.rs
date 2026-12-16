//! Core data types.

use std::fmt;
use std::str::FromStr;

use crate::password::PasswordHash;
use crate::recovery::RecoveryCodeHash;
use crate::totp::TotpSecret;

/// Numeric id of a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UserId(pub i64);

/// A validated username: `^[a-z][a-z0-9._-]{0,31}$`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Username(String);

/// The text is not a valid username.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid username")]
pub struct UsernameError;

impl Username {
    /// Longest username in characters.
    pub const MAX_LEN: usize = 32;

    /// Validates a username.
    pub fn parse(s: &str) -> Result<Self, UsernameError> {
        let b = s.as_bytes();
        let ok = (1..=Self::MAX_LEN).contains(&b.len())
            && b[0].is_ascii_lowercase()
            && b[1..].iter().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
            });
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(UsernameError)
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Username {
    type Err = UsernameError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// What a user may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Read-only.
    Viewer,
    /// Can also change variables.
    Editor,
    /// Can also read the audit log and manage runners.
    Admin,
}

impl Role {
    /// Every role.
    pub const ALL: [Self; 3] = [Self::Viewer, Self::Editor, Self::Admin];

    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Editor => "editor",
            Self::Admin => "admin",
        }
    }
}

impl FromStr for Role {
    type Err = UsernameError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|r| r.as_str() == s)
            .ok_or(UsernameError)
    }
}

/// Where a user is in the first sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserState {
    /// Has only a temporary password.
    PendingSetup,
    /// Has credentials but has not confirmed saving the recovery codes.
    RecoveryCodesPending,
    /// Fully set up.
    Active,
}

impl UserState {
    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingSetup => "pending_setup",
            Self::RecoveryCodesPending => "recovery_codes_pending",
            Self::Active => "active",
        }
    }
}

/// A user account (no secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// Id.
    pub id: UserId,
    /// Name.
    pub username: Username,
    /// Role.
    pub role: Role,
    /// Setup state.
    pub state: UserState,
    /// Disabled accounts cannot sign in.
    pub disabled: bool,
    /// Raised by every change of password, TOTP key, role, `disabled` or reset.
    pub auth_epoch: u32,
    /// When the temporary password expires.
    pub temp_expires_at: Option<i64>,
    /// When the temporary password was used.
    pub temp_used_at: Option<i64>,
    /// Creation time.
    pub created_at: i64,
    /// Last successful sign-in.
    pub last_login_at: Option<i64>,
}

/// Stored secrets of a user. For `PendingSetup` the hash is the temporary password's.
#[derive(Clone)]
pub struct Credentials {
    /// Password hash.
    pub password_hash: PasswordHash,
    /// TOTP key, once set up.
    pub totp: Option<TotpSecret>,
    /// Last accepted TOTP step.
    pub totp_last_step: Option<u64>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(..)")
    }
}

/// A temporary password hash and its expiry.
#[derive(Debug, Clone)]
pub struct TempCredential {
    /// Hash of the 24 canonical characters.
    pub hash: PasswordHash,
    /// Expiry, Unix seconds.
    pub expires_at: i64,
}

/// A user to create.
#[derive(Debug, Clone)]
pub struct NewUser {
    /// Name.
    pub username: Username,
    /// Role.
    pub role: Role,
    /// Temporary password.
    pub temp: TempCredential,
    /// Creation time.
    pub created_at: i64,
}

/// Everything saved when setup completes, in one transaction.
pub struct CredentialUpdate<'a> {
    /// The new password hash.
    pub password_hash: PasswordHash,
    /// The new TOTP key.
    pub totp_secret: TotpSecret,
    /// The step of the code that confirmed it.
    pub totp_step: u64,
    /// The first recovery codes.
    pub recovery_codes: &'a [RecoveryCodeHash; 10],
}

/// A new TOTP key with a new set of recovery codes.
pub struct TotpUpdate<'a> {
    /// The new key.
    pub totp_secret: TotpSecret,
    /// The step of the code that confirmed it.
    pub totp_step: u64,
    /// The new recovery codes.
    pub recovery_codes: &'a [RecoveryCodeHash; 10],
}
