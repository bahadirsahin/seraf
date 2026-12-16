//! Errors of the authenticator.
//!
//! The variants carry what a UI needs to say what to do next. None of them says
//! which part of a failed sign-in was wrong: that stays [`AuthError::InvalidCredentials`].

use crate::password::{HashError, PasswordPolicyError};
use crate::permission::Permission;
use crate::rand::RandomError;
use crate::session::Stage;
use crate::store::StorageError;
use crate::types::Role;

/// Why a session is no longer usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionEnd {
    /// No such session (never existed, signed out, or already cleaned up).
    Unknown,
    /// Idle for too long.
    Idle,
    /// Reached its absolute lifetime.
    Expired,
    /// Ended by a change of credentials, role or account state.
    Revoked,
}

/// What went wrong.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// Sign-in failed; never says which part.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// A rate limit applies; try again after this many seconds.
    #[error("retry after {0} seconds")]
    RetryAfter(u32),
    /// Too many password hashes are waiting.
    #[error("busy")]
    Busy,
    /// Every factor was right but the account is disabled.
    #[error("account disabled")]
    AccountDisabled,
    /// The temporary password was right but has expired.
    #[error("temporary password expired")]
    TemporaryPasswordExpired,
    /// The temporary password was right but has already been used.
    #[error("temporary password already used")]
    TemporaryPasswordUsed,
    /// The session cannot be used.
    #[error("session invalid: {0:?}")]
    SessionInvalid(SessionEnd),
    /// The session is at another stage.
    #[error("wrong stage: {0:?}")]
    WrongStage(Stage),
    /// The role lacks the permission.
    #[error("{role:?} lacks {permission:?}")]
    Forbidden {
        /// What was needed.
        permission: Permission,
        /// The user's role.
        role: Role,
    },
    /// A TOTP code during setup was wrong.
    #[error("wrong code")]
    WrongCode,
    /// A new password was refused.
    #[error(transparent)]
    Password(#[from] PasswordPolicyError),
    /// The store is sealed.
    #[error("the store is sealed")]
    Sealed,
    /// A storage failure.
    #[error(transparent)]
    Storage(StorageError),
    /// The random number generator failed.
    #[error(transparent)]
    Random(#[from] RandomError),
    /// A command argument is out of range.
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
    /// An internal inconsistency (never shown in detail).
    #[error("internal error")]
    Internal,
}

impl From<StorageError> for AuthError {
    fn from(e: StorageError) -> Self {
        match e {
            StorageError::Sealed => Self::Sealed,
            other => Self::Storage(other),
        }
    }
}

impl From<HashError> for AuthError {
    fn from(e: HashError) -> Self {
        match e {
            HashError::Busy => Self::Busy,
            HashError::Random(r) => Self::Random(r),
            _ => Self::Internal,
        }
    }
}

impl AuthError {
    /// A generic text safe to show to anyone.
    #[must_use]
    pub const fn user_message(&self) -> &'static str {
        match self {
            Self::InvalidCredentials => "Sign-in failed. Check the details and try again.",
            Self::RetryAfter(_) => "Too many attempts. Wait and try again.",
            Self::Busy => "The server is busy. Try again shortly.",
            Self::AccountDisabled => "This account is disabled.",
            Self::TemporaryPasswordExpired => "The temporary password has expired.",
            Self::TemporaryPasswordUsed => "The temporary password was already used.",
            Self::SessionInvalid(_) => "Your session has ended. Sign in again.",
            Self::WrongStage(_) => "This step is not available now.",
            Self::Forbidden { .. } => "Your role does not allow this.",
            Self::WrongCode => "That code was not correct.",
            Self::Password(_) => "That password was not accepted.",
            Self::Sealed => "The store is sealed.",
            Self::Storage(_) | Self::Random(_) | Self::Internal => "Something went wrong.",
            Self::InvalidArgument(_) => "Invalid argument.",
        }
    }
}
