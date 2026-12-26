//! Seraf operator authentication (ADR 0020): users, roles, password hashing, temporary
//! passwords, TOTP, recovery codes, sessions, CSRF tokens, rate limits and audit records.
//!
//! The crate is synchronous, takes an injected clock, and depends on neither the store
//! nor a web framework. Storage is reached through the traits in [`store`].
#![allow(
    clippy::missing_errors_doc,
    clippy::must_use_candidate,
    clippy::missing_panics_doc
)]

pub mod audit;
pub mod clock;
pub mod consts;
mod crockford;
pub mod error;
pub mod password;
pub mod permission;
pub mod ratelimit;
pub mod recovery;
pub mod service;
pub mod session;
pub mod store;
pub mod temp;
pub mod totp;
pub mod turn;
pub mod types;

mod rand;

#[cfg(any(test, feature = "test-util"))]
pub mod memory;

#[cfg(test)]
mod tests;

pub use error::{AuthError, SessionEnd};
pub use permission::{Permission, allows};
pub use service::{
    AuthConfig, Authed, Authenticator, Freshness, Issued, LoginForm, RecoveryLoginForm,
    RequestContext,
};
pub use session::{CsrfToken, Generation, Session, SessionId, SessionToken, Stage};
pub use types::{Role, User, UserId, UserState, Username};
