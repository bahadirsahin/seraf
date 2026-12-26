//! Checks for the `OpenID` Connect tokens of CI jobs.
//!
//! The crate is a set of pure functions: no network, no clock of its own (the caller
//! passes `now`), no files and no logging. Platform-specific facts (issuer URLs, claim
//! names, key fetching) belong to the caller; this crate is generic.
//!
//! Flow:
//! 1. [`UnverifiedToken::parse`] checks size and shape; its [`issuer`] and [`key_id`]
//!    are untrusted and only select configuration.
//! 2. The caller finds its [`IssuerRules`] by exact issuer match and the issuer's
//!    [`KeySet`] (from [`KeySet::parse`]).
//! 3. [`UnverifiedToken::verify`] checks the signature and claims and returns a
//!    [`VerifiedToken`]. On [`ErrorClass::UnknownKey`] the caller may refetch keys.
//!
//! [`ClaimsReport`] is the output of `seraf claims`, printed and read back. It is never verified
//! and never becomes a [`VerifiedToken`].
//!
//! [`sanitize_claim`] must be used for any claim value that is shown to a person.
//!
//! [`issuer`]: UnverifiedToken::issuer
//! [`key_id`]: UnverifiedToken::key_id

mod b64;
mod claims;
mod discovery;
mod error;
mod json;
mod keys;
mod report;
mod rules;
mod sanitize;
mod token;

pub use claims::{ClaimMap, Field, MAX_CLAIM_NAME_BYTES, MAX_CLAIM_VALUE_BYTES, Presence};
pub use discovery::{
    Discovery, DiscoveryError, MAX_DISCOVERY_BYTES, MAX_DISCOVERY_MEMBERS, parse_discovery,
};
pub use error::{ErrorClass, KeySetError, RulesError, TokenError};
pub use keys::{KeySet, MAX_KEY_ID_BYTES, MAX_KEY_SET_BYTES, MAX_KEYS};
pub use report::{ClaimsReport, MAX_REPORT_BYTES, ReportError, ReportLine};
pub use rules::{
    Algorithm, DEFAULT_MAX_LIFETIME_SECS, DEFAULT_MAX_TOKEN_AGE_SECS, DEFAULT_SKEW_SECS,
    IssuerRules, MAX_AGE_LIMIT_SECS, MAX_SKEW_SECS, MAX_TEXT_BYTES,
};
pub use sanitize::{CUT_MARK, MAX_DISPLAY_CHARS, sanitize_claim};
pub use token::{
    MAX_TOKEN_BYTES, UnverifiedToken, VerifiedToken, check_not_expired, check_not_too_old,
    check_not_yet_valid,
};

#[cfg(test)]
mod tests;
