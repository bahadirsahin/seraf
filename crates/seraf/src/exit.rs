//! Exit codes (ADR 0010, extended by ADR 0019) and the one error type of the CLI.

use std::fmt;

use seraf_proto::Reason;
use tonic::Code;

/// Success.
pub const OK: u8 = 0;
/// Any other error.
pub const ERROR: u8 = 1;
/// Not found.
pub const NOT_FOUND: u8 = 2;
/// Denied, not enrolled, or a certificate that is no longer valid.
pub const DENIED: u8 = 3;
/// Sealed, unreachable, rate-limited or too many requests at once.
pub const UNAVAILABLE: u8 = 4;
/// Incompatible versions.
pub const INCOMPATIBLE: u8 = 5;
/// A usage error (2 already means not found).
pub const USAGE: u8 = 64;
/// `seraf run`: the command was found but could not be executed (the shell's 126).
pub const NOT_EXECUTABLE: u8 = 126;
/// `seraf run`: the command was not found (the shell's 127).
pub const COMMAND_NOT_FOUND: u8 = 127;

/// What a command failed with: the exit code and the message for standard error.
///
/// The message says what happened and what to do next (ADR 0019, B7). It never holds
/// a value, a token or key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The process exit code.
    pub code: u8,
    /// The text printed after `seraf: `.
    pub message: String,
}

impl Failure {
    /// A failure with `code` and `message`.
    #[must_use]
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}

/// The exit code for a reason the server gave.
#[must_use]
pub const fn for_reason(reason: Reason) -> u8 {
    match reason {
        Reason::NotFound => NOT_FOUND,
        Reason::ContextDenied
        | Reason::ReenrollmentRequired
        | Reason::NoCertificate
        | Reason::UnknownCertificate
        | Reason::Revoked
        | Reason::Superseded
        | Reason::IdentityExpired
        | Reason::EnrollmentRefused
        | Reason::BadToken
        | Reason::TokenExpired
        | Reason::NoTrust
        | Reason::ContextMismatch => DENIED,
        Reason::Sealed
        | Reason::RateLimited
        | Reason::TooManyRequests
        | Reason::IssuerUnavailable => UNAVAILABLE,
        Reason::ClientTooOld => INCOMPATIBLE,
        Reason::BadRequest
        | Reason::CsrRefused
        | Reason::SameKey
        | Reason::TooLarge
        | Reason::TwoCredentials
        | Reason::AccessIntegrity
        | Reason::Internal => ERROR,
    }
}

/// The exit code for an answer that has no reason this build knows (C26): by gRPC code.
#[must_use]
pub const fn for_code(code: Code) -> u8 {
    match code {
        Code::NotFound => NOT_FOUND,
        Code::PermissionDenied | Code::Unauthenticated => DENIED,
        Code::Unavailable | Code::ResourceExhausted | Code::DeadlineExceeded => UNAVAILABLE,
        _ => ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_the_adr_table() {
        assert!(
            [
                OK,
                ERROR,
                NOT_FOUND,
                DENIED,
                UNAVAILABLE,
                INCOMPATIBLE,
                USAGE
            ] == [0, 1, 2, 3, 4, 5, 64],
            "the exit codes are part of the public interface"
        );
    }

    // Test 62: every reason has an exit code, and the table is the one of ADR 0019.
    #[test]
    fn every_reason_has_its_code() {
        let expected = [
            (Reason::NotFound, 2),
            (Reason::ContextDenied, 3),
            (Reason::ReenrollmentRequired, 3),
            (Reason::NoCertificate, 3),
            (Reason::UnknownCertificate, 3),
            (Reason::Revoked, 3),
            (Reason::Superseded, 3),
            (Reason::IdentityExpired, 3),
            (Reason::EnrollmentRefused, 3),
            (Reason::BadRequest, 1),
            (Reason::CsrRefused, 1),
            (Reason::SameKey, 1),
            (Reason::ClientTooOld, 5),
            (Reason::Sealed, 4),
            (Reason::RateLimited, 4),
            (Reason::TooManyRequests, 4),
            (Reason::TooLarge, 1),
            (Reason::AccessIntegrity, 1),
            (Reason::Internal, 1),
            (Reason::BadToken, 3),
            (Reason::TokenExpired, 3),
            (Reason::NoTrust, 3),
            (Reason::ContextMismatch, 3),
            (Reason::IssuerUnavailable, 4),
            (Reason::TwoCredentials, 1),
        ];
        assert!(
            expected.len() == Reason::ALL.len(),
            "the table covers every reason"
        );
        for reason in Reason::ALL {
            let want = expected.iter().find(|(r, _)| *r == reason).map(|(_, c)| *c);
            assert!(
                want == Some(for_reason(reason)),
                "a reason has the wrong exit code"
            );
        }
    }

    #[test]
    fn unknown_reasons_follow_the_grpc_code() {
        assert!(for_code(Code::NotFound) == NOT_FOUND);
        assert!(for_code(Code::PermissionDenied) == DENIED);
        assert!(for_code(Code::Unauthenticated) == DENIED);
        assert!(for_code(Code::Unavailable) == UNAVAILABLE);
        assert!(for_code(Code::ResourceExhausted) == UNAVAILABLE);
        assert!(for_code(Code::DeadlineExceeded) == UNAVAILABLE);
        assert!(for_code(Code::Internal) == ERROR);
        assert!(for_code(Code::InvalidArgument) == ERROR);
    }
}
