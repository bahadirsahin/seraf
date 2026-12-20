//! The error catalogue of the runner API (ADR 0019, "Errors say what to do next").
//!
//! Every answer a caller can get is one [`ApiError`]. It maps to a gRPC code, a fixed
//! reason (the `seraf-reason` trailer) and a message that says what happened and what to
//! do next. A message only ever holds what the caller sent, its own identity, names, ids,
//! serials and dates: never a value, a token or key material.
//!
//! The reason a context was refused (for example that an environment is protected) goes
//! to the operator log only. [`ApiError::ContextDenied`] carries no reason, so a refusal
//! reads the same whether or not the repository, the environment or the variable exists.

use std::fmt::Write as _;

use seraf_core::format_utc;
use seraf_pki::TokenError;
use seraf_proto::{HEADER_IDENTITY, HEADER_REASON, HEADER_RETRY_AFTER, Reason};
use seraf_store::{AccessError, AuthFailure, JobTokenRefusal, StoreError};
use tonic::{Code, Status, metadata::MetadataValue};
use tracing::error;

/// The longest part of a caller's input that is repeated in a message.
const MAX_ECHO_CHARS: usize = 64;

/// Why a certificate request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsrProblem {
    /// A key type other than P-384 or P-256.
    UnsupportedKey,
    /// The request's signature does not verify.
    BadSignature,
    /// The request is larger than 4 KiB.
    TooLarge,
    /// The bytes are not a well-formed certificate request.
    Malformed,
}

impl CsrProblem {
    const fn text(self) -> &'static str {
        match self {
            Self::UnsupportedKey => "unsupported key type, use P-384 or P-256",
            Self::BadSignature => "bad signature",
            Self::TooLarge => "larger than 4 KiB",
            Self::Malformed => "not a well-formed request",
        }
    }
}

/// An answer of the runner API that is not a success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiError {
    /// G1: no such variable in an allowed context.
    VariableNotFound {
        /// The name the caller asked for.
        name: String,
        /// The context, as `Display`ed by [`seraf_core::Context`].
        context: String,
    },
    /// G2: the variable exists but not that version.
    VersionNotFound {
        /// The name the caller asked for.
        name: String,
        /// The version the caller asked for.
        version: u32,
        /// The context.
        context: String,
    },
    /// G3: the context is outside the caller's rules.
    ContextDenied {
        /// The caller's identity name.
        identity: String,
        /// The context.
        context: String,
    },
    /// G4: a personal identity too close to its expiry to renew.
    ReenrollmentRequired {
        /// The caller's identity.
        identity: String,
        /// When it expires, Unix seconds.
        expires_at: i64,
    },
    /// G5: no client certificate.
    NoCertificate,
    /// G6: the certificate is not known.
    UnknownCertificate,
    /// G7: the identity or the certificate was revoked.
    Revoked {
        /// The identity named by the certificate.
        identity: String,
    },
    /// G8: the certificate was replaced by a renewal.
    Superseded {
        /// The identity named by the certificate.
        identity: String,
    },
    /// G9: the identity expired.
    IdentityExpired {
        /// The identity named by the certificate.
        identity: String,
    },
    /// G10: the enrollment token was not accepted, whatever the reason.
    EnrollmentRefused,
    /// G11: the certificate request was refused.
    CsrRefused(CsrProblem),
    /// G12: a renewal with the old key.
    SameKey,
    /// G13: a field is not valid.
    BadRequest {
        /// The field, for example `repository`.
        field: &'static str,
        /// What was sent; escaped and cut when printed.
        value: String,
        /// The rule, for example "use 1 to 128 characters ...".
        rule: &'static str,
    },
    /// G14: more than 256 names.
    TooManyNames,
    /// G15: the answer would exceed 4 MiB of values.
    TooLarge,
    /// G16: too many enrollment attempts.
    RateLimited {
        /// Whole seconds until a call can succeed, at least 1; sent in the
        /// `seraf-retry-after` trailer.
        retry_after: u64,
    },
    /// G16, for `Renew`: this identity renewed too often.
    RenewRateLimited {
        /// Whole seconds until a call can succeed, at least 1; sent in the
        /// `seraf-retry-after` trailer.
        retry_after: u64,
    },
    /// G21: this identity has too many requests in progress, and one waited too long.
    /// There is no retry hint: nobody knows when the identity's other requests end.
    TooManyRequests {
        /// The identity's id, from its certificate: the limit applies before the store
        /// looks up the name.
        identity: String,
    },
    /// G17: the client's API revision is too old, or missing.
    ClientTooOld {
        /// The revision the client sent, 0 if it sent none.
        client: u32,
        /// The lowest revision this server accepts.
        needed: u32,
    },
    /// G18: the store is sealed.
    Sealed,
    /// G19: the access data failed its integrity check.
    AccessIntegrity,
    /// G20: anything else; the details are in the log under the id.
    Internal {
        /// The id to look for in the log.
        id: String,
    },
    /// The method is not part of this release. A caller sees the same text for every
    /// such method, and never learns anything about the server's data.
    NotAvailable,
    /// J1: a job token was not accepted: its form, signature, issuer, audience or clock.
    /// The answer never says which check failed; the log and the audit log do.
    BadToken,
    /// J2: a job token is expired or older than the issuer allows.
    TokenExpired,
    /// J3: no policy lets the job in, or the token may not do this (a protected
    /// environment, a revoked or expired job identity, a call other than a read). One text
    /// for all, so that nothing is revealed.
    NoTrust,
    /// J4: the request names another repository or environment than the token.
    ContextMismatch,
    /// J5: the issuer has no current keys.
    IssuerUnavailable,
    /// J6: a certificate and a job token in one request.
    TwoCredentials,
    /// J7: `Enroll` carries a job token.
    EnrollWithToken,
    /// J8: a job identity has too many requests in progress, and one waited too long.
    TooManyJobRequests {
        /// The job identity's name, also sent in the `seraf-identity` trailer: the caller
        /// is signed in, so it may know it.
        identity: String,
    },
}

impl ApiError {
    /// The gRPC code.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::VariableNotFound { .. } | Self::VersionNotFound { .. } => Code::NotFound,
            Self::ContextDenied { .. } | Self::ReenrollmentRequired { .. } => {
                Code::PermissionDenied
            }
            Self::NoCertificate
            | Self::UnknownCertificate
            | Self::Revoked { .. }
            | Self::Superseded { .. }
            | Self::IdentityExpired { .. }
            | Self::EnrollmentRefused
            | Self::BadToken
            | Self::TokenExpired => Code::Unauthenticated,
            Self::NoTrust | Self::ContextMismatch => Code::PermissionDenied,
            Self::CsrRefused(_)
            | Self::SameKey
            | Self::BadRequest { .. }
            | Self::TooManyNames
            | Self::TwoCredentials
            | Self::EnrollWithToken => Code::InvalidArgument,
            Self::TooLarge
            | Self::RateLimited { .. }
            | Self::RenewRateLimited { .. }
            | Self::TooManyRequests { .. }
            | Self::TooManyJobRequests { .. } => Code::ResourceExhausted,
            Self::ClientTooOld { .. } => Code::FailedPrecondition,
            Self::Sealed | Self::IssuerUnavailable => Code::Unavailable,
            Self::AccessIntegrity | Self::Internal { .. } => Code::Internal,
            Self::NotAvailable => Code::Unimplemented,
        }
    }

    /// The fixed reason.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        match self {
            Self::VariableNotFound { .. } | Self::VersionNotFound { .. } => Reason::NotFound,
            Self::ContextDenied { .. } => Reason::ContextDenied,
            Self::ReenrollmentRequired { .. } => Reason::ReenrollmentRequired,
            Self::NoCertificate => Reason::NoCertificate,
            Self::UnknownCertificate => Reason::UnknownCertificate,
            Self::Revoked { .. } => Reason::Revoked,
            Self::Superseded { .. } => Reason::Superseded,
            Self::IdentityExpired { .. } => Reason::IdentityExpired,
            Self::EnrollmentRefused => Reason::EnrollmentRefused,
            Self::CsrRefused(_) => Reason::CsrRefused,
            Self::SameKey => Reason::SameKey,
            Self::BadRequest { .. } | Self::TooManyNames | Self::EnrollWithToken => {
                Reason::BadRequest
            }
            Self::TooLarge => Reason::TooLarge,
            Self::RateLimited { .. } | Self::RenewRateLimited { .. } => Reason::RateLimited,
            Self::TooManyRequests { .. } | Self::TooManyJobRequests { .. } => {
                Reason::TooManyRequests
            }
            Self::BadToken => Reason::BadToken,
            Self::TokenExpired => Reason::TokenExpired,
            Self::NoTrust => Reason::NoTrust,
            Self::ContextMismatch => Reason::ContextMismatch,
            Self::IssuerUnavailable => Reason::IssuerUnavailable,
            Self::TwoCredentials => Reason::TwoCredentials,
            Self::ClientTooOld { .. } => Reason::ClientTooOld,
            Self::Sealed => Reason::Sealed,
            Self::AccessIntegrity => Reason::AccessIntegrity,
            Self::Internal { .. } | Self::NotAvailable => Reason::Internal,
        }
    }

    /// The message: what happened, then what to do next.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::VariableNotFound { name, context } => {
                format!("variable `{name}` not found for {context}: check the name with `seraf ls`")
            }
            Self::VersionNotFound {
                name,
                version,
                context,
            } => format!(
                "variable `{name}` has no version {version} for {context}: run `seraf ls` to see the current version"
            ),
            Self::ContextDenied { identity, context } => format!(
                "no access to {context} for identity `{identity}`: ask an operator to check the identity's access rules"
            ),
            Self::ReenrollmentRequired {
                identity,
                expires_at,
            } => format!(
                "identity `{identity}` expires on {} and cannot renew: ask an operator for a new enrollment token, then run `seraf enroll`",
                format_utc(*expires_at)
            ),
            Self::NoCertificate => {
                "a client certificate is required: enroll this machine with `seraf enroll`".into()
            }
            Self::UnknownCertificate => "this certificate is not known to the server: ask an operator for a new enrollment token, then run `seraf enroll`".into(),
            Self::Revoked { identity } => format!(
                "identity `{identity}` or this certificate was revoked: if this machine should have access, ask an operator for a new enrollment token"
            ),
            Self::Superseded { identity } => format!(
                "this certificate was replaced by a renewal: start the job again to load the new one; if this machine did not renew, ask an operator to revoke identity `{identity}`"
            ),
            Self::IdentityExpired { identity } => format!(
                "identity `{identity}` expired: ask an operator for a new enrollment token"
            ),
            Self::EnrollmentRefused => {
                "enrollment token not accepted (wrong, expired or already used): ask an operator for a new token".into()
            }
            Self::CsrRefused(problem) => format!(
                "certificate request refused ({}): update seraf, or report a bug",
                problem.text()
            ),
            Self::SameKey => "a renewal must use a new key: update seraf".into(),
            Self::BadRequest { field, value, rule } => {
                format!("{field} `{}` is not valid: {rule}", echo(value))
            }
            Self::TooManyNames => {
                "more than 256 names in one request: split the request".into()
            }
            Self::TooLarge => "the answer would exceed 4 MiB of values: ask for fewer variables, for example with --only".into(),
            Self::RateLimited { .. } => {
                "too many enrollment attempts on this server: wait a minute, then try again".into()
            }
            Self::RenewRateLimited { .. } => {
                "this identity renewed too often: wait ten minutes, then run `seraf renew` again".into()
            }
            Self::TooManyRequests { identity } => format!(
                "too many requests at once for identity `{identity}`: run fewer jobs at the same time with this identity, or give each runner its own identity"
            ),
            Self::ClientTooOld { client, needed } => format!(
                "this client uses API revision {client} and the server needs {needed} or later: upgrade seraf to {} or later",
                env!("CARGO_PKG_VERSION")
            ),
            Self::BadToken => "the server did not accept this job's token: check SERAF_AUDIENCE; if it is right, an operator finds the reason in the serafd log".into(),
            Self::TokenExpired => {
                "this job's token is too old: start the step again to get a new one".into()
            }
            Self::NoTrust => "no policy lets this job in: run `seraf claims` in the job and give its output to an operator, who can add one with `serafd oidc trust add`".into(),
            Self::ContextMismatch => "this job's token is for another repository or environment: remove --repo, --env, SERAF_REPO and SERAF_ENV, or correct them".into(),
            Self::IssuerUnavailable => "the server cannot check tokens right now because it has no current keys of the issuer: try again in a few minutes, or ask an operator to look at `serafd status`".into(),
            Self::TwoCredentials => {
                "a request may carry a certificate or a job token, not both: update seraf".into()
            }
            Self::EnrollWithToken => "enrolling takes an enrollment token, not a job token: send no seraf-id-token header, or update seraf".into(),
            Self::TooManyJobRequests { identity } => format!(
                "too many requests at once for job identity `{identity}`: run fewer jobs at the same time, or split them over several job identities"
            ),
            Self::Sealed => "server sealed: ask an operator to run `serafd unseal`".into(),
            Self::AccessIntegrity => "the server's access data failed its integrity check: ask an operator to run `serafd access verify`".into(),
            Self::Internal { id } => format!(
                "internal server error {id}: ask an operator to look for {id} in the serafd log"
            ),
            Self::NotAvailable => {
                "this server does not support that call yet: ask an operator to upgrade serafd".into()
            }
        }
    }

    /// The seconds a caller should wait before it retries, for the answers that have a
    /// known time.
    #[must_use]
    pub const fn retry_after(&self) -> Option<u64> {
        match self {
            Self::RateLimited { retry_after } | Self::RenewRateLimited { retry_after } => {
                Some(*retry_after)
            }
            _ => None,
        }
    }

    /// Builds the gRPC status, with the reason in the `seraf-reason` trailer.
    #[must_use]
    pub fn to_status(&self) -> Status {
        let mut status = Status::new(self.code(), self.message());
        if let Ok(value) = MetadataValue::try_from(self.reason().as_str()) {
            status.metadata_mut().insert(HEADER_REASON, value);
        }
        if let Self::TooManyJobRequests { identity } = self
            && let Ok(value) = MetadataValue::try_from(identity.as_str())
        {
            status.metadata_mut().insert(HEADER_IDENTITY, value);
        }
        if let Some(seconds) = self.retry_after() {
            status
                .metadata_mut()
                .insert(HEADER_RETRY_AFTER, MetadataValue::from(seconds));
        }
        status
    }

    /// An internal error: logs `detail` under a fresh id (L17) and returns the id.
    /// The caller never sees the detail.
    #[must_use]
    pub fn internal(method: &str, detail: &dyn std::fmt::Display) -> Self {
        let id = error_id();
        error!("internal error {id} in {method}: {detail}");
        Self::Internal { id }
    }

    /// Maps a store refusal. `identity` is the caller's own identity (its name, or the id
    /// from its certificate before the store knows it); `context` is the context asked
    /// for, if the call has one.
    #[must_use]
    pub fn from_access(
        err: &AccessError,
        method: &str,
        identity: &str,
        context: Option<&str>,
    ) -> Self {
        match err {
            AccessError::Sealed | AccessError::Store(StoreError::Sealed) => Self::Sealed,
            AccessError::AccessIntegrity => Self::AccessIntegrity,
            AccessError::Unauthenticated(failure) => Self::from_auth(*failure, identity),
            // A job token asked for a context other than its own: its own answer, which says
            // what to change in the job.
            AccessError::ContextDenied(seraf_store::DenyReason::NotTheTokensContext) => {
                Self::ContextMismatch
            }
            AccessError::ContextDenied(_) => Self::ContextDenied {
                identity: identity.to_owned(),
                context: context.unwrap_or("the requested context").to_owned(),
            },
            AccessError::ReenrollmentRequired { expires_at } => Self::ReenrollmentRequired {
                identity: identity.to_owned(),
                expires_at: *expires_at,
            },
            AccessError::EnrollmentRefused(_) => Self::EnrollmentRefused,
            AccessError::TokenRefused(refusal) => Self::from_token_refusal(refusal),
            other => Self::internal(method, &DebugOnly(other)),
        }
    }

    /// Maps any failure of an enrollment token, whatever its cause, to the one answer a
    /// client gets. The exact cause belongs in the audit log and the operator log; neither
    /// the `Display` text of [`TokenError`] nor its `client_message` reaches a client: the
    /// catalogue's G10 is the one answer, and it also says "wrong, expired or already
    /// used" without telling which check failed.
    #[must_use]
    pub const fn from_token(_cause: &TokenError) -> Self {
        Self::EnrollmentRefused
    }

    /// Maps the store's refusal of a job token. The answer never says which check failed:
    /// not yet valid (a wrong clock, so a new token would not help) and everything about the
    /// issuer is `bad-token`, an expired or too old token is `token-expired`, and everything
    /// else (no policy, an unmapped repository, a protected environment, a revoked or expired
    /// job identity, a change since sign-in, a call other than a read) is `no-trust`. A
    /// refusal this version does not know is `no-trust` too: it fails closed.
    #[must_use]
    pub const fn from_token_refusal(refusal: &JobTokenRefusal) -> Self {
        match refusal {
            JobTokenRefusal::TokenNotYetValid
            | JobTokenRefusal::IssuerMismatch
            | JobTokenRefusal::IssuerDisabled
            | JobTokenRefusal::IssuerChanged
            | JobTokenRefusal::PresetUnknown(_) => Self::BadToken,
            JobTokenRefusal::TokenTooOld => Self::TokenExpired,
            _ => Self::NoTrust,
        }
    }

    /// Maps a failed authentication. The details are in the store's log.
    #[must_use]
    pub fn from_auth(failure: AuthFailure, identity: &str) -> Self {
        let identity = identity.to_owned();
        match failure {
            AuthFailure::UnknownCertificate { .. } => Self::UnknownCertificate,
            AuthFailure::Revoked => Self::Revoked { identity },
            AuthFailure::Superseded => Self::Superseded { identity },
            AuthFailure::IdentityExpired => Self::IdentityExpired { identity },
        }
    }
}

/// Prints an error's `Debug` form, which the store keeps free of reasons and values.
struct DebugOnly<'a, T: std::fmt::Debug>(&'a T);

impl<T: std::fmt::Debug> std::fmt::Display for DebugOnly<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

/// Escapes control characters and cuts the text to 64 characters.
fn echo(text: &str) -> String {
    let mut out = String::new();
    for (count, ch) in text.chars().enumerate() {
        if count == MAX_ECHO_CHARS {
            out.push_str("...");
            break;
        }
        if ch == '`' {
            out.push_str("\\`");
        } else if ch.is_control() {
            let _ = write!(out, "{}", ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

/// A random id for the log, 12 hex characters.
fn error_id() -> String {
    let mut bytes = [0_u8; 6];
    if getrandom::fill(&mut bytes).is_err() {
        // Without random bytes the id is less useful, but still tied to the time.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        bytes[..4].copy_from_slice(&nanos.to_be_bytes());
    }
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
// `assert_eq!` would print both sides on failure, and these tests deal with messages
// that must be free of values: they compare with `assert!(a == b)` and fixed texts.
#[allow(clippy::unwrap_used, clippy::manual_assert_eq)]
mod tests {
    use super::*;
    use seraf_core::IdentityId;

    const SECRET: &str = "s3cr3t-fixture-value-9f2c";

    /// One of every variant, built from fixtures that must never show up.
    fn samples() -> Vec<ApiError> {
        vec![
            ApiError::VariableNotFound {
                name: "CRED".into(),
                context: "repository `web`, environment `prod`".into(),
            },
            ApiError::VersionNotFound {
                name: "CRED".into(),
                version: 3,
                context: "repository `web` (no environment)".into(),
            },
            ApiError::ContextDenied {
                identity: "ci-1".into(),
                context: "repository `web`, environment `prod`".into(),
            },
            ApiError::ReenrollmentRequired {
                identity: "ayse".into(),
                expires_at: 1_800_000_000,
            },
            ApiError::NoCertificate,
            ApiError::UnknownCertificate,
            ApiError::Revoked {
                identity: "ci-1".into(),
            },
            ApiError::Superseded {
                identity: "ci-1".into(),
            },
            ApiError::IdentityExpired {
                identity: "ci-1".into(),
            },
            ApiError::EnrollmentRefused,
            ApiError::CsrRefused(CsrProblem::UnsupportedKey),
            ApiError::CsrRefused(CsrProblem::BadSignature),
            ApiError::CsrRefused(CsrProblem::TooLarge),
            ApiError::CsrRefused(CsrProblem::Malformed),
            ApiError::SameKey,
            ApiError::BadRequest {
                field: "repository",
                value: "bad name".into(),
                rule: "use 1 to 128 characters from a-z, 0-9, '.', '_' and '-'",
            },
            ApiError::TooManyNames,
            ApiError::TooLarge,
            ApiError::RateLimited { retry_after: 18 },
            ApiError::RenewRateLimited { retry_after: 540 },
            ApiError::TooManyRequests {
                identity: "0b9e5c6a-3f0e-4d8e-9a51-7a3c2f1e4b6d".into(),
            },
            ApiError::ClientTooOld {
                client: 0,
                needed: 1,
            },
            ApiError::Sealed,
            ApiError::AccessIntegrity,
            ApiError::Internal {
                id: "0123456789ab".into(),
            },
            ApiError::NotAvailable,
            ApiError::BadToken,
            ApiError::TokenExpired,
            ApiError::NoTrust,
            ApiError::ContextMismatch,
            ApiError::IssuerUnavailable,
            ApiError::TwoCredentials,
            ApiError::EnrollWithToken,
            ApiError::TooManyJobRequests {
                identity: "web-deploy".into(),
            },
        ]
    }

    // Test 52: every message names a next step.
    #[test]
    fn every_message_says_what_to_do_next() {
        for err in samples() {
            let message = err.message();
            let (what, next) = message.split_once(": ").unwrap_or(("", ""));
            assert!(
                !what.is_empty() && next.trim().len() > 3,
                "a catalogue message has no next step"
            );
            assert!(!message.contains('\n'), "a message is one line");
        }
    }

    // Test 52: no message holds a secret fixture, and the reason round-trips.
    #[test]
    fn messages_hold_no_secret_and_reasons_round_trip() {
        for err in samples() {
            assert!(
                !err.message().contains(SECRET),
                "a message holds a fixture secret"
            );
            let reason = err.reason();
            assert!(Reason::parse(reason.as_str()) == Some(reason));
            let status = err.to_status();
            assert!(status.code() == err.code());
            let sent = status.metadata().get(HEADER_REASON).unwrap();
            assert!(sent.to_str().unwrap() == reason.as_str());
        }
    }

    // Every reason of the ADR table is used by some answer.
    #[test]
    fn every_reason_has_an_answer() {
        let used: Vec<Reason> = samples().iter().map(ApiError::reason).collect();
        for reason in Reason::ALL {
            assert!(used.contains(&reason), "a reason has no catalogue entry");
        }
    }

    // The mapping of the store's refusals of a job token (ADR 0027).
    #[test]
    fn token_refusals_map_by_reason() {
        use seraf_store::{IdentityRefusal, JobTokenRefusal as R};
        let bad = [
            R::TokenNotYetValid,
            R::IssuerMismatch,
            R::IssuerDisabled,
            R::IssuerChanged,
        ];
        for refusal in bad {
            assert!(
                ApiError::from_access(&AccessError::TokenRefused(refusal), "m", "n", None)
                    == ApiError::BadToken
            );
        }
        assert!(
            ApiError::from_access(&AccessError::TokenRefused(R::TokenTooOld), "m", "n", None)
                == ApiError::TokenExpired
        );
        let no_trust = [
            R::OwnerMissing,
            R::Ambiguous(Vec::new()),
            R::NoPolicy(Vec::new()),
            R::ChangedSinceSignIn,
            R::ReadOnly,
            R::Identity(IdentityRefusal::NotAJob(IdentityId::from_random([7; 16]))),
        ];
        for refusal in no_trust {
            assert!(
                ApiError::from_access(&AccessError::TokenRefused(refusal), "m", "n", None)
                    == ApiError::NoTrust
            );
        }
    }

    #[test]
    fn the_job_identity_name_is_in_the_trailer() {
        let status = ApiError::TooManyJobRequests {
            identity: "web-deploy".into(),
        }
        .to_status();
        let sent = status.metadata().get(HEADER_IDENTITY).unwrap();
        assert!(sent.to_str().unwrap() == "web-deploy");
        assert!(status.code() == Code::ResourceExhausted);
        // Only this answer has the trailer.
        let other = ApiError::TooManyRequests {
            identity: "x".into(),
        }
        .to_status();
        assert!(other.metadata().get(HEADER_IDENTITY).is_none());
    }

    #[test]
    fn every_token_failure_gets_the_one_refusal() {
        let causes = [
            TokenError::Empty,
            TokenError::TooLong,
            TokenError::Prefix,
            TokenError::InvalidCharacter { position: 3 },
            TokenError::WrongLength { found: 4 },
            TokenError::Checksum,
            TokenError::WrongSecret,
            TokenError::AlreadyUsed,
            TokenError::Expired,
        ];
        for cause in &causes {
            let err = ApiError::from_token(cause);
            assert!(err == ApiError::EnrollmentRefused);
            // Not the detail of the cause.
            assert!(err.message() != cause.to_string());
            assert!(err.reason() == Reason::EnrollmentRefused);
        }
    }

    #[test]
    fn echoed_input_is_escaped_and_cut() {
        let err = ApiError::BadRequest {
            field: "name",
            value: format!("a\nb`{}", "x".repeat(200)),
            rule: "use letters",
        };
        let message = err.message();
        assert!(message.contains("a\\nb\\`"));
        assert!(!message.contains(&"x".repeat(100)));
        assert!(message.contains("..."));
        assert!(!message.contains('\n'));
    }

    #[test]
    fn internal_errors_hide_the_detail_and_carry_an_id() {
        let err = ApiError::internal("GetVariable", &format!("disk failure near {SECRET}"));
        let ApiError::Internal { id } = &err else {
            panic!("not internal");
        };
        assert!(id.len() == 12);
        assert!(!err.message().contains(SECRET));
        assert!(err.message().contains(id.as_str()));
    }

    #[test]
    fn a_context_that_is_not_the_tokens_is_context_mismatch_and_the_others_are_denied() {
        let mismatch = AccessError::ContextDenied(seraf_store::DenyReason::NotTheTokensContext);
        assert!(
            ApiError::from_access(
                &mismatch,
                "GetVariable",
                "web-deploy",
                Some("repository `x`")
            ) == ApiError::ContextMismatch
        );
        for reason in [
            seraf_store::DenyReason::NoRule,
            seraf_store::DenyReason::ProtectedNeedsAllow,
            seraf_store::DenyReason::PersonalNeedsAllow,
        ] {
            let err = ApiError::from_access(
                &AccessError::ContextDenied(reason),
                "GetVariable",
                "web-deploy",
                None,
            );
            assert!(err != ApiError::ContextMismatch);
        }
    }

    #[test]
    fn denied_contexts_read_the_same_for_any_identity_input() {
        let denied = AccessError::ContextDenied(seraf_store::DenyReason::ProtectedNeedsAllow);
        let other = AccessError::ContextDenied(seraf_store::DenyReason::NoRule);
        let a = ApiError::from_access(&denied, "GetVariable", "ci-1", Some("repository `web`"));
        let b = ApiError::from_access(&other, "GetVariable", "ci-1", Some("repository `web`"));
        assert!(a == b);
        assert!(a.message() == b.message());
    }
}
