//! Error types. None of them carries token content, claim values or key ids.

use crate::claims::Field;

/// What the caller needs to do about a refused token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorClass {
    /// The token is malformed, forged, for another audience, not valid yet or otherwise
    /// refused. A token that is not valid yet is in this class on purpose: the cause is a
    /// wrong clock, so "start the step again" would not help.
    BadToken,
    /// The token is expired or older than the issuer allows: a new one helps.
    Expired,
    /// The token names a key that is not in the key set. The caller may refetch the
    /// issuer's keys (rate limited) and verify again.
    UnknownKey,
}

/// Why a token was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// The token is over the size limit.
    #[error("token is too large")]
    TooLarge,
    /// The token is not three non-empty dot-separated parts.
    #[error("token is not a compact JWS")]
    BadStructure,
    /// A part is not canonical unpadded base64url.
    #[error("token part is not canonical base64url")]
    BadEncoding,
    /// Header or payload is not a JSON object, or is not valid JSON.
    #[error("token header or payload is not valid JSON")]
    BadJson,
    /// A JSON object repeats a member name.
    #[error("token JSON repeats a member name")]
    DuplicateMember,
    /// JSON nesting or member count over the limit.
    #[error("token JSON is over a size or depth limit")]
    JsonLimit,
    /// A header field that must not be present is present.
    #[error("token header has a forbidden field")]
    ForbiddenHeader,
    /// The header has no usable `kid`.
    #[error("token header has no usable key id")]
    BadKeyId,
    /// The header `alg` is missing, not a string, or not a supported algorithm.
    #[error("token algorithm is not supported")]
    UnsupportedAlgorithm,
    /// The payload has no usable `iss`.
    #[error("token has no usable issuer")]
    BadIssuer,
    /// The token issuer is not the one in the rules.
    #[error("token issuer does not match the rules")]
    IssuerMismatch,
    /// The algorithm is not in the issuer's allow-list.
    #[error("token algorithm is not allowed for this issuer")]
    AlgorithmNotAllowed,
    /// The key set has no key with the token's `kid`.
    #[error("token key is not in the key set")]
    UnknownKey,
    /// The key does not suit the token: wrong key type or a different `alg`.
    #[error("key does not match the token algorithm")]
    KeyMismatch,
    /// The signature is wrong or malformed.
    #[error("signature check failed")]
    BadSignature,
    /// `aud` is missing, has several values, or is not the configured audience.
    #[error("audience check failed")]
    BadAudience,
    /// `exp` or `iat` is missing.
    #[error("a required time claim is missing")]
    MissingTime,
    /// A time claim is not a non-negative integer, or `exp` is not after `iat`.
    #[error("a time claim is malformed")]
    MalformedTime,
    /// `exp - iat` is over the allowed lifetime.
    #[error("token lifetime is too long")]
    LifetimeTooLong,
    /// The token has expired.
    #[error("token has expired")]
    Expired,
    /// The token is not valid yet (`nbf` or `iat` in the future).
    #[error("token is not valid yet")]
    NotYetValid,
    /// The token is older than the issuer allows.
    #[error("token is too old")]
    TooOld,
    /// A claim that the claim map requires is missing.
    #[error("a required claim is missing")]
    MissingClaim(Field),
    /// A mapped claim has the wrong type, is empty or is too long.
    #[error("a mapped claim is invalid")]
    InvalidClaim(Field),
}

impl TokenError {
    /// A short stable word for logs. It never changes between releases.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            TokenError::TooLarge => "token-too-large",
            TokenError::BadStructure => "token-structure",
            TokenError::BadEncoding => "token-encoding",
            TokenError::BadJson => "token-json",
            TokenError::DuplicateMember => "token-json-duplicate",
            TokenError::JsonLimit => "token-json-limit",
            TokenError::ForbiddenHeader => "header-forbidden",
            TokenError::BadKeyId => "header-kid",
            TokenError::UnsupportedAlgorithm => "alg-unsupported",
            TokenError::BadIssuer => "claim-iss",
            TokenError::IssuerMismatch => "issuer-mismatch",
            TokenError::AlgorithmNotAllowed => "alg-not-allowed",
            TokenError::UnknownKey => "key-unknown",
            TokenError::KeyMismatch => "key-mismatch",
            TokenError::BadSignature => "signature-invalid",
            TokenError::BadAudience => "audience-invalid",
            TokenError::MissingTime => "time-missing",
            TokenError::MalformedTime => "time-malformed",
            TokenError::LifetimeTooLong => "lifetime-too-long",
            TokenError::Expired => "token-expired",
            TokenError::NotYetValid => "token-not-yet-valid",
            TokenError::TooOld => "token-too-old",
            TokenError::MissingClaim(_) => "claim-missing",
            TokenError::InvalidClaim(_) => "claim-invalid",
        }
    }

    /// The class of this error, for deciding what to tell the caller.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            TokenError::Expired | TokenError::TooOld => ErrorClass::Expired,
            TokenError::UnknownKey => ErrorClass::UnknownKey,
            _ => ErrorClass::BadToken,
        }
    }

    /// For [`TokenError::MissingClaim`] and [`TokenError::InvalidClaim`], the generic
    /// field concerned. The field name is configuration, not token content.
    #[must_use]
    pub fn field(&self) -> Option<Field> {
        match self {
            TokenError::MissingClaim(f) | TokenError::InvalidClaim(f) => Some(*f),
            _ => None,
        }
    }
}

/// Why a key set was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeySetError {
    /// The document is over the size limit.
    #[error("key set is too large")]
    TooLarge,
    /// The document is not valid JSON.
    #[error("key set is not valid JSON")]
    BadJson,
    /// A JSON object repeats a member name.
    #[error("key set JSON repeats a member name")]
    DuplicateMember,
    /// JSON nesting or member count over the limit.
    #[error("key set JSON is over a size or depth limit")]
    JsonLimit,
    /// The document is not an object with a `keys` array of objects.
    #[error("key set has the wrong shape")]
    BadShape,
    /// More keys than allowed.
    #[error("key set has too many keys")]
    TooManyKeys,
    /// A key carries a private member.
    #[error("key set contains private key material")]
    PrivateMember,
    /// A signing key is malformed or outside the accepted sizes and curves.
    #[error("key set contains a malformed key")]
    MalformedKey,
    /// Two usable keys share a `kid`.
    #[error("key set repeats a key id")]
    DuplicateKeyId,
    /// No key in the set can be used to verify tokens.
    #[error("key set has no usable key")]
    NoUsableKey,
}

impl KeySetError {
    /// A short stable word for logs.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            KeySetError::TooLarge => "keys-too-large",
            KeySetError::BadJson => "keys-json",
            KeySetError::DuplicateMember => "keys-json-duplicate",
            KeySetError::JsonLimit => "keys-json-limit",
            KeySetError::BadShape => "keys-shape",
            KeySetError::TooManyKeys => "keys-too-many",
            KeySetError::PrivateMember => "keys-private-member",
            KeySetError::MalformedKey => "keys-malformed-key",
            KeySetError::DuplicateKeyId => "keys-duplicate-kid",
            KeySetError::NoUsableKey => "keys-none-usable",
        }
    }
}

/// Why issuer rules or a claim map were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RulesError {
    /// The issuer is empty or too long.
    #[error("issuer is empty or too long")]
    BadIssuer,
    /// The audience is empty or too long.
    #[error("audience is empty or too long")]
    BadAudience,
    /// The algorithm list is empty.
    #[error("algorithm list is empty")]
    NoAlgorithm,
    /// The clock skew is over the limit.
    #[error("clock skew is over the limit")]
    SkewTooLarge,
    /// The maximum token age is zero or over the limit.
    #[error("maximum token age is out of range")]
    BadMaxTokenAge,
    /// The maximum token lifetime is zero or over the limit.
    #[error("maximum token lifetime is out of range")]
    BadMaxLifetime,
    /// A claim name in the claim map is empty or too long.
    #[error("claim name is empty or too long")]
    BadClaimName,
    /// The repository field must be required.
    #[error("the repository claim must be required")]
    RepositoryNotRequired,
}

impl RulesError {
    /// A short stable word for logs.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            RulesError::BadIssuer => "rules-issuer",
            RulesError::BadAudience => "rules-audience",
            RulesError::NoAlgorithm => "rules-no-algorithm",
            RulesError::SkewTooLarge => "rules-skew",
            RulesError::BadMaxTokenAge => "rules-max-token-age",
            RulesError::BadMaxLifetime => "rules-max-lifetime",
            RulesError::BadClaimName => "rules-claim-name",
            RulesError::RepositoryNotRequired => "rules-repository-required",
        }
    }
}
