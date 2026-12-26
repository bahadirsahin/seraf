//! Token parsing and verification.

use std::fmt;
use std::fmt::Write as _;

use aws_lc_rs::digest;
use zeroize::Zeroizing;

use crate::b64;
use crate::claims::Field;
use crate::error::TokenError;
use crate::json::{self, JsonError, Object, Value};
use crate::keys::{KeySet, MAX_KEY_ID_BYTES};
use crate::rules::{Algorithm, IssuerRules};

/// Largest accepted token, in bytes. Checked before anything else.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;

/// Header fields that make a token unacceptable when present.
const FORBIDDEN_HEADERS: [&str; 8] = ["jku", "x5u", "jwk", "x5c", "crit", "b64", "zip", "enc"];

fn json_error(e: JsonError) -> TokenError {
    match e {
        JsonError::Syntax => TokenError::BadJson,
        JsonError::DuplicateKey => TokenError::DuplicateMember,
        JsonError::Limit => TokenError::JsonLimit,
    }
}

fn parse_object(encoded: &[u8]) -> Result<Object, TokenError> {
    let decoded = Zeroizing::new(b64::decode(encoded).ok_or(TokenError::BadEncoding)?);
    json::parse(&decoded)
        .map_err(json_error)?
        .into_object()
        .ok_or(TokenError::BadJson)
}

fn fingerprint(signing_input: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, signing_input);
    let mut out = String::with_capacity(16);
    for byte in &hash.as_ref()[..8] {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A token that is well formed but whose signature has not been checked.
///
/// Only [`issuer`](Self::issuer) and [`key_id`](Self::key_id) can be read, so that the
/// caller can pick the configured issuer and its keys. Both are **untrusted**: anyone
/// can write any value. Use them only to look up configuration by exact match, and
/// never to fetch anything for an issuer that is not configured.
///
/// The raw bytes needed for the signature check are wiped from memory on drop.
pub struct UnverifiedToken {
    signing_input: Zeroizing<Vec<u8>>,
    signature: Zeroizing<Vec<u8>>,
    alg: Algorithm,
    kid: String,
    issuer: String,
    payload: Object,
    fingerprint: String,
}

impl fmt::Debug for UnverifiedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnverifiedToken").finish_non_exhaustive()
    }
}

impl UnverifiedToken {
    /// Parses a compact JWS.
    ///
    /// Refused: more than 8 KiB; anything but three non-empty, canonical, unpadded
    /// base64url parts; a header or payload that is not a JSON object under the strict
    /// reader (no duplicate names at any level, depth at most 8, at most 64 members or
    /// items); a header with `jku`, `x5u`, `jwk`, `x5c`, `crit`, `b64`, `zip` or `enc`,
    /// without a string `kid` of 1 to 256 bytes, or with an `alg` that is not exactly
    /// `RS256`, `PS256` or `ES256`; a payload without a string `iss`.
    ///
    /// The payload is parsed once; [`verify`](Self::verify) uses that result.
    ///
    /// # Errors
    /// A [`TokenError`] naming the first check that failed.
    pub fn parse(bytes: &[u8]) -> Result<UnverifiedToken, TokenError> {
        if bytes.len() > MAX_TOKEN_BYTES {
            return Err(TokenError::TooLarge);
        }
        let mut parts = bytes.split(|b| *b == b'.');
        let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TokenError::BadStructure);
        };
        if header_b64.is_empty() || payload_b64.is_empty() || signature_b64.is_empty() {
            return Err(TokenError::BadStructure);
        }
        let header = parse_object(header_b64)?;
        let payload = parse_object(payload_b64)?;
        let signature = Zeroizing::new(b64::decode(signature_b64).ok_or(TokenError::BadEncoding)?);

        if FORBIDDEN_HEADERS.iter().any(|name| header.contains(name)) {
            return Err(TokenError::ForbiddenHeader);
        }
        let kid = match header.get("kid") {
            Some(Value::Str(s)) if !s.is_empty() && s.len() <= MAX_KEY_ID_BYTES => s.clone(),
            _ => return Err(TokenError::BadKeyId),
        };
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .and_then(Algorithm::from_name)
            .ok_or(TokenError::UnsupportedAlgorithm)?;
        let issuer = match payload.get("iss") {
            Some(Value::Str(s)) if !s.is_empty() => s.clone(),
            _ => return Err(TokenError::BadIssuer),
        };

        let signing_len = header_b64.len() + 1 + payload_b64.len();
        Ok(UnverifiedToken {
            signing_input: Zeroizing::new(bytes[..signing_len].to_vec()),
            signature,
            alg,
            kid,
            issuer,
            payload,
            fingerprint: fingerprint(&bytes[..signing_len]),
        })
    }

    /// The `iss` claim as written in the token. **Untrusted**: use only to find a
    /// configured issuer by exact string match.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The `kid` header as written in the token. **Untrusted**: use only to look up a
    /// key in the selected issuer's key set.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.kid
    }

    /// One top-level claim as written in the token, if it is a text, made safe to show
    /// ([`sanitize_claim`](crate::sanitize_claim)). `None` if there is no such claim or it is
    /// not a text (a number, a list, an object, `null`).
    ///
    /// **Not verified**: anyone can write any value, so this is for display only (for
    /// example to show a person the claims of a token they hold). Never decide anything with
    /// it. The signature check and the claim map use the parsed payload, not this.
    #[must_use]
    pub fn claim_for_display(&self, name: &str) -> Option<String> {
        self.claim_text(name).map(crate::sanitize_claim)
    }

    /// The same claim as written in the token, for [`ClaimsReport`](crate::ClaimsReport).
    pub(crate) fn claim_text(&self, name: &str) -> Option<&str> {
        self.payload.get(name).and_then(Value::as_str)
    }

    /// The short fingerprint of the signed part (the first 8 bytes of its SHA-256, as 16 hex
    /// characters), the same as [`VerifiedToken::fingerprint`] gives once the token is
    /// verified. It names a token in a log without showing any of it. **Untrusted**: it is
    /// the hash of what anyone can write.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Checks the token against one issuer's rules and keys at `now_unix_secs`.
    ///
    /// Order: `iss` equals the rules' issuer exactly; `alg` is in the allow-list; the
    /// key set has the `kid` ([`TokenError::UnknownKey`] otherwise) and the key suits
    /// `alg`; the signature over the exact received `header.payload` bytes; then
    /// audience, time claims and the claim map. No claim other than `iss` is judged
    /// before the signature is good.
    ///
    /// Time rules: `exp`, `iat` required, `nbf` optional, all non-negative integers.
    /// The token is expired when `now >= exp + skew`, not yet valid when `nbf` or `iat`
    /// is more than `skew` after `now`, and too old when `now - iat` is over
    /// `max_token_age` (no skew). `exp` must be after `iat`, and `exp - iat` at most
    /// `max_lifetime`.
    ///
    /// # Errors
    /// A [`TokenError`]; see [`TokenError::class`].
    pub fn verify(
        &self,
        rules: &IssuerRules,
        keys: &KeySet,
        now_unix_secs: u64,
    ) -> Result<VerifiedToken, TokenError> {
        if self.issuer != rules.issuer() {
            return Err(TokenError::IssuerMismatch);
        }
        if !rules.algorithms().contains(&self.alg) {
            return Err(TokenError::AlgorithmNotAllowed);
        }
        keys.verify(&self.kid, self.alg, &self.signing_input, &self.signature)?;

        check_audience(&self.payload, rules.audience())?;
        let (exp, iat) = check_times(&self.payload, rules, now_unix_secs)?;
        let mut fields = rules.claim_map().extract(&self.payload)?;
        let repository = fields[Field::Repository.index()]
            .take()
            .ok_or(TokenError::MissingClaim(Field::Repository))?;
        let string_claim = |name: &str| {
            self.payload
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        Ok(VerifiedToken {
            issuer: self.issuer.clone(),
            repository,
            optional: [
                fields[Field::Owner.index()].take(),
                fields[Field::Ref.index()].take(),
                fields[Field::Environment.index()].take(),
                fields[Field::Pipeline.index()].take(),
                fields[Field::Step.index()].take(),
                fields[Field::Trigger.index()].take(),
                fields[Field::DisplayName.index()].take(),
            ],
            subject: string_claim("sub"),
            jti: string_claim("jti"),
            exp,
            iat,
            fingerprint: self.fingerprint.clone(),
        })
    }
}

fn check_audience(payload: &Object, audience: &str) -> Result<(), TokenError> {
    let matches = match payload.get("aud") {
        Some(Value::Str(s)) => s == audience,
        Some(Value::Array(items)) => match items.as_slice() {
            [Value::Str(s)] => s == audience,
            _ => false,
        },
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(TokenError::BadAudience)
    }
}

fn time_claim(payload: &Object, name: &str) -> Result<Option<u64>, TokenError> {
    match payload.get(name) {
        None => Ok(None),
        Some(Value::Int(i)) => u64::try_from(*i)
            .map(Some)
            .map_err(|_| TokenError::MalformedTime),
        Some(_) => Err(TokenError::MalformedTime),
    }
}

/// Returns `(exp, iat)` once all time rules hold.
fn check_times(payload: &Object, rules: &IssuerRules, now: u64) -> Result<(u64, u64), TokenError> {
    let exp = time_claim(payload, "exp")?;
    let iat = time_claim(payload, "iat")?;
    let nbf = time_claim(payload, "nbf")?;
    let (Some(exp), Some(iat)) = (exp, iat) else {
        return Err(TokenError::MissingTime);
    };
    if exp <= iat {
        return Err(TokenError::MalformedTime);
    }
    if exp - iat > rules.max_lifetime() {
        return Err(TokenError::LifetimeTooLong);
    }
    // All values are at most i64::MAX and the skew at most 300, so only `now` can be
    // large; saturating keeps every input safe.
    check_not_expired(exp, rules.skew(), now)?;
    if let Some(nbf) = nbf {
        check_not_yet_valid(nbf, rules.skew(), now)?;
    }
    check_not_yet_valid(iat, rules.skew(), now)?;
    check_not_too_old(iat, rules.max_token_age(), now)?;
    Ok((exp, iat))
}

/// The expiry rule of [`UnverifiedToken::verify`]: a token is expired once `now` minus the skew
/// reaches `exp`. The same function is used again when a token is checked at a later time.
///
/// # Errors
///
/// [`TokenError::Expired`].
pub fn check_not_expired(exp: u64, skew: u64, now: u64) -> Result<(), TokenError> {
    if now.saturating_sub(skew) >= exp {
        return Err(TokenError::Expired);
    }
    Ok(())
}

/// The "not yet valid" rule of [`UnverifiedToken::verify`], for `iat` and `nbf`: a time later than
/// `now` plus the skew is in the future.
///
/// # Errors
///
/// [`TokenError::NotYetValid`].
pub fn check_not_yet_valid(time: u64, skew: u64, now: u64) -> Result<(), TokenError> {
    if time > now.saturating_add(skew) {
        return Err(TokenError::NotYetValid);
    }
    Ok(())
}

/// The age rule of [`UnverifiedToken::verify`]: a token is too old when it was issued more than
/// `max_token_age` seconds before `now`.
///
/// # Errors
///
/// [`TokenError::TooOld`].
pub fn check_not_too_old(iat: u64, max_token_age: u64, now: u64) -> Result<(), TokenError> {
    if now.saturating_sub(iat) > max_token_age {
        return Err(TokenError::TooOld);
    }
    Ok(())
}

/// A token whose signature and claims passed [`UnverifiedToken::verify`].
///
/// It holds the mapped claim values, not the token: the raw token cannot be
/// recovered. Claim values are issuer-controlled text; pass them through
/// [`sanitize_claim`](crate::sanitize_claim) before showing them.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    issuer: String,
    repository: String,
    optional: [Option<String>; 7],
    subject: Option<String>,
    jti: Option<String>,
    exp: u64,
    iat: u64,
    fingerprint: String,
}

impl fmt::Debug for VerifiedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedToken")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl VerifiedToken {
    /// The issuer, equal to the rules' issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The value of a generic field. `Repository` is always `Some`.
    #[must_use]
    pub fn field(&self, field: Field) -> Option<&str> {
        match field {
            Field::Repository => Some(&self.repository),
            other => self.optional[other.index() - 1].as_deref(),
        }
    }

    /// The repository identifier.
    #[must_use]
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// The owner, if mapped and present.
    #[must_use]
    pub fn owner(&self) -> Option<&str> {
        self.field(Field::Owner)
    }

    /// The git ref, if mapped and present.
    #[must_use]
    pub fn git_ref(&self) -> Option<&str> {
        self.field(Field::Ref)
    }

    /// The environment, if mapped and present.
    #[must_use]
    pub fn environment(&self) -> Option<&str> {
        self.field(Field::Environment)
    }

    /// The pipeline, if mapped and present.
    #[must_use]
    pub fn pipeline(&self) -> Option<&str> {
        self.field(Field::Pipeline)
    }

    /// The step, if mapped and present.
    #[must_use]
    pub fn step(&self) -> Option<&str> {
        self.field(Field::Step)
    }

    /// The trigger, if mapped and present.
    #[must_use]
    pub fn trigger(&self) -> Option<&str> {
        self.field(Field::Trigger)
    }

    /// The display name, if mapped and present. For people to read only, never for
    /// matching; pass it through [`sanitize_claim`](crate::sanitize_claim) first.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.field(Field::DisplayName)
    }

    /// The `sub` claim, if it is a string.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// The `jti` claim, if it is a string.
    #[must_use]
    pub fn jti(&self) -> Option<&str> {
        self.jti.as_deref()
    }

    /// The `exp` claim, in seconds since the Unix epoch.
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.exp
    }

    /// The `iat` claim, in seconds since the Unix epoch.
    #[must_use]
    pub fn issued_at(&self) -> u64 {
        self.iat
    }

    /// The first 8 bytes of the SHA-256 of the token without its signature
    /// (`header.payload`), as 16 lower-case hex characters, for audit entries.
    ///
    /// The signature is left out because an ES256 signature can be changed into another
    /// valid one without the key, which would give one token two fingerprints.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}
