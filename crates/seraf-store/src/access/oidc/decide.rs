//! From a verified job token to access (ADR 0027): the one decision. Pure: no database, no
//! clock of its own, no log. Sign-in, every later read and `serafd oidc explain` all call
//! [`decide_token`], so there is one decision and nothing to keep in step.
//!
//! **Order, first failure wins** (the numbers are those of the brief of step 4b):
//!
//! 1. the issuer: the token's `iss` is the issuer's url, the row is the one in the data, it is
//!    enabled and its preset is known or absent;
//! 2. the mapping of the repository id;
//! 3. the owner id, if the issuer maps an owner;
//! 4. every policy of the mapping, condition by condition, on exact bytes;
//! 5. none matches ([`TokenRefusal::NoPolicy`]) or several match with different results
//!    ([`TokenRefusal::Ambiguous`]); equal results give the lowest policy id;
//! 6. a protected environment is served only by a policy that names it and one exact branch or
//!    tag, and only for a trigger of the issuer's own;
//! 7. only now the identity: a job, active, not expired. Matching comes first, so that revoking
//!    one identity can never settle an ambiguity in favour of another.
//!
//! **A claim that the issuer does not map is not there.** `VerifiedToken::field` gives `None`
//! for a claim that is not mapped and for one that is absent. Every condition that tests a claim
//! therefore asks the issuer's claim map first: not mapped means no match, whatever the token
//! holds. That includes "no environment" and "any environment".
//!
//! **Text from tokens is never shown raw.** Values in a [`TokenRefusal`] are [`ClaimValue`]s:
//! the raw text is there for `explain`, and `Debug` and `Display` escape it.

use std::fmt;

use seraf_core::{Context, EnvironmentName, IdentityId, IdentityKind, OidcPresetName};
use seraf_oidc::{CUT_MARK, Field, MAX_DISPLAY_CHARS, VerifiedToken, sanitize_claim};

use super::{
    EnvironmentCondition, IssuerRow, RefCondition, RepositoryRow, StepCondition, TrustRow,
};
use crate::access::IdentityStatus;
use crate::access::oidc::api::OidcTrustId;
use crate::access::snapshot::AccessData;

/// The presets that this version knows how to evaluate. An issuer with another preset name
/// loads normally (see the storage rules in `oidc.rs`) but lets no token in.
const KNOWN_PRESETS: [&str; 1] = ["github-actions"];

/// Whether the issuer's preset is known, or absent (a custom issuer).
pub(crate) fn preset_usable(preset: Option<&OidcPresetName>) -> bool {
    preset.is_none_or(|p| KNOWN_PRESETS.contains(&p.as_str()))
}

/// Text that came from a token. Held raw, so that `explain` can show the exact value; every
/// way to print it escapes it.
#[derive(Clone, PartialEq, Eq)]
pub struct ClaimValue(String);

impl ClaimValue {
    fn new(text: &str) -> Self {
        Self(text.to_owned())
    }

    /// The raw text. Never print it: use [`ClaimValue::shown`].
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.0
    }

    /// The text as it may be shown: see [`shown`].
    #[must_use]
    pub fn shown(&self) -> String {
        shown(&self.0)
    }
}

impl fmt::Debug for ClaimValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClaimValue(\"{}\")", self.shown())
    }
}

impl fmt::Display for ClaimValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.shown())
    }
}

/// A claim value for a log line or an audit entry: [`sanitize_claim`], and the quote written as
/// an escape too, so that the value cannot end its quotes and imitate another field. Cut after
/// [`MAX_DISPLAY_CHARS`] characters.
#[must_use]
pub fn shown(value: &str) -> String {
    sanitize_claim(value).replace('"', "\\u{22}")
}

/// The most characters of a claim value that an audit entry or a log line holds, so that an
/// entry stays small whatever a token carries.
const ENTRY_CHARS: usize = 64;

/// A claim value for an audit entry or a log line: like [`shown`], but cut after 64
/// characters. The cut is made on the raw text, so a cut value always ends with the cut mark.
#[must_use]
pub(crate) fn short(value: &str) -> String {
    let mut chars = value.chars();
    let head: String = chars.by_ref().take(ENTRY_CHARS).collect();
    let mut out = shown(&head);
    if chars.next().is_some() {
        out.push_str(CUT_MARK);
    }
    out
}

const _: () = assert!(ENTRY_CHARS <= MAX_DISPLAY_CHARS);

/// What a token is allowed to be: who it acts as, under which policy, in which context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenMatch {
    /// The job identity the policy gives.
    pub identity: IdentityId,
    /// The policy that matched; the lowest id of those that match with this result.
    pub policy: OidcTrustId,
    /// The repository from the mapping and the environment from the policy.
    pub context: Context,
}

/// Why one policy of the mapping did not match, for `serafd oidc explain`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissReason {
    /// The policy names a ref and the issuer maps no ref claim.
    RefNotMapped,
    /// The policy names a ref and the token has none.
    RefMissing,
    /// The token's ref is not the policy's exact ref, or does not start with its prefix.
    RefDiffers(ClaimValue),
    /// The policy names an environment condition and the issuer maps no environment claim.
    EnvironmentNotMapped,
    /// The policy names one environment and the token has none.
    EnvironmentMissing,
    /// The policy says "no environment" and the token has one.
    EnvironmentPresent(ClaimValue),
    /// The token's environment is not the one the policy names.
    EnvironmentDiffers(ClaimValue),
    /// The policy allows any environment, and the token's is not a valid environment name.
    EnvironmentInvalid(ClaimValue),
    /// The policy names a workflow and the issuer maps no step claim.
    StepNotMapped,
    /// The policy names a workflow and the token has none.
    StepMissing,
    /// The token's workflow is not the policy's, or does not start with its prefix.
    StepDiffers(ClaimValue),
    /// The issuer has triggers (or the policy extra ones) and maps no trigger claim.
    TriggerNotMapped,
    /// The issuer maps a trigger claim and the token has none.
    TriggerMissing,
    /// The token's trigger is in neither the issuer's list nor the policy's.
    TriggerNotAllowed(ClaimValue),
}

impl MissReason {
    /// A fixed text, without any claim value.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::RefNotMapped => "the issuer maps no ref claim",
            Self::RefMissing => "the token has no ref",
            Self::RefDiffers(_) => "the ref differs",
            Self::EnvironmentNotMapped => "the issuer maps no environment claim",
            Self::EnvironmentMissing => "the token has no environment",
            Self::EnvironmentPresent(_) => "the token has an environment",
            Self::EnvironmentDiffers(_) => "the environment differs",
            Self::EnvironmentInvalid(_) => "the environment is not a valid environment name",
            Self::StepNotMapped => "the issuer maps no workflow claim",
            Self::StepMissing => "the token has no workflow",
            Self::StepDiffers(_) => "the workflow differs",
            Self::TriggerNotMapped => "the issuer maps no trigger claim",
            Self::TriggerMissing => "the token has no trigger",
            Self::TriggerNotAllowed(_) => "the trigger is not allowed",
        }
    }
}

/// One policy of the mapping and why it did not match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMiss {
    /// The policy.
    pub policy: OidcTrustId,
    /// The first condition that failed.
    pub reason: MissReason,
}

/// Why a protected environment is not served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectedWhy {
    /// No matching policy names the environment with one exact branch or tag and no extra
    /// triggers.
    NoExactPolicy,
    /// The issuer maps no trigger claim, so the trigger cannot be checked.
    TriggerNotMapped,
    /// The token has no trigger.
    TriggerMissing,
    /// The token's trigger is not one of the issuer's own.
    TriggerNotTheIssuers,
}

impl ProtectedWhy {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NoExactPolicy => {
                "no matching policy names the environment with one exact branch or tag"
            }
            Self::TriggerNotMapped => "the issuer maps no trigger claim",
            Self::TriggerMissing => "the token has no trigger",
            Self::TriggerNotTheIssuers => "the trigger is not one of the issuer's own",
        }
    }
}

/// Why the identity of the matching policy does not serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityRefusal {
    /// The policy's identity does not exist.
    Missing(IdentityId),
    /// It is not a job identity.
    NotAJob(IdentityId),
    /// It is revoked (or pending).
    NotActive(IdentityId),
    /// It expired at this time.
    Expired(IdentityId, i64),
}

impl IdentityRefusal {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Missing(_) => "the identity of the policy does not exist",
            Self::NotAJob(_) => "the identity of the policy is not a job identity",
            Self::NotActive(_) => "the identity of the policy is not active",
            Self::Expired(..) => "the identity of the policy expired",
        }
    }

    const fn identity(self) -> IdentityId {
        match self {
            Self::Missing(id) | Self::NotAJob(id) | Self::NotActive(id) | Self::Expired(id, _) => {
                id
            }
        }
    }
}

/// Why a token gets no access. One variant per reason. For the log, the audit log and
/// `serafd oidc explain`: the caller gets one answer for all of them, and it says nothing about
/// which repositories, environments, policies or identities exist.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenRefusal {
    /// The token's `iss` is not the issuer's url.
    IssuerMismatch,
    /// The issuer is switched off.
    IssuerDisabled,
    /// The issuer has a preset this version does not know.
    PresetUnknown(OidcPresetName),
    /// The issuer's row is not the one the token was verified against (it changed or went
    /// away since).
    IssuerChanged,
    /// The token is past its `exp` (with the skew) or older than the issuer's maximum age.
    TokenTooOld,
    /// The token was issued in the future (by this server's clock), or the clock is before 1970.
    TokenNotYetValid,
    /// The repository id is not mapped.
    RepositoryNotMapped(ClaimValue),
    /// The issuer maps an owner and the token has none.
    OwnerMissing,
    /// The token's owner is not the mapping's.
    OwnerMismatch(ClaimValue),
    /// No policy of the mapping matches.
    NoPolicy(Vec<PolicyMiss>),
    /// Several policies match, with different results.
    Ambiguous(Vec<OidcTrustId>),
    /// The environment is protected and nothing serves it for this token.
    ProtectedEnvironment {
        /// The context the policies gave.
        context: Context,
        /// What is missing.
        why: ProtectedWhy,
    },
    /// The matching policy's identity does not serve.
    Identity(IdentityRefusal),
    /// The decision now is not the one at sign-in (another identity, policy or context).
    ChangedSinceSignIn,
    /// The call is one a job token may not make: it may only read variables and its own status.
    ReadOnly,
}

impl TokenRefusal {
    /// A short key of the reason, for the throttle of the log and the audit log. Fixed texts
    /// only: nothing from a token is ever a key.
    #[must_use]
    pub(crate) const fn key(&self) -> &'static str {
        match self {
            Self::IssuerMismatch => "oidc-issuer-mismatch",
            Self::IssuerDisabled => "oidc-issuer-disabled",
            Self::PresetUnknown(_) => "oidc-preset-unknown",
            Self::IssuerChanged => "oidc-issuer-changed",
            Self::TokenTooOld => "oidc-token-too-old",
            Self::TokenNotYetValid => "oidc-token-not-yet-valid",
            Self::RepositoryNotMapped(_) => "oidc-repository-not-mapped",
            Self::OwnerMissing => "oidc-owner-missing",
            Self::OwnerMismatch(_) => "oidc-owner-mismatch",
            Self::NoPolicy(_) => "oidc-no-policy",
            Self::Ambiguous(_) => "oidc-ambiguous",
            Self::ProtectedEnvironment { .. } => "oidc-protected-environment",
            Self::Identity(IdentityRefusal::Missing(_)) => "oidc-identity-missing",
            Self::Identity(IdentityRefusal::NotAJob(_)) => "oidc-identity-not-a-job",
            Self::Identity(IdentityRefusal::NotActive(_)) => "oidc-identity-not-active",
            Self::Identity(IdentityRefusal::Expired(..)) => "oidc-identity-expired",
            Self::ChangedSinceSignIn => "oidc-changed-since-sign-in",
            Self::ReadOnly => "oidc-read-only",
        }
    }
}

/// The exact reason, for the log and the audit entry: every value from a token is escaped, and
/// a list is cut after a few entries.
impl fmt::Display for TokenRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// The most policies named in one text.
        const LISTED: usize = 8;
        match self {
            Self::IssuerMismatch => f.write_str("the token's issuer is not the issuer's url"),
            Self::IssuerDisabled => f.write_str("the issuer is switched off"),
            Self::PresetUnknown(p) => write!(f, "the issuer has the unknown preset {p}"),
            Self::IssuerChanged => {
                f.write_str("the issuer changed or was removed since the token was verified")
            }
            Self::TokenTooOld => {
                f.write_str("the token has expired or is older than the issuer allows")
            }
            Self::TokenNotYetValid => {
                f.write_str("the token is not valid yet: check the clock of this server")
            }
            Self::RepositoryNotMapped(id) => {
                write!(f, "the repository id \"{}\" is not mapped", short(id.raw()))
            }
            Self::OwnerMissing => f.write_str("the issuer maps an owner and the token has none"),
            Self::OwnerMismatch(owner) => write!(
                f,
                "the owner id \"{}\" is not the one of the mapping",
                short(owner.raw())
            ),
            Self::NoPolicy(misses) => {
                write!(f, "no policy matches ({} of the mapping)", misses.len())?;
                for miss in misses.iter().take(LISTED) {
                    write!(f, "; policy {}: {}", miss.policy, miss.reason.as_str())?;
                }
                if misses.len() > LISTED {
                    write!(f, "; and {} more", misses.len() - LISTED)?;
                }
                Ok(())
            }
            Self::Ambiguous(ids) => {
                write!(f, "{} policies match with different results:", ids.len())?;
                for id in ids.iter().take(LISTED) {
                    write!(f, " {id}")?;
                }
                if ids.len() > LISTED {
                    write!(f, " and {} more", ids.len() - LISTED)?;
                }
                Ok(())
            }
            Self::ProtectedEnvironment { context, why } => {
                write!(f, "{context} is protected: {}", why.as_str())
            }
            Self::Identity(why) => write!(f, "{} ({})", why.as_str(), why.identity()),
            Self::ChangedSinceSignIn => f.write_str(
                "the identity, the policy or the context is not the one the token signed in with",
            ),
            Self::ReadOnly => f.write_str("a job token may only read variables and its own status"),
        }
    }
}

/// What a policy requires of a token for it to reach a protected environment, as far as the
/// policy itself says: it names the environment, one exact branch or tag (never
/// `refs/pull/...`), and no extra triggers. The token's own trigger is checked too, by
/// [`decide_token`]. Adding a policy and using it ask this one function, so that they cannot
/// disagree.
#[must_use]
pub(crate) fn reaches_protected_environment(row: &TrustRow) -> bool {
    matches!(row.environment, EnvironmentCondition::Exact { .. })
        && matches!(
            &row.git_ref,
            RefCondition::Exact(r) if r.starts_with("refs/heads/") || r.starts_with("refs/tags/")
        )
        && row.triggers.is_empty()
}

/// The value of a claim, if the issuer maps it and the token has it.
fn claim<'t>(issuer: &IssuerRow, token: &'t VerifiedToken, field: Field) -> Option<&'t str> {
    if issuer.claims.mapped(field) {
        token.field(field)
    } else {
        None
    }
}

fn text_matches(token: &str, exact: bool, condition: &str) -> bool {
    if exact {
        token == condition
    } else {
        token.starts_with(condition)
    }
}

/// Whether the policy matches the token, and the environment of the context if it does.
fn match_policy(
    issuer: &IssuerRow,
    token: &VerifiedToken,
    row: &TrustRow,
) -> Result<Option<EnvironmentName>, MissReason> {
    // The ref.
    let (wanted, exact) = match &row.git_ref {
        RefCondition::NotNamed | RefCondition::Any => (None, false),
        RefCondition::Exact(v) => (Some(v), true),
        RefCondition::Prefix(v) => (Some(v), false),
    };
    if let Some(wanted) = wanted {
        if !issuer.claims.mapped(Field::Ref) {
            return Err(MissReason::RefNotMapped);
        }
        let Some(got) = token.git_ref() else {
            return Err(MissReason::RefMissing);
        };
        if !text_matches(got, exact, wanted) {
            return Err(MissReason::RefDiffers(ClaimValue::new(got)));
        }
    }
    // The environment.
    let mapped = issuer.claims.mapped(Field::Environment);
    let environment = claim(issuer, token, Field::Environment);
    let named = match &row.environment {
        EnvironmentCondition::Absent => {
            if !mapped {
                return Err(MissReason::EnvironmentNotMapped);
            }
            if let Some(got) = environment {
                return Err(MissReason::EnvironmentPresent(ClaimValue::new(got)));
            }
            None
        }
        EnvironmentCondition::Exact {
            claim: wanted,
            environment: name,
        } => {
            if !mapped {
                return Err(MissReason::EnvironmentNotMapped);
            }
            let Some(got) = environment else {
                return Err(MissReason::EnvironmentMissing);
            };
            if got != wanted {
                return Err(MissReason::EnvironmentDiffers(ClaimValue::new(got)));
            }
            Some(name.clone())
        }
        EnvironmentCondition::Any => {
            if !mapped {
                return Err(MissReason::EnvironmentNotMapped);
            }
            match environment {
                None => None,
                Some(got) => Some(
                    EnvironmentName::new(got)
                        .map_err(|_| MissReason::EnvironmentInvalid(ClaimValue::new(got)))?,
                ),
            }
        }
    };
    // The step.
    let step = match &row.step {
        None => None,
        Some(StepCondition::Exact(v)) => Some((v, true)),
        Some(StepCondition::Prefix(v)) => Some((v, false)),
    };
    if let Some((wanted, exact)) = step {
        if !issuer.claims.mapped(Field::Step) {
            return Err(MissReason::StepNotMapped);
        }
        let Some(got) = token.step() else {
            return Err(MissReason::StepMissing);
        };
        if !text_matches(got, exact, wanted) {
            return Err(MissReason::StepDiffers(ClaimValue::new(got)));
        }
    }
    // The trigger: tested if the issuer maps it. An issuer that has triggers but maps no claim
    // for them matches nothing, and neither does a policy with extra triggers.
    if issuer.claims.mapped(Field::Trigger) {
        let Some(got) = token.trigger() else {
            return Err(MissReason::TriggerMissing);
        };
        let allowed = issuer
            .triggers
            .iter()
            .chain(row.triggers.iter())
            .any(|t| t.as_str() == got);
        if !allowed {
            return Err(MissReason::TriggerNotAllowed(ClaimValue::new(got)));
        }
    } else if !issuer.triggers.is_empty() || !row.triggers.is_empty() {
        return Err(MissReason::TriggerNotMapped);
    }
    Ok(named)
}

/// A policy that matched, with the environment it gives.
struct Matched<'a> {
    row: &'a TrustRow,
    environment: Option<EnvironmentName>,
}

/// Step 6: the protected environment.
fn check_protected(
    data: &AccessData,
    issuer: &IssuerRow,
    token: &VerifiedToken,
    context: &Context,
    matched: &[Matched<'_>],
) -> Result<(), ProtectedWhy> {
    let Some(environment) = &context.environment else {
        return Ok(());
    };
    if !data.is_protected(context.repository.as_str(), environment.as_str()) {
        return Ok(());
    }
    if !matched.iter().any(|m| reaches_protected_environment(m.row)) {
        return Err(ProtectedWhy::NoExactPolicy);
    }
    if !issuer.claims.mapped(Field::Trigger) {
        return Err(ProtectedWhy::TriggerNotMapped);
    }
    let Some(trigger) = token.trigger() else {
        return Err(ProtectedWhy::TriggerMissing);
    };
    if !issuer.triggers.iter().any(|t| t.as_str() == trigger) {
        return Err(ProtectedWhy::TriggerNotTheIssuers);
    }
    Ok(())
}

/// Step 7: the identity.
fn check_identity(data: &AccessData, id: IdentityId, now: i64) -> Result<(), IdentityRefusal> {
    let Some(identity) = data.identities.get(&id) else {
        return Err(IdentityRefusal::Missing(id));
    };
    if identity.kind != IdentityKind::Job {
        return Err(IdentityRefusal::NotAJob(id));
    }
    if identity.status != IdentityStatus::Active {
        return Err(IdentityRefusal::NotActive(id));
    }
    if let Some(at) = identity.expires_at.filter(|at| *at <= now) {
        return Err(IdentityRefusal::Expired(id, at));
    }
    Ok(())
}

/// Decides what `token` (verified for `issuer`) may be, at `now` (Unix seconds), against `data`.
///
/// `issuer` is the row the token was verified against. It must be the row that `data` holds
/// now; if it is not, the decision is [`TokenRefusal::IssuerChanged`]. See the module text for
/// the order of the checks.
///
/// # Errors
///
/// The first [`TokenRefusal`] in that order.
pub(crate) fn decide_token(
    data: &AccessData,
    issuer: &IssuerRow,
    token: &VerifiedToken,
    now: i64,
) -> Result<TokenMatch, TokenRefusal> {
    // 1. The issuer.
    if token.issuer() != issuer.url {
        return Err(TokenRefusal::IssuerMismatch);
    }
    if data.issuers.get(&issuer.id) != Some(issuer) {
        return Err(TokenRefusal::IssuerChanged);
    }
    if !issuer.enabled {
        return Err(TokenRefusal::IssuerDisabled);
    }
    if let Some(preset) = issuer.preset.as_ref().filter(|p| !preset_usable(Some(p))) {
        return Err(TokenRefusal::PresetUnknown(preset.clone()));
    }
    // The token's own time rules again, with the limits of the issuer's row and the rounding of
    // `seraf-oidc`, so that a token that outlived its time is refused at every read too.
    // A clock before 1970 cannot be compared with anything: it refuses.
    let Ok(at) = u64::try_from(now) else {
        return Err(TokenRefusal::TokenNotYetValid);
    };
    if seraf_oidc::check_not_yet_valid(token.issued_at(), u64::from(issuer.skew), at).is_err() {
        return Err(TokenRefusal::TokenNotYetValid);
    }
    if seraf_oidc::check_not_expired(token.expires_at(), u64::from(issuer.skew), at).is_err()
        || seraf_oidc::check_not_too_old(token.issued_at(), u64::from(issuer.max_token_age), at)
            .is_err()
    {
        return Err(TokenRefusal::TokenTooOld);
    }
    // 2. The mapping, by the exact id.
    let mapping: &RepositoryRow = data
        .repositories
        .get(&(issuer.id, token.repository().to_owned()))
        .ok_or_else(|| TokenRefusal::RepositoryNotMapped(ClaimValue::new(token.repository())))?;
    // 3. The owner, exactly. An empty stored owner never matches.
    if issuer.claims.mapped(Field::Owner) {
        let Some(owner) = token.owner() else {
            return Err(TokenRefusal::OwnerMissing);
        };
        if mapping.owner_id.is_empty() || mapping.owner_id != owner {
            return Err(TokenRefusal::OwnerMismatch(ClaimValue::new(owner)));
        }
    }
    // 4. The policies of this mapping, in the order of their ids.
    let mut matched: Vec<Matched<'_>> = Vec::new();
    let mut misses: Vec<PolicyMiss> = Vec::new();
    for row in data
        .trust
        .values()
        .filter(|t| t.issuer_id == issuer.id && t.external_id == mapping.external_id)
    {
        match match_policy(issuer, token, row) {
            Ok(environment) => matched.push(Matched { row, environment }),
            Err(reason) => misses.push(PolicyMiss {
                policy: OidcTrustId::new(row.id),
                reason,
            }),
        }
    }
    // 5. None, or several with different results, or one result (the lowest policy id).
    let Some(first) = matched.iter().min_by_key(|m| m.row.id) else {
        return Err(TokenRefusal::NoPolicy(misses));
    };
    let result = |m: &Matched<'_>| (m.row.identity_id, m.environment.clone());
    let first_result = result(first);
    if matched.iter().any(|m| result(m) != first_result) {
        return Err(TokenRefusal::Ambiguous(
            matched.iter().map(|m| OidcTrustId::new(m.row.id)).collect(),
        ));
    }
    let policy = first.row.id;
    let identity = first.row.identity_id;
    let context = Context {
        repository: mapping.repository.clone(),
        environment: first_result.1,
    };
    // 6. A protected environment.
    check_protected(data, issuer, token, &context, &matched).map_err(|why| {
        TokenRefusal::ProtectedEnvironment {
            context: context.clone(),
            why,
        }
    })?;
    // 7. Only now the identity.
    check_identity(data, identity, now).map_err(TokenRefusal::Identity)?;
    Ok(TokenMatch {
        identity,
        policy: OidcTrustId::new(policy),
        context,
    })
}

#[cfg(test)]
mod tests;
