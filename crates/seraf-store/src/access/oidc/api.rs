//! The types of the job-token operations (ADR 0027): what an operator asks for, what the lists
//! show, and why a request is refused. The operations are in `ops/oidc_ops.rs`.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use seraf_core::{
    EnvironmentName, IdentityError, IdentityId, IdentityName, OidcIssuerName, OidcPresetName,
    OidcTrigger, RepositorySlug,
};
use seraf_oidc::{Algorithm, Field, IssuerRules, KeySetError, RulesError};

use super::{
    EnvironmentCondition, IssuerKeys, IssuerRow, RefCondition, RepositoryRow, StepCondition,
    TrustRow,
};
use crate::access::Rule;

/// The most issuers.
pub const MAX_OIDC_ISSUERS: usize = 16;
/// The most repository mappings.
pub const MAX_OIDC_REPOSITORIES: usize = 2000;
/// The most trust policies.
pub const MAX_OIDC_POLICIES: usize = 4000;

/// The id of a trust policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OidcTrustId(IdentityId);

impl OidcTrustId {
    /// The policy with this id.
    #[must_use]
    pub const fn new(id: IdentityId) -> Self {
        Self(id)
    }

    /// The id as the rows hold it.
    #[must_use]
    pub const fn id(self) -> IdentityId {
        self.0
    }
}

impl fmt::Display for OidcTrustId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for OidcTrustId {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, IdentityError> {
        s.parse().map(Self)
    }
}

/// An issuer to add. Its name, url, preset, claim map and triggers cannot be changed later:
/// remove it and add it again.
#[derive(Clone, Debug)]
pub struct OidcIssuerSpec {
    /// The name operators use.
    pub name: OidcIssuerName,
    /// The preset it was made from, a label only.
    pub preset: Option<OidcPresetName>,
    /// What its tokens must satisfy: the url (`iss`), the audience, the algorithms, the claim map
    /// and the time limits.
    pub rules: IssuerRules,
    /// Where its keys come from.
    pub keys: IssuerKeys,
    /// The events (`push`, ...) that every policy of the issuer allows.
    pub triggers: BTreeSet<OidcTrigger>,
}

/// What may change about an issuer. A field that is `None` stays as it is.
#[derive(Clone, Debug, Default)]
pub struct OidcIssuerChange {
    /// Switch the issuer on or off.
    pub enabled: Option<bool>,
    /// The audience tokens must carry.
    pub audience: Option<String>,
    /// The allowed signature algorithms.
    pub algorithms: Option<Vec<Algorithm>>,
    /// Clock skew in seconds.
    pub skew: Option<u64>,
    /// The longest age of a token in seconds.
    pub max_token_age: Option<u64>,
    /// The longest `exp - iat` in seconds.
    pub max_lifetime: Option<u64>,
    /// Fetched or pinned keys.
    pub keys: Option<IssuerKeys>,
}

/// A repository of an issuer's platform that is mapped to a Seraf repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcRepositorySpec {
    /// The issuer.
    pub issuer: OidcIssuerName,
    /// The platform's immutable id of the repository.
    pub external_id: String,
    /// The platform's id of its owner: required exactly when the issuer maps an owner claim.
    pub owner_id: Option<String>,
    /// The Seraf repository, which need not exist yet.
    pub repository: RepositorySlug,
}

/// What a policy requires of a job, besides the repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustConditions {
    /// The ref. A prefix is given as stored: `refs/heads/x/` or `refs/tags/x/`, with the final `/`.
    pub git_ref: RefCondition,
    /// The environment.
    pub environment: EnvironmentCondition,
    /// The workflow.
    pub step: Option<StepCondition>,
    /// Events allowed besides those of the issuer.
    pub extra_triggers: BTreeSet<OidcTrigger>,
}

/// A policy to add: jobs of one mapped repository that meet the conditions act as `identity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcTrustSpec {
    /// The issuer.
    pub issuer: OidcIssuerName,
    /// The mapped repository's id on the platform.
    pub external_id: String,
    /// The job identity the jobs act as.
    pub identity: IdentityName,
    /// What the jobs must meet.
    pub conditions: TrustConditions,
}

/// An issuer as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcIssuerInfo {
    /// The row.
    pub issuer: IssuerRow,
    /// Whether the row is proven current. After a failed check, only rows that the proofs
    /// cover are.
    pub verified: bool,
}

/// A repository mapping as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcRepositoryInfo {
    /// The name of its issuer, if the issuer row exists.
    pub issuer: Option<OidcIssuerName>,
    /// The row.
    pub mapping: RepositoryRow,
    /// The name a token last gave the repository, escaped for display. Never matched.
    pub seen_name: Option<String>,
    /// When it was last seen.
    pub seen_at: Option<i64>,
    /// As for [`OidcIssuerInfo::verified`].
    pub verified: bool,
}

/// A trust policy as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcTrustInfo {
    /// Its id.
    pub id: OidcTrustId,
    /// The row.
    pub policy: TrustRow,
    /// The name of its issuer, if the row exists.
    pub issuer: Option<OidcIssuerName>,
    /// The Seraf repository of its mapping, if the mapping exists.
    pub repository: Option<RepositorySlug>,
    /// The name of its identity, if the identity exists.
    pub identity: Option<IdentityName>,
    /// As for [`OidcIssuerInfo::verified`].
    pub verified: bool,
}

/// What protecting or unprotecting an environment did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentProtection {
    /// Whether the protection changed.
    pub changed: bool,
    /// The policies of the repository for which the protection of this environment makes a
    /// difference, found the same way whether it was just set or just lifted: those that allow
    /// any environment; those that name this environment with something wider than one exact
    /// branch or tag (`refs/heads/...` or `refs/tags/...`, not `refs/pull/...`) or with extra
    /// triggers; and those that name it fine but whose identity's rules reach it only through a
    /// `*` and have no allow-protected rule for it (a rule that names the repository and the
    /// environment exactly reaches it). While it is protected such a policy does not let its identity
    /// in; once the protection is lifted it no longer holds it back. A policy can still be
    /// stopped by something else (a disabled issuer, a revoked identity).
    pub affected: Vec<OidcTrustInfo>,
}

/// One policy that becomes live again with a job identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReinstatedPolicy {
    /// The policy.
    pub policy: TrustRow,
    /// The whole row of its issuer: its audience, keys, algorithms, time limits and whether it is
    /// on. A policy of a disabled issuer lets no job in. `Debug` shows a pinned key set only by
    /// its length and fingerprint.
    pub issuer: Option<IssuerRow>,
    /// The Seraf repository of its mapping.
    pub repository: Option<RepositorySlug>,
    /// The protected environments of the repository that this policy does not reach now: it names
    /// one without one exact branch or tag (or with extra triggers), or it allows any environment,
    /// or the rules of its identity reach it only through a `*`.
    pub held_back_by: Vec<EnvironmentName>,
}

/// Everything that becomes live again when a revoked job identity is allowed again. It is
/// compared as a whole: a change of any part after it was shown refuses the reinstatement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobReinstatement {
    /// The identity's id, so that a deleted and recreated name cannot pass.
    pub identity: IdentityId,
    /// Its name.
    pub name: IdentityName,
    /// When it expires. It stays as it is: an identity that has expired is not usable after it
    /// is allowed again.
    pub expires_at: Option<i64>,
    /// All its policies, by id.
    pub policies: Vec<ReinstatedPolicy>,
    /// All its rules.
    pub rules: Vec<Rule>,
    /// The protected environments of every repository its policies map, by repository and name.
    pub protected: Vec<(RepositorySlug, EnvironmentName)>,
}

/// Why a job-token operation was refused. Every message says what to do next.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OidcError {
    /// A text of the issuer is not accepted.
    InvalidIssuer {
        /// What it is.
        field: &'static str,
        /// Why not.
        reason: &'static str,
    },
    /// The rules of the issuer are not accepted.
    Rules(RulesError),
    /// The pinned keys are not accepted.
    Keys(KeySetError),
    /// An issuer with this name exists.
    IssuerExists(OidcIssuerName),
    /// Another issuer has this url.
    IssuerUrlTaken(OidcIssuerName),
    /// No issuer has this name.
    NoSuchIssuer(OidcIssuerName),
    /// The issuer still has repository mappings.
    IssuerInUse {
        /// The issuer.
        issuer: OidcIssuerName,
        /// How many mappings.
        repositories: usize,
    },
    /// A text of the mapping is not accepted.
    InvalidRepository {
        /// What it is.
        field: &'static str,
        /// Why not.
        reason: &'static str,
    },
    /// The issuer maps an owner, so the mapping needs an owner id.
    OwnerRequired(OidcIssuerName),
    /// The issuer maps no owner, so the mapping has no owner id.
    OwnerNotMapped(OidcIssuerName),
    /// The id is mapped already, to another repository or with another owner id.
    RepositoryMapped {
        /// The issuer.
        issuer: OidcIssuerName,
        /// The id on the platform, escaped.
        external_id: String,
        /// The repository it is mapped to now.
        repository: RepositorySlug,
    },
    /// The issuer has no mapping for this id.
    NoSuchRepository {
        /// The issuer.
        issuer: OidcIssuerName,
        /// The id on the platform.
        external_id: String,
    },
    /// A policy names an id that is not mapped.
    RepositoryNotMapped {
        /// The issuer.
        issuer: OidcIssuerName,
        /// The id on the platform.
        external_id: String,
    },
    /// The mapping still has policies.
    RepositoryInUse {
        /// The Seraf repository.
        repository: RepositorySlug,
        /// How many policies.
        policies: usize,
    },
    /// A condition's text is not accepted.
    InvalidCondition {
        /// What it is.
        field: &'static str,
        /// Why not.
        reason: &'static str,
    },
    /// The policy names neither a ref nor an environment.
    NoRefOrEnvironment,
    /// The policy tests a claim that the issuer does not map.
    ClaimNotMapped {
        /// The issuer.
        issuer: OidcIssuerName,
        /// The claim.
        field: Field,
    },
    /// One environment claim of the repository would mean two Seraf environments.
    EnvironmentAlias {
        /// The environment claim.
        claim: String,
        /// The Seraf environment that policies already give it.
        environment: EnvironmentName,
    },
    /// The environment is protected and the policy is too wide for it.
    ProtectedEnvironment {
        /// The Seraf repository.
        repository: RepositorySlug,
        /// The environment.
        environment: EnvironmentName,
    },
    /// Another policy covers some of the same jobs with another result.
    PolicyConflict(OidcTrustId),
    /// No policy has this id.
    NoSuchPolicy(OidcTrustId),
    /// The identity is not a job identity.
    NotAJobIdentity(IdentityName),
    /// The job identity is not revoked.
    NotRevoked(IdentityName),
    /// Only a job identity is allowed again this way.
    ReinstateNotJob(IdentityName),
    /// The policies, rules or expiry changed after they were shown.
    ReviewChanged(IdentityName),
    /// The expiry is not in the future, or too far away.
    InvalidExpiry,
    /// A limit is reached.
    TooMany {
        /// What there are too many of.
        what: &'static str,
        /// The limit.
        limit: usize,
    },
}

impl From<OidcError> for crate::access::AccessError {
    fn from(e: OidcError) -> Self {
        Self::Oidc(e)
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

impl fmt::Display for OidcError {
    #[allow(
        clippy::too_many_lines,
        reason = "one text per case, read top to bottom"
    )]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIssuer { field, reason } => write!(
                f,
                "the {field} of the issuer {reason}: change it and try again"
            ),
            Self::Rules(e) => write!(
                f,
                "the rules of the issuer are not accepted ({e}): change them and try again"
            ),
            Self::Keys(e) => write!(
                f,
                "the keys are not accepted ({e}): give a key set in the JWKS format, as the issuer publishes it"
            ),
            Self::IssuerExists(name) => write!(
                f,
                "issuer {name} exists already: change it with `serafd oidc issuer set {name} ...`"
            ),
            Self::IssuerUrlTaken(name) => write!(
                f,
                "issuer {name} has this url already: see `serafd oidc issuer ls`"
            ),
            Self::NoSuchIssuer(name) => write!(
                f,
                "there is no issuer {name}: see `serafd oidc issuer ls`"
            ),
            Self::IssuerInUse {
                issuer,
                repositories,
            } => write!(
                f,
                "issuer {issuer} still has {}: remove them first (`serafd oidc repo ls`)",
                plural(*repositories, "repository", "repositories")
            ),
            Self::InvalidRepository { field, reason } => write!(
                f,
                "the {field} of the repository {reason}: change it and try again"
            ),
            Self::OwnerRequired(issuer) => write!(
                f,
                "issuer {issuer} also checks who owns the repository: add `--owner-id ID`"
            ),
            Self::OwnerNotMapped(issuer) => write!(
                f,
                "issuer {issuer} does not check who owns the repository: leave out `--owner-id`"
            ),
            Self::RepositoryMapped {
                issuer,
                external_id,
                repository,
            } => write!(
                f,
                "id {} of issuer {issuer} is mapped to {repository} already: if that is wrong, remove it with `serafd oidc repo rm {repository} --issuer {issuer}` and add it again",
                super::rows::show_untrusted(external_id)
            ),
            Self::NoSuchRepository {
                issuer,
                external_id,
            } => write!(
                f,
                "issuer {issuer} has no repository with id {}: see `serafd oidc repo ls`",
                super::rows::show_untrusted(external_id)
            ),
            Self::RepositoryNotMapped {
                issuer,
                external_id,
            } => write!(
                f,
                "id {id} is not mapped for issuer {issuer}: run `serafd oidc repo add REPO --issuer {issuer} --id {id} --owner-id ID` first",
                id = super::rows::show_untrusted(external_id)
            ),
            Self::RepositoryInUse {
                repository,
                policies,
            } => write!(
                f,
                "{repository} still has {}: remove them first (`serafd oidc trust ls`)",
                plural(*policies, "policy", "policies")
            ),
            Self::InvalidCondition { field, reason } => write!(
                f,
                "the {field} of the policy {reason}: change it and try again"
            ),
            Self::NoRefOrEnvironment => f.write_str(
                "say which jobs: add --branch, --tag or --env, or --any-ref to allow every branch and tag",
            ),
            Self::ClaimNotMapped { issuer, field } => write!(
                f,
                "the policy tests the {}, but issuer {issuer} does not map that claim: leave that condition out, or see `serafd oidc issuer ls`",
                field.name()
            ),
            Self::EnvironmentAlias {
                claim,
                environment,
            } => write!(
                f,
                "policies of this repository already say that {} means {environment}: use `--env {environment}`, or see `serafd oidc trust ls`",
                super::rows::show_untrusted(claim)
            ),
            Self::ProtectedEnvironment {
                repository,
                environment,
            } => write!(
                f,
                "{environment} of {repository} is protected, so the policy must name it with --env and one exact --branch or --tag, without --allow-trigger"
            ),
            Self::PolicyConflict(id) => write!(
                f,
                "policy {id} already covers some of these jobs with another result: remove it with `serafd oidc trust rm {id}`, or name a different branch or environment"
            ),
            Self::NoSuchPolicy(id) => write!(
                f,
                "there is no policy {id}: see `serafd oidc trust ls`"
            ),
            Self::NotAJobIdentity(name) => write!(
                f,
                "{name} is not a job identity: create one with `serafd identity add NAME --job`"
            ),
            Self::NotRevoked(name) => write!(
                f,
                "{name} is not revoked, so there is nothing to allow again: see `serafd identity ls`"
            ),
            Self::ReinstateNotJob(name) => write!(
                f,
                "{name} is not a job identity: it comes back with a new token from `serafd token create {name}`"
            ),
            Self::ReviewChanged(name) => write!(
                f,
                "what {name} would get back changed since it was shown, so it is still revoked: run `serafd identity reinstate {name}` again and review it"
            ),
            Self::InvalidExpiry => f.write_str(
                "the expiry must be in the future and at most 3650 days away: give a later or earlier time",
            ),
            Self::TooMany { what, limit } => write!(
                f,
                "there are already {limit} {what}, and more are not possible: remove one first"
            ),
        }
    }
}

impl std::error::Error for OidcError {}
