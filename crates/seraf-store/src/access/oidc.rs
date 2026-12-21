//! The OIDC job-token data in the access data (ADR 0027): issuers, repository mappings and
//! trust policies, tables 8 to 10 of the row MACs and the set MAC (ADR 0019).
//!
//! ## Storage rules
//!
//! - The MAC encodings are in `integrity.rs`; the field codes and the algorithm bits below are
//!   part of the storage format and are pinned by tests.
//! - **Extension rule.** A column added later contributes `tag (u8) | lp16(value)` after the
//!   last field of its row encoding, in tag order, and only when it differs from its default.
//!   Migrations run sealed and cannot recompute MACs, so old rows must keep theirs.
//! - **Old server, newer database.** `SchemaTooNew` and `BackupTooNew` refuse before any row is
//!   read. Two rules keep that enough: (1) any change in the meaning or the accepted grammar of
//!   these columns ships with a migration, even a comment-only one; (2) only new preset names
//!   may appear without one. An unknown preset loads normally; whatever evaluates tokens must
//!   treat such an issuer as unusable.
//! - **Four sources of proof.** While the check has failed, an OIDC row is trusted only if one
//!   of four things proves that it is current (see `proof`), tried in this order: the reference
//!   a removal leaves in memory, the verified copy in memory, the stored set MAC over the stored
//!   row MACs, or the evidence a restore leaves. The last two hold only if every row of tables
//!   1 to 7 passes its own MAC. Otherwise every OIDC row is in doubt, even if it passes its own
//!   MAC. A removal never signs: only `accept` does.

#[cfg(test)]
mod accepting_tests;
pub(crate) mod api;
#[cfg(test)]
pub(in crate::access) mod bounded_rows_tests;
pub(crate) mod decide;
pub(crate) mod links;
#[cfg(test)]
mod ops_tests;
pub(crate) mod proof;
#[cfg(test)]
mod refusal_tests;
#[cfg(test)]
mod removal_tests;
#[cfg(test)]
mod restore_tests;
pub(crate) mod rows;
#[cfg(any(test, feature = "test-util"))]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
pub(crate) mod text;
pub(crate) mod token_auth;
#[cfg(test)]
mod token_output_tests;
#[cfg(test)]
mod token_testing;
#[cfg(test)]
mod token_tests;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use seraf_core::{
    EnvironmentName, IdentityId, OidcIssuerName, OidcPresetName, OidcTrigger, RepositorySlug,
};
use seraf_oidc::{Algorithm, Field};
use sha2::{Digest, Sha256};

pub use api::{
    EnvironmentProtection, JobReinstatement, MAX_OIDC_ISSUERS, MAX_OIDC_POLICIES,
    MAX_OIDC_REPOSITORIES, OidcError, OidcIssuerChange, OidcIssuerInfo, OidcIssuerSpec,
    OidcRepositoryInfo, OidcRepositorySpec, OidcTrustId, OidcTrustInfo, OidcTrustSpec,
    ReinstatedPolicy, TrustConditions,
};
pub use decide::{
    ClaimValue, IdentityRefusal, MissReason, PolicyMiss, ProtectedWhy, TokenMatch,
    TokenRefusal as JobTokenRefusal,
};
pub use links::LinkRule;
pub(crate) use links::check_links;
pub use token_auth::TokenIssuer;

/// The field codes of the claim map in the MAC: repository 1, owner 2, ref 3, environment 4,
/// pipeline 5, step 6, trigger 7, display name 8. An exhaustive `match`, not `Field::index`,
/// so that a change in the other crate can never move a code.
pub(crate) const fn field_code(field: Field) -> u8 {
    match field {
        Field::Repository => 1,
        Field::Owner => 2,
        Field::Ref => 3,
        Field::Environment => 4,
        Field::Pipeline => 5,
        Field::Step => 6,
        Field::Trigger => 7,
        Field::DisplayName => 8,
    }
}

/// The field of a code.
#[cfg(test)]
pub(crate) const fn field_from_code(code: u8) -> Option<Field> {
    match code {
        1 => Some(Field::Repository),
        2 => Some(Field::Owner),
        3 => Some(Field::Ref),
        4 => Some(Field::Environment),
        5 => Some(Field::Pipeline),
        6 => Some(Field::Step),
        7 => Some(Field::Trigger),
        8 => Some(Field::DisplayName),
        _ => None,
    }
}

/// The bit of an algorithm in `oidc_issuers.algorithms`: 1 RS256, 2 ES256, 4 PS256.
pub(crate) const fn algorithm_bit(algorithm: Algorithm) -> u8 {
    match algorithm {
        Algorithm::Rs256 => 1,
        Algorithm::Es256 => 2,
        Algorithm::Ps256 => 4,
    }
}

/// The algorithms of the bits of `oidc_issuers.algorithms`, in the order RS256, ES256, PS256.
pub(crate) fn algorithms_of(bits: u8) -> Vec<Algorithm> {
    [Algorithm::Rs256, Algorithm::Es256, Algorithm::Ps256]
        .into_iter()
        .filter(|a| bits & algorithm_bit(*a) != 0)
        .collect()
}

/// Every algorithm bit together.
pub(crate) const ALL_ALGORITHMS: u8 = algorithm_bit(Algorithm::Rs256)
    | algorithm_bit(Algorithm::Es256)
    | algorithm_bit(Algorithm::Ps256);

/// A pinned key set: public data, held once and shared, so cloning the snapshot for a change
/// copies no key bytes. `Debug` shows the length and a fingerprint only.
#[derive(Clone, PartialEq, Eq)]
pub struct PinnedKeys(Arc<[u8]>);

impl PinnedKeys {
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self(Arc::from(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The first 8 bytes of the SHA-256 of the key set, as 16 hex characters.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        super::snapshot::hex(&Sha256::digest(&self.0)[..8])
    }
}

impl fmt::Debug for PinnedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PinnedKeys({} bytes, {})",
            self.0.len(),
            self.fingerprint()
        )
    }
}

/// Where an issuer's keys come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssuerKeys {
    /// Fetched from the issuer; `allow_private` lets the address resolve to a private one.
    Fetched { allow_private: bool },
    /// The stored key set, used instead of fetching.
    Pinned(PinnedKeys),
}

/// A mapped claim of an issuer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimSpec {
    pub claim: String,
    pub required: bool,
}

/// The claim map of an issuer: one optional entry per field, by field code minus one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimSpecs(pub [Option<ClaimSpec>; 8]);

impl ClaimSpecs {
    #[must_use]
    pub fn get(&self, field: Field) -> Option<&ClaimSpec> {
        self.0.get(usize::from(field_code(field)) - 1)?.as_ref()
    }

    #[must_use]
    pub fn mapped(&self, field: Field) -> bool {
        self.get(field).is_some()
    }

    /// The mapped fields, by code.
    pub fn iter(&self) -> impl Iterator<Item = (Field, &ClaimSpec)> {
        Field::ALL
            .into_iter()
            .filter_map(|f| self.get(f).map(|s| (f, s)))
    }
}

/// An issuer of job tokens (table 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerRow {
    pub id: IdentityId,
    pub name: OidcIssuerName,
    /// The exact `iss` of its tokens.
    pub url: String,
    /// The preset the issuer was made from; a label only.
    pub preset: Option<OidcPresetName>,
    pub enabled: bool,
    pub audience: String,
    /// Bits: 1 RS256, 2 ES256, 4 PS256.
    pub algorithms: u8,
    pub skew: u32,
    pub max_token_age: u32,
    pub max_lifetime: u32,
    pub keys: IssuerKeys,
    pub claims: ClaimSpecs,
    pub triggers: BTreeSet<OidcTrigger>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// A mapping of an issuer's immutable repository id to a Seraf repository (table 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepositoryRow {
    pub issuer_id: IdentityId,
    pub external_id: String,
    /// Empty if the issuer maps no owner.
    pub owner_id: String,
    pub repository: RepositorySlug,
    pub created_at: i64,
}

/// What a policy says about the ref of the job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefCondition {
    /// Not named: the policy names an environment instead.
    NotNamed,
    Exact(String),
    /// Stored with its trailing `/`.
    Prefix(String),
    Any,
}

/// What a policy says about the environment of the job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvironmentCondition {
    /// The token has no environment.
    Absent,
    /// The token's value, and the Seraf environment it means.
    Exact {
        claim: String,
        environment: EnvironmentName,
    },
    Any,
}

/// What a policy says about the step (the workflow) of the job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepCondition {
    Exact(String),
    Prefix(String),
}

/// A trust policy (table 10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRow {
    pub id: IdentityId,
    pub issuer_id: IdentityId,
    pub external_id: String,
    pub identity_id: IdentityId,
    pub git_ref: RefCondition,
    pub environment: EnvironmentCondition,
    pub step: Option<StepCondition>,
    /// Triggers allowed besides the issuer's.
    pub triggers: BTreeSet<OidcTrigger>,
    pub created_at: i64,
}

/// The columns of a policy's conditions, as stored and as the MAC takes them.
pub(crate) struct ConditionColumns<'a> {
    pub ref_kind: u8,
    pub ref_value: &'a str,
    pub environment_kind: u8,
    pub environment_claim: &'a str,
    pub environment: &'a str,
    pub step_kind: u8,
    pub step_value: &'a str,
}

impl TrustRow {
    pub(crate) fn columns(&self) -> ConditionColumns<'_> {
        let (ref_kind, ref_value) = match &self.git_ref {
            RefCondition::NotNamed => (0, ""),
            RefCondition::Exact(v) => (1, v.as_str()),
            RefCondition::Prefix(v) => (2, v.as_str()),
            RefCondition::Any => (3, ""),
        };
        let (environment_kind, environment_claim, environment) = match &self.environment {
            EnvironmentCondition::Absent => (0, "", ""),
            EnvironmentCondition::Exact { claim, environment } => {
                (1, claim.as_str(), environment.as_str())
            }
            EnvironmentCondition::Any => (3, "", ""),
        };
        let (step_kind, step_value) = match &self.step {
            None => (0, ""),
            Some(StepCondition::Exact(v)) => (1, v.as_str()),
            Some(StepCondition::Prefix(v)) => (2, v.as_str()),
        };
        ConditionColumns {
            ref_kind,
            ref_value,
            environment_kind,
            environment_claim,
            environment,
            step_kind,
            step_value,
        }
    }
}

impl IssuerRow {
    /// The printable key of the row in reports: its id.
    pub(crate) fn key(&self) -> String {
        self.id.to_string()
    }
}

impl RepositoryRow {
    /// The printable key of the row in reports: the issuer's id and the external id.
    pub(crate) fn key(&self) -> String {
        repository_key(self.issuer_id, &self.external_id)
    }
}

impl TrustRow {
    /// The printable key of the row in reports: its id.
    pub(crate) fn key(&self) -> String {
        self.id.to_string()
    }
}

pub(crate) fn repository_key(issuer: IdentityId, external_id: &str) -> String {
    format!("{issuer}/{}", rows::show_untrusted(external_id))
}
