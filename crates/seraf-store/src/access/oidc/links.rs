//! The link rules between the OIDC rows and the identities (checked on load and before every
//! write, so that no operation can store what a load would refuse):
//!
//! 1. No certificate or enrollment token belongs to a job identity, and a job never enrolls.
//! 2. Issuer name and url are unique. Every mapping has its issuer; every policy has its mapping
//!    and an identity of kind `job`.
//! 3. A mapping has an owner id exactly when its issuer maps an owner. Owner and trigger claims,
//!    if mapped, are required.
//! 4. A condition needs a mapped claim. Without an environment claim only "any environment" is
//!    allowed, because "no environment" cannot be told.
//! 5. For one mapping, one environment claim means one Seraf environment.
//! 6. No overlap: two policies of one mapping whose ref, environment and step conditions can
//!    match the same token give the same identity and the same Seraf environment. Triggers do
//!    not count. Whether an identity is revoked or expired, or an issuer is disabled, does not
//!    count either, so allowing an identity again or enabling an issuer never creates an
//!    overlap. Any subset of a valid set is valid and matches no more than the whole set.

use std::collections::BTreeMap;

use seraf_core::{IdentityId, IdentityKind};
use seraf_oidc::Field;

use super::{
    EnvironmentCondition, IssuerRow, RefCondition, RepositoryRow, StepCondition, TrustRow,
};
use crate::access::integrity::Table;
use crate::access::snapshot::{AccessData, hex};

/// A link rule that a row breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkRule {
    JobWithCertificate,
    JobWithToken,
    JobShape,
    IssuerNameTaken,
    IssuerUrlTaken,
    MappingWithoutIssuer,
    PolicyWithoutMapping,
    PolicyIdentityNotJob,
    OwnerIdMismatch,
    ClaimNotRequired,
    ConditionWithoutClaim,
    EnvironmentAlias,
    PoliciesOverlap,
}

impl LinkRule {
    /// The rule in a few words, for the report of a failed row.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::JobWithCertificate => "a job identity has a certificate",
            Self::JobWithToken => "a job identity has an enrollment token",
            Self::JobShape => "a job identity is pending or enrolled",
            Self::IssuerNameTaken => "another issuer has the same name",
            Self::IssuerUrlTaken => "another issuer has the same url",
            Self::MappingWithoutIssuer => "the repository mapping has no issuer",
            Self::PolicyWithoutMapping => "the trust policy has no repository mapping",
            Self::PolicyIdentityNotJob => "the trust policy has no job identity",
            Self::OwnerIdMismatch => {
                "the owner id of the mapping does not fit the issuer's owner claim"
            }
            Self::ClaimNotRequired => "the issuer's owner or trigger claim is not required",
            Self::ConditionWithoutClaim => {
                "the trust policy has a condition on a claim the issuer does not map"
            }
            Self::EnvironmentAlias => {
                "the repository mapping gives one environment claim two Seraf environments"
            }
            Self::PoliciesOverlap => {
                "another trust policy of the mapping can match the same token with another result"
            }
        }
    }
}

/// A row that breaks a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Violation {
    pub table: Table,
    pub key: String,
    pub rule: LinkRule,
}

/// Every row of `data` that breaks a link rule, once per row and rule.
pub(crate) fn check_links(data: &AccessData) -> Vec<Violation> {
    let mut out = Vec::new();
    jobs(data, &mut out);
    issuers(data, &mut out);
    mappings(data, &mut out);
    let by_mapping = policies(data, &mut out);
    overlaps_and_aliases(&by_mapping, &mut out);
    out.sort();
    out.dedup();
    out
}

impl PartialOrd for Violation {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Violation {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.table, &self.key, self.rule).cmp(&(other.table, &other.key, other.rule))
    }
}

fn push(out: &mut Vec<Violation>, table: Table, key: String, rule: LinkRule) {
    out.push(Violation { table, key, rule });
}

fn is_job(data: &AccessData, id: IdentityId) -> bool {
    data.identities
        .get(&id)
        .is_some_and(|i| i.kind == IdentityKind::Job)
}

fn jobs(data: &AccessData, out: &mut Vec<Violation>) {
    for row in data.identities.values() {
        if row.kind == IdentityKind::Job
            && (row.status == crate::access::IdentityStatus::Pending || row.enrolled_at.is_some())
        {
            push(
                out,
                Table::Identities,
                row.id.to_string(),
                LinkRule::JobShape,
            );
        }
    }
    for cert in data.certs.values() {
        if is_job(data, cert.identity_id) {
            push(
                out,
                Table::Certificates,
                hex(&cert.serial),
                LinkRule::JobWithCertificate,
            );
        }
    }
    for token in data.tokens.values() {
        if is_job(data, token.identity_id) || token.kind == IdentityKind::Job {
            push(
                out,
                Table::EnrollmentTokens,
                hex(&token.id),
                LinkRule::JobWithToken,
            );
        }
    }
}

fn issuers(data: &AccessData, out: &mut Vec<Violation>) {
    let mut names: BTreeMap<&str, Vec<&IssuerRow>> = BTreeMap::new();
    let mut urls: BTreeMap<&str, Vec<&IssuerRow>> = BTreeMap::new();
    for row in data.issuers.values() {
        names.entry(row.name.as_str()).or_default().push(row);
        urls.entry(row.url.as_str()).or_default().push(row);
        for field in [Field::Owner, Field::Trigger] {
            if row.claims.get(field).is_some_and(|c| !c.required) {
                push(
                    out,
                    Table::OidcIssuers,
                    row.key(),
                    LinkRule::ClaimNotRequired,
                );
            }
        }
    }
    for (group, rule) in [
        (names, LinkRule::IssuerNameTaken),
        (urls, LinkRule::IssuerUrlTaken),
    ] {
        for rows in group.values().filter(|r| r.len() > 1) {
            for row in rows {
                push(out, Table::OidcIssuers, row.key(), rule);
            }
        }
    }
}

fn mappings(data: &AccessData, out: &mut Vec<Violation>) {
    for row in data.repositories.values() {
        let Some(issuer) = data.issuers.get(&row.issuer_id) else {
            push(
                out,
                Table::OidcRepositories,
                row.key(),
                LinkRule::MappingWithoutIssuer,
            );
            continue;
        };
        if issuer.claims.mapped(Field::Owner) == row.owner_id.is_empty() {
            push(
                out,
                Table::OidcRepositories,
                row.key(),
                LinkRule::OwnerIdMismatch,
            );
        }
    }
}

type ByMapping<'a> = BTreeMap<(IdentityId, &'a str), Vec<&'a TrustRow>>;

/// Rules 2 and 4 for every policy; returns the policies by mapping.
fn policies<'a>(data: &'a AccessData, out: &mut Vec<Violation>) -> ByMapping<'a> {
    let mut by_mapping: ByMapping<'a> = BTreeMap::new();
    for row in data.trust.values() {
        by_mapping
            .entry((row.issuer_id, row.external_id.as_str()))
            .or_default()
            .push(row);
        let mapping: Option<&RepositoryRow> = data
            .repositories
            .get(&(row.issuer_id, row.external_id.clone()));
        if mapping.is_none() {
            push(
                out,
                Table::OidcTrust,
                row.key(),
                LinkRule::PolicyWithoutMapping,
            );
        }
        if !is_job(data, row.identity_id) {
            push(
                out,
                Table::OidcTrust,
                row.key(),
                LinkRule::PolicyIdentityNotJob,
            );
        }
        if let Some(issuer) = data.issuers.get(&row.issuer_id) {
            let needs = |field: Field| !issuer.claims.mapped(field);
            let bad = (matches!(
                row.git_ref,
                RefCondition::Exact(_) | RefCondition::Prefix(_)
            ) && needs(Field::Ref))
                || (matches!(
                    row.environment,
                    EnvironmentCondition::Absent | EnvironmentCondition::Exact { .. }
                ) && needs(Field::Environment))
                || (row.step.is_some() && needs(Field::Step))
                || (!row.triggers.is_empty() && needs(Field::Trigger));
            if bad {
                push(
                    out,
                    Table::OidcTrust,
                    row.key(),
                    LinkRule::ConditionWithoutClaim,
                );
            }
        }
    }
    by_mapping
}

/// What a policy makes of the environment.
#[derive(PartialEq, Eq)]
enum EnvironmentResult<'a> {
    None,
    Named(&'a str),
    /// The token's own value.
    Claim,
}

fn environment_result(row: &TrustRow) -> EnvironmentResult<'_> {
    match &row.environment {
        EnvironmentCondition::Absent => EnvironmentResult::None,
        EnvironmentCondition::Exact { environment, .. } => {
            EnvironmentResult::Named(environment.as_str())
        }
        EnvironmentCondition::Any => EnvironmentResult::Claim,
    }
}

/// Whether two prefixes or a prefix and an exact text can both match one text.
fn text_overlap(a: &str, a_prefix: bool, b: &str, b_prefix: bool) -> bool {
    match (a_prefix, b_prefix) {
        (false, false) => a == b,
        (false, true) => a.starts_with(b),
        (true, false) => b.starts_with(a),
        (true, true) => a.starts_with(b) || b.starts_with(a),
    }
}

fn ref_parts(c: &RefCondition) -> Option<(&str, bool)> {
    match c {
        RefCondition::NotNamed | RefCondition::Any => None,
        RefCondition::Exact(v) => Some((v.as_str(), false)),
        RefCondition::Prefix(v) => Some((v.as_str(), true)),
    }
}

fn step_parts(c: Option<&StepCondition>) -> Option<(&str, bool)> {
    match c {
        None => None,
        Some(StepCondition::Exact(v)) => Some((v.as_str(), false)),
        Some(StepCondition::Prefix(v)) => Some((v.as_str(), true)),
    }
}

fn ref_overlap(a: &RefCondition, b: &RefCondition) -> bool {
    match (ref_parts(a), ref_parts(b)) {
        (Some((x, xp)), Some((y, yp))) => text_overlap(x, xp, y, yp),
        _ => true,
    }
}

fn step_overlap(a: Option<&StepCondition>, b: Option<&StepCondition>) -> bool {
    match (step_parts(a), step_parts(b)) {
        (Some((x, xp)), Some((y, yp))) => text_overlap(x, xp, y, yp),
        _ => true,
    }
}

fn environment_overlap(a: &EnvironmentCondition, b: &EnvironmentCondition) -> bool {
    use EnvironmentCondition::{Absent, Any, Exact};
    match (a, b) {
        (Any, _) | (_, Any) | (Absent, Absent) => true,
        (Exact { claim: x, .. }, Exact { claim: y, .. }) => x == y,
        (Absent, Exact { .. }) | (Exact { .. }, Absent) => false,
    }
}

/// Whether some token can match both policies on ref, environment and step.
pub(crate) fn policies_overlap(a: &TrustRow, b: &TrustRow) -> bool {
    ref_overlap(&a.git_ref, &b.git_ref)
        && environment_overlap(&a.environment, &b.environment)
        && step_overlap(a.step.as_ref(), b.step.as_ref())
}

/// Whether two policies give the same result for a token that matches both.
pub(crate) fn same_result(a: &TrustRow, b: &TrustRow) -> bool {
    a.identity_id == b.identity_id && environment_result(a) == environment_result(b)
}

fn overlaps_and_aliases(by_mapping: &ByMapping<'_>, out: &mut Vec<Violation>) {
    for rows in by_mapping.values() {
        let mut claims: BTreeMap<&str, Vec<&TrustRow>> = BTreeMap::new();
        for row in rows {
            if let EnvironmentCondition::Exact { claim, .. } = &row.environment {
                claims.entry(claim.as_str()).or_default().push(row);
            }
        }
        for same_claim in claims.values() {
            let first = same_claim.first().map(|r| environment_result(r));
            if same_claim
                .iter()
                .any(|r| Some(environment_result(r)) != first)
            {
                for row in same_claim {
                    push(out, Table::OidcTrust, row.key(), LinkRule::EnvironmentAlias);
                }
            }
        }
        for (i, a) in rows.iter().enumerate() {
            for b in rows.iter().skip(i + 1) {
                if !same_result(a, b) && policies_overlap(a, b) {
                    push(out, Table::OidcTrust, a.key(), LinkRule::PoliciesOverlap);
                    push(out, Table::OidcTrust, b.key(), LinkRule::PoliciesOverlap);
                }
            }
        }
    }
}
