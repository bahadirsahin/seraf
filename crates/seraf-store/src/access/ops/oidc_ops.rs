//! The operations on the job-token data (ADR 0027): issuers, repository mappings, trust
//! policies, job identities and the protection of environments.
//!
//! **What every change guarantees.** It goes through [`Store::container_change`], so it is one
//! immediate transaction: the check must not have failed, the link rules (`check_links`,
//! including "no overlap") hold for the result, the generation and the set MAC are written with
//! the rows, and exactly one audit entry is written. A refusal, and a request that changes
//! nothing, write nothing: no generation, no audit entry, no row.
//!
//! **Audit entries** hold names, ids and conditions, never key material: a pinned key set shows
//! only its fingerprint. Text that comes from a token or a repository (refs, environment names,
//! workflows) is written with every character that is not printable ASCII, and the quote and the
//! backslash, as a `\u{..}` escape, so nothing in it can pass for something else.
//!
//! **Revoking and expiring a job identity** keep its rules and policies; whatever matches a
//! token must look at the identity's state after it matched the policy.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rusqlite::Connection;
use seraf_core::{
    Context, EnvironmentName, IdentityId, IdentityKind, IdentityName, OidcIssuerName,
    RepositorySlug,
};
use seraf_oidc::{Algorithm, ClaimMap, Field, IssuerRules, KeySet, Presence, sanitize_claim};

use super::{
    AccessData, AccessError, AccessKey, Acting, IdentityInfo, IdentityRow, IdentityStatus, Rule,
    Store, StoreError, Table, action, find_identity, load, rules_of, to_info,
};
use crate::access::oidc::api::{
    EnvironmentProtection, JobReinstatement, MAX_OIDC_ISSUERS, MAX_OIDC_POLICIES,
    MAX_OIDC_REPOSITORIES, OidcError, OidcIssuerChange, OidcIssuerInfo, OidcIssuerSpec,
    OidcRepositoryInfo, OidcRepositorySpec, OidcTrustId, OidcTrustInfo, OidcTrustSpec,
    ReinstatedPolicy, TrustConditions,
};
use crate::access::oidc::decide::reaches_protected_environment;
use crate::access::oidc::links::{policies_overlap, same_result};
use crate::access::oidc::proof::OidcRowState;
use crate::access::oidc::rows::{describe_issuer, show};
use crate::access::oidc::text::{
    self, MAX_TRIGGERS, check_environment_claim, check_exact_ref, check_external_id,
    check_owner_id, check_ref_prefix, check_step,
};
use crate::access::oidc::{
    ClaimSpec, ClaimSpecs, EnvironmentCondition, IssuerKeys, IssuerRow, RefCondition,
    RepositoryRow, StepCondition, TrustRow, algorithm_bit, algorithms_of, field_code,
};
use crate::access::policy::decide;
use crate::access::snapshot::ProtectedRow;
use crate::lifecycle::MAX_EXPIRY_SECS;

// ---- checks that need no store ----

fn invalid_issuer(field: &'static str) -> impl Fn(&'static str) -> OidcError {
    move |reason| OidcError::InvalidIssuer { field, reason }
}

fn invalid_repository(field: &'static str) -> impl Fn(&'static str) -> OidcError {
    move |reason| OidcError::InvalidRepository { field, reason }
}

fn invalid_condition(field: &'static str) -> impl Fn(&'static str) -> OidcError {
    move |reason| OidcError::InvalidCondition { field, reason }
}

/// Pinned keys must be a key set that the token checks can use.
fn check_keys(keys: &IssuerKeys) -> Result<(), OidcError> {
    if let IssuerKeys::Pinned(pinned) = keys {
        KeySet::parse(pinned.as_bytes()).map_err(OidcError::Keys)?;
    }
    Ok(())
}

fn to_u32(value: u64) -> Result<u32, OidcError> {
    u32::try_from(value).map_err(|_| OidcError::InvalidIssuer {
        field: "time limit",
        reason: "is too large",
    })
}

fn algorithm_bits(list: &[Algorithm]) -> u8 {
    list.iter().fold(0, |bits, a| bits | algorithm_bit(*a))
}

/// The row of a new issuer, with every text rule checked.
fn issuer_row(id: IdentityId, spec: &OidcIssuerSpec, now: i64) -> Result<IssuerRow, OidcError> {
    let rules = &spec.rules;
    text::check_url(rules.issuer()).map_err(invalid_issuer("url"))?;
    text::check_audience(rules.audience()).map_err(invalid_issuer("audience"))?;
    let mut claims = ClaimSpecs::default();
    for field in Field::ALL {
        if let Some((claim, presence)) = rules.claim_map().get(field) {
            text::check_claim_name(claim).map_err(invalid_issuer("claim name"))?;
            if let Some(slot) = claims.0.get_mut(usize::from(field_code(field)) - 1) {
                *slot = Some(ClaimSpec {
                    claim: claim.to_owned(),
                    required: presence == Presence::Required,
                });
            }
        }
    }
    for field in [Field::Owner, Field::Trigger] {
        if claims.get(field).is_some_and(|c| !c.required) {
            return Err(OidcError::InvalidIssuer {
                field: "owner or trigger claim",
                reason: "is not required",
            });
        }
    }
    // A trigger claim needs triggers to let anything in, and triggers need the claim to be
    // tested against: either alone is a mistake.
    if claims.mapped(Field::Trigger) == spec.triggers.is_empty() {
        return Err(OidcError::InvalidIssuer {
            field: "list of triggers",
            reason: "does not fit the trigger claim",
        });
    }
    if spec.triggers.len() > MAX_TRIGGERS {
        return Err(OidcError::InvalidIssuer {
            field: "list of triggers",
            reason: "has more than 32 triggers",
        });
    }
    check_keys(&spec.keys)?;
    Ok(IssuerRow {
        id,
        name: spec.name.clone(),
        url: rules.issuer().to_owned(),
        preset: spec.preset.clone(),
        enabled: true,
        audience: rules.audience().to_owned(),
        algorithms: algorithm_bits(rules.algorithms()),
        skew: to_u32(rules.skew())?,
        max_token_age: to_u32(rules.max_token_age())?,
        max_lifetime: to_u32(rules.max_lifetime())?,
        keys: spec.keys.clone(),
        claims,
        triggers: spec.triggers.clone(),
        created_at: now,
        updated_at: now,
    })
}

/// A job identity expires in the future, within the same limit as every other expiry.
fn check_expiry(expires_at: Option<i64>, now: i64) -> Result<(), OidcError> {
    match expires_at {
        Some(at) if at <= now || at > now.saturating_add(MAX_EXPIRY_SECS) => {
            Err(OidcError::InvalidExpiry)
        }
        _ => Ok(()),
    }
}

fn expiry_text(at: Option<i64>) -> String {
    at.map_or_else(|| "never".to_owned(), seraf_core::format_utc)
}

/// The conditions of a policy in words, for an audit entry.
fn conditions_text(row: &TrustRow) -> String {
    let git_ref = match &row.git_ref {
        RefCondition::NotNamed => "no ref".to_owned(),
        RefCondition::Exact(v) => format!("ref {}", show(v)),
        RefCondition::Prefix(v) => format!("ref prefix {}", show(v)),
        RefCondition::Any => "any ref".to_owned(),
    };
    let environment = match &row.environment {
        EnvironmentCondition::Absent => "no environment".to_owned(),
        EnvironmentCondition::Exact { claim, environment } => {
            format!("environment {} means {environment}", show(claim))
        }
        EnvironmentCondition::Any => "any environment".to_owned(),
    };
    let step = match &row.step {
        None => "any step".to_owned(),
        Some(StepCondition::Exact(v)) => format!("step {}", show(v)),
        Some(StepCondition::Prefix(v)) => format!("step prefix {}", show(v)),
    };
    let triggers: Vec<&str> = row
        .triggers
        .iter()
        .map(seraf_core::OidcTrigger::as_str)
        .collect();
    format!(
        "{git_ref}, {environment}, {step}, extra triggers [{}]",
        triggers.join(",")
    )
}

fn check_conditions(c: &TrustConditions) -> Result<(), OidcError> {
    match &c.git_ref {
        RefCondition::Exact(v) => {
            check_exact_ref(v).map_err(invalid_condition("branch or tag"))?;
        }
        RefCondition::Prefix(v) => {
            check_ref_prefix(v).map_err(invalid_condition("branch or tag prefix"))?;
        }
        RefCondition::NotNamed | RefCondition::Any => {}
    }
    if let EnvironmentCondition::Exact { claim, .. } = &c.environment {
        check_environment_claim(claim).map_err(invalid_condition("environment name"))?;
    }
    match &c.step {
        Some(StepCondition::Exact(v)) => {
            check_step(v, false).map_err(invalid_condition("workflow"))?;
        }
        Some(StepCondition::Prefix(v)) => {
            check_step(v, true).map_err(invalid_condition("workflow prefix"))?;
        }
        None => {}
    }
    if c.extra_triggers.len() > MAX_TRIGGERS {
        return Err(OidcError::InvalidCondition {
            field: "list of extra triggers",
            reason: "has more than 32 triggers",
        });
    }
    Ok(())
}

/// Whether a policy that names a protected environment is too wide for it: a protected
/// environment is reached only by one exact branch or tag (`refs/heads/...` or `refs/tags/...`,
/// never `refs/pull/...`), with no extra triggers. It is the question [`decide_token`] asks of
/// the matching policies, so that adding a policy and using it can never disagree.
///
/// [`decide_token`]: crate::access::oidc::decide::decide_token
fn too_wide_for_protection(row: &TrustRow) -> bool {
    !reaches_protected_environment(row)
}

// ---- lookups in the data ----

fn find_issuer<'a>(
    data: &'a AccessData,
    name: &OidcIssuerName,
) -> Result<&'a IssuerRow, AccessError> {
    data.issuers
        .values()
        .find(|i| &i.name == name)
        .ok_or_else(|| OidcError::NoSuchIssuer(name.clone()).into())
}

fn mapping_of<'a>(data: &'a AccessData, row: &TrustRow) -> Option<&'a RepositoryRow> {
    data.repositories
        .get(&(row.issuer_id, row.external_id.clone()))
}

/// A policy with the names of what it points to. `unverified` holds the rows that nothing proves
/// current: such a policy is not verified, and a name that comes from a row in it is left out,
/// so that the caller shows the id. A policy is verified only if it, its mapping, its issuer and
/// its identity all are.
fn trust_info(
    data: &AccessData,
    row: &TrustRow,
    unverified: &HashSet<(Table, String)>,
) -> OidcTrustInfo {
    let good = |table: Table, key: String| !unverified.contains(&(table, key));
    let issuer = data
        .issuers
        .get(&row.issuer_id)
        .filter(|i| good(Table::OidcIssuers, i.key()));
    let mapping = mapping_of(data, row).filter(|m| good(Table::OidcRepositories, m.key()));
    let identity = data
        .identities
        .get(&row.identity_id)
        .filter(|i| good(Table::Identities, i.id.to_string()));
    OidcTrustInfo {
        id: OidcTrustId::new(row.id),
        policy: row.clone(),
        verified: good(Table::OidcTrust, row.key())
            && issuer.is_some()
            && mapping.is_some()
            && identity.is_some(),
        issuer: issuer.map(|i| i.name.clone()),
        repository: mapping.map(|m| m.repository.clone()),
        identity: identity.map(|i| i.name.clone()),
    }
}

/// The protected environments of each repository, by slug text, in order.
fn protected_by_repository(data: &AccessData) -> BTreeMap<&str, BTreeSet<EnvironmentName>> {
    let mut out: BTreeMap<&str, BTreeSet<EnvironmentName>> = BTreeMap::new();
    for p in data.protected.values() {
        if let Ok(environment) = EnvironmentName::new(p.environment.as_str()) {
            out.entry(p.repository.as_str())
                .or_default()
                .insert(environment);
        }
    }
    out
}

/// The rules of every identity, once.
fn rules_by_identity(data: &AccessData) -> HashMap<IdentityId, Vec<Rule>> {
    let mut out: HashMap<IdentityId, Vec<Rule>> = HashMap::new();
    for (key, row) in &data.rules {
        out.entry(key.0).or_default().push(row.rule.clone());
    }
    out
}

/// Whether the rules of a job identity answer differently for `environment` of `repository`
/// while it is protected than while it is not. It asks [`decide`] both ways.
fn rules_depend_on_protection(
    rules: &[Rule],
    repository: &RepositorySlug,
    environment: &EnvironmentName,
) -> bool {
    let ctx = Context {
        repository: repository.clone(),
        environment: Some(environment.clone()),
    };
    let with = decide(IdentityKind::Job, rules, &ctx, &|_, _| true).is_ok();
    let without = decide(IdentityKind::Job, rules, &ctx, &|_, _| false).is_ok();
    with != without
}

/// Whether the protection of `environment` of `repository` matters for `row`, whose identity has
/// `rules`: the policy allows any environment, or it names that environment and is too wide for
/// it (not one exact branch or tag, or extra triggers), or the rules of its identity answer
/// differently with the protection than without it (a `*` in them, and no allow-protected: a rule
/// that names the repository and the environment exactly reaches it, as a runner's does).
fn protection_matters(
    row: &TrustRow,
    repository: &RepositorySlug,
    environment: &EnvironmentName,
    rules: &[Rule],
) -> bool {
    match &row.environment {
        EnvironmentCondition::Any => true,
        EnvironmentCondition::Absent => false,
        EnvironmentCondition::Exact { environment: e, .. } => {
            e == environment
                && (too_wide_for_protection(row)
                    || rules_depend_on_protection(rules, repository, environment))
        }
    }
}

/// The policies of `repository` for which the protection of `environment` matters.
fn affected_policies(
    data: &AccessData,
    repository: &RepositorySlug,
    environment: &EnvironmentName,
) -> Vec<OidcTrustInfo> {
    let rules = rules_by_identity(data);
    data.trust
        .values()
        .filter(|t| mapping_of(data, t).is_some_and(|m| &m.repository == repository))
        .filter(|t| {
            let own = rules.get(&t.identity_id).map_or(&[][..], Vec::as_slice);
            protection_matters(t, repository, environment, own)
        })
        .map(|t| trust_info(data, t, &HashSet::new()))
        .collect()
}

/// What allowing a revoked job identity again makes live: all its policies and all its rules.
fn reinstatement_of(
    data: &AccessData,
    name: &IdentityName,
) -> Result<JobReinstatement, AccessError> {
    let row = find_identity(data, name)?;
    if row.kind != IdentityKind::Job {
        return Err(OidcError::ReinstateNotJob(name.clone()).into());
    }
    if row.status != IdentityStatus::Revoked {
        return Err(OidcError::NotRevoked(name.clone()).into());
    }
    let own_rules = rules_of(data, row.id);
    let by_repository = protected_by_repository(data);
    // Each repository once, however many policies it has.
    let mut repositories: BTreeSet<RepositorySlug> = BTreeSet::new();
    let policies = data
        .trust
        .values()
        .filter(|t| t.identity_id == row.id)
        .map(|t| {
            let repository = mapping_of(data, t).map(|m| m.repository.clone());
            let mut held_back_by = Vec::new();
            if let Some(repo) = &repository {
                if !repositories.contains(repo) {
                    repositories.insert(repo.clone());
                }
                for environment in by_repository.get(repo.as_str()).into_iter().flatten() {
                    if protection_matters(t, repo, environment, &own_rules) {
                        held_back_by.push(environment.clone());
                    }
                }
            }
            ReinstatedPolicy {
                policy: t.clone(),
                issuer: data.issuers.get(&t.issuer_id).cloned(),
                repository,
                held_back_by,
            }
        })
        .collect();
    let protected = repositories
        .iter()
        .flat_map(|repo| {
            let environments = by_repository.get(repo.as_str()).into_iter().flatten();
            environments.map(|e| (repo.clone(), e.clone()))
        })
        .collect();
    Ok(JobReinstatement {
        identity: row.id,
        name: row.name.clone(),
        expires_at: row.expires_at,
        policies,
        rules: own_rules,
        protected,
    })
}

/// Every rule, by its own text, with how many there are.
fn rules_text(rules: &[Rule]) -> String {
    let each: Vec<String> = rules.iter().map(ToString::to_string).collect();
    format!("{} rule(s) [{}]", rules.len(), each.join(" | "))
}

impl Store {
    // ---- issuers ----

    /// Adds an issuer, switched on. Its name, url, preset, claim map and triggers cannot be
    /// changed later.
    ///
    /// # Errors
    ///
    /// [`OidcError`] (inside [`AccessError::Oidc`]) if a text or the keys are not accepted, the
    /// name or the url is taken, or there are 16 issuers already; the usual refusals while sealed
    /// or after a failed check.
    pub fn add_oidc_issuer_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        spec: &OidcIssuerSpec,
    ) -> Result<IssuerRow, AccessError> {
        let id = IdentityId::generate().map_err(|_| AccessError::Store(StoreError::Random))?;
        self.container_change(actor, |data, now| {
            let row = issuer_row(id, spec, now)?;
            if data.issuers.values().any(|i| i.name == row.name) {
                return Err(OidcError::IssuerExists(row.name).into());
            }
            if let Some(other) = data.issuers.values().find(|i| i.url == row.url) {
                return Err(OidcError::IssuerUrlTaken(other.name.clone()).into());
            }
            if data.issuers.len() >= MAX_OIDC_ISSUERS {
                return Err(OidcError::TooMany {
                    what: "issuers",
                    limit: MAX_OIDC_ISSUERS,
                }
                .into());
            }
            let detail = format!("{}; id {}", describe_issuer(&row), row.id);
            data.issuers.insert(id, row.clone());
            Ok(Ok((row, action::OIDC_ISSUER_ADD, detail)))
        })
    }

    /// Changes what of an issuer may change. Returns whether anything changed.
    ///
    /// # Errors
    ///
    /// [`OidcError::NoSuchIssuer`], or a text, algorithm, limit or key set that is not accepted;
    /// the usual refusals.
    pub fn update_oidc_issuer_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &OidcIssuerName,
        change: &OidcIssuerChange,
    ) -> Result<bool, AccessError> {
        self.container_change(actor, |data, now| {
            let old = find_issuer(data, name)?.clone();
            let mut row = old.clone();
            let mut what: Vec<String> = Vec::new();
            if let Some(enabled) = change.enabled {
                row.enabled = enabled;
            }
            if let Some(audience) = &change.audience {
                text::check_audience(audience).map_err(invalid_issuer("audience"))?;
                row.audience.clone_from(audience);
            }
            if let Some(list) = &change.algorithms {
                row.algorithms = algorithm_bits(list);
            }
            if let Some(v) = change.skew {
                row.skew = to_u32(v)?;
            }
            if let Some(v) = change.max_token_age {
                row.max_token_age = to_u32(v)?;
            }
            if let Some(v) = change.max_lifetime {
                row.max_lifetime = to_u32(v)?;
            }
            if let Some(keys) = &change.keys {
                check_keys(keys)?;
                row.keys = keys.clone();
            }
            // The time limits and the algorithm list have one definition: the rules of the
            // token check.
            IssuerRules::new(
                &row.url,
                &row.audience,
                &algorithms_of(row.algorithms),
                ClaimMap::new("repository").map_err(OidcError::Rules)?,
            )
            .and_then(|r| {
                r.with_time_limits(
                    u64::from(row.skew),
                    u64::from(row.max_token_age),
                    u64::from(row.max_lifetime),
                )
            })
            .map_err(OidcError::Rules)?;
            if row == old {
                return Ok(Err(false));
            }
            if row.enabled != old.enabled {
                what.push(if row.enabled { "enabled" } else { "disabled" }.to_owned());
            }
            if row.audience != old.audience {
                what.push(format!("audience {}", show(&row.audience)));
            }
            if row.algorithms != old.algorithms {
                let names: Vec<&str> = algorithms_of(row.algorithms)
                    .into_iter()
                    .map(Algorithm::name)
                    .collect();
                what.push(format!("algorithms {}", names.join("+")));
            }
            if (row.skew, row.max_token_age, row.max_lifetime)
                != (old.skew, old.max_token_age, old.max_lifetime)
            {
                what.push(format!(
                    "skew {}s, max token age {}s, max lifetime {}s",
                    row.skew, row.max_token_age, row.max_lifetime
                ));
            }
            if row.keys != old.keys {
                what.push(match &row.keys {
                    IssuerKeys::Fetched { allow_private } => format!(
                        "keys fetched{}",
                        if *allow_private {
                            ", private addresses allowed"
                        } else {
                            ""
                        }
                    ),
                    IssuerKeys::Pinned(k) => format!("keys pinned ({})", k.fingerprint()),
                });
            }
            row.updated_at = now;
            data.issuers.insert(row.id, row);
            Ok(Ok((
                true,
                action::OIDC_ISSUER_UPDATE,
                format!("issuer {name}: {}", what.join("; ")),
            )))
        })
    }

    /// Switches an issuer on or off, keeping everything. Returns whether it changed.
    ///
    /// # Errors
    ///
    /// As [`Store::update_oidc_issuer_as`].
    pub fn set_oidc_issuer_enabled_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &OidcIssuerName,
        enabled: bool,
    ) -> Result<bool, AccessError> {
        let change = OidcIssuerChange {
            enabled: Some(enabled),
            ..OidcIssuerChange::default()
        };
        self.update_oidc_issuer_as(actor, name, &change)
    }

    /// Removes an issuer that has no repository mapping.
    ///
    /// # Errors
    ///
    /// [`OidcError::NoSuchIssuer`]; [`OidcError::IssuerInUse`] while it has mappings (switching it
    /// off is the quick stop); the usual refusals.
    pub fn remove_oidc_issuer_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &OidcIssuerName,
    ) -> Result<(), AccessError> {
        self.container_change(actor, |data, _| {
            let issuer = find_issuer(data, name)?;
            let id = issuer.id;
            let repositories = data
                .repositories
                .keys()
                .filter(|(issuer_id, _)| *issuer_id == id)
                .count();
            if repositories > 0 {
                return Err(OidcError::IssuerInUse {
                    issuer: name.clone(),
                    repositories,
                }
                .into());
            }
            data.issuers.remove(&id);
            Ok(Ok((
                (),
                action::OIDC_ISSUER_REMOVE,
                format!("issuer {name} id {id}"),
            )))
        })
    }

    // ---- repository mappings ----

    /// Maps a repository of an issuer's platform to a Seraf repository. Mapping the same id to the
    /// same repository and owner again changes nothing and returns `false`.
    ///
    /// # Errors
    ///
    /// [`OidcError::NoSuchIssuer`]; a text that is not accepted; [`OidcError::OwnerRequired`] or
    /// [`OidcError::OwnerNotMapped`]; [`OidcError::RepositoryMapped`] if the id is mapped to
    /// another repository or owner; [`OidcError::TooMany`] at 2000 mappings; the usual refusals.
    pub fn add_oidc_repository_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        spec: &OidcRepositorySpec,
    ) -> Result<bool, AccessError> {
        self.container_change(actor, |data, now| {
            let issuer = find_issuer(data, &spec.issuer)?;
            check_external_id(&spec.external_id).map_err(invalid_repository("id"))?;
            let owner_id = match (&spec.owner_id, issuer.claims.mapped(Field::Owner)) {
                (Some(owner), true) => {
                    check_owner_id(owner).map_err(invalid_repository("owner id"))?;
                    if owner.is_empty() {
                        return Err(OidcError::OwnerRequired(spec.issuer.clone()).into());
                    }
                    owner.clone()
                }
                (None, true) => return Err(OidcError::OwnerRequired(spec.issuer.clone()).into()),
                (Some(_), false) => {
                    return Err(OidcError::OwnerNotMapped(spec.issuer.clone()).into());
                }
                (None, false) => String::new(),
            };
            let key = (issuer.id, spec.external_id.clone());
            if let Some(existing) = data.repositories.get(&key) {
                if existing.repository == spec.repository && existing.owner_id == owner_id {
                    return Ok(Err(false));
                }
                return Err(OidcError::RepositoryMapped {
                    issuer: spec.issuer.clone(),
                    external_id: spec.external_id.clone(),
                    repository: existing.repository.clone(),
                }
                .into());
            }
            if data.repositories.len() >= MAX_OIDC_REPOSITORIES {
                return Err(OidcError::TooMany {
                    what: "repository mappings",
                    limit: MAX_OIDC_REPOSITORIES,
                }
                .into());
            }
            let detail = format!(
                "issuer {} id {} repository {} owner id {}",
                spec.issuer,
                show(&spec.external_id),
                spec.repository,
                if owner_id.is_empty() {
                    "none".to_owned()
                } else {
                    show(&owner_id)
                }
            );
            data.repositories.insert(
                key,
                RepositoryRow {
                    issuer_id: issuer.id,
                    external_id: spec.external_id.clone(),
                    owner_id,
                    repository: spec.repository.clone(),
                    created_at: now,
                },
            );
            Ok(Ok((true, action::OIDC_MAP_ADD, detail)))
        })
    }

    /// Removes a mapping that no policy uses.
    ///
    /// # Errors
    ///
    /// [`OidcError::NoSuchIssuer`], [`OidcError::NoSuchRepository`];
    /// [`OidcError::RepositoryInUse`] while policies use it; the usual refusals.
    pub fn remove_oidc_repository_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        issuer: &OidcIssuerName,
        external_id: &str,
    ) -> Result<(), AccessError> {
        self.container_change(actor, |data, _| {
            let issuer_id = find_issuer(data, issuer)?.id;
            let key = (issuer_id, external_id.to_owned());
            let Some(mapping) = data.repositories.get(&key) else {
                return Err(OidcError::NoSuchRepository {
                    issuer: issuer.clone(),
                    external_id: external_id.to_owned(),
                }
                .into());
            };
            let policies = data
                .trust
                .values()
                .filter(|t| t.issuer_id == issuer_id && t.external_id == external_id)
                .count();
            if policies > 0 {
                return Err(OidcError::RepositoryInUse {
                    repository: mapping.repository.clone(),
                    policies,
                }
                .into());
            }
            let detail = format!(
                "issuer {issuer} id {} repository {}",
                show(external_id),
                mapping.repository
            );
            data.repositories.remove(&key);
            Ok(Ok(((), action::OIDC_MAP_REMOVE, detail)))
        })
    }

    // ---- trust policies ----

    /// Adds a trust policy: jobs of a mapped repository that meet the conditions act as a job
    /// identity. Returns the policy's id and whether it was added; the same conditions for the
    /// same identity again change nothing.
    ///
    /// # Errors
    ///
    /// [`OidcError`]: no such issuer, repository not mapped, not a job identity, a condition that
    /// is not accepted or needs a claim the issuer does not map, neither ref nor environment,
    /// [`OidcError::ProtectedEnvironment`], [`OidcError::EnvironmentAlias`],
    /// [`OidcError::PolicyConflict`] (naming the other policy), [`OidcError::TooMany`] at 4000
    /// policies; [`AccessError::NoSuchIdentity`]; the usual refusals.
    #[allow(clippy::too_many_lines, reason = "one transaction, read top to bottom")]
    pub fn add_oidc_trust_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        spec: &OidcTrustSpec,
    ) -> Result<(OidcTrustId, bool), AccessError> {
        let id = IdentityId::generate().map_err(|_| AccessError::Store(StoreError::Random))?;
        self.container_change(actor, |data, now| {
            let issuer = find_issuer(data, &spec.issuer)?;
            let Some(mapping) = data
                .repositories
                .get(&(issuer.id, spec.external_id.clone()))
            else {
                return Err(OidcError::RepositoryNotMapped {
                    issuer: spec.issuer.clone(),
                    external_id: spec.external_id.clone(),
                }
                .into());
            };
            let identity = find_identity(data, &spec.identity)?;
            if identity.kind != IdentityKind::Job {
                return Err(OidcError::NotAJobIdentity(spec.identity.clone()).into());
            }
            let c = &spec.conditions;
            check_conditions(c)?;
            if matches!(c.git_ref, RefCondition::NotNamed)
                && !matches!(c.environment, EnvironmentCondition::Exact { .. })
            {
                return Err(OidcError::NoRefOrEnvironment.into());
            }
            let needs = |field: Field| !issuer.claims.mapped(field);
            let unmapped = [
                (
                    matches!(c.git_ref, RefCondition::Exact(_) | RefCondition::Prefix(_)),
                    Field::Ref,
                ),
                (
                    matches!(
                        c.environment,
                        EnvironmentCondition::Absent | EnvironmentCondition::Exact { .. }
                    ),
                    Field::Environment,
                ),
                (c.step.is_some(), Field::Step),
                (!c.extra_triggers.is_empty(), Field::Trigger),
            ]
            .into_iter()
            .find(|(used, field)| *used && needs(*field));
            if let Some((_, field)) = unmapped {
                return Err(OidcError::ClaimNotMapped {
                    issuer: spec.issuer.clone(),
                    field,
                }
                .into());
            }
            let candidate = TrustRow {
                id,
                issuer_id: issuer.id,
                external_id: spec.external_id.clone(),
                identity_id: identity.id,
                git_ref: c.git_ref.clone(),
                environment: c.environment.clone(),
                step: c.step.clone(),
                triggers: c.extra_triggers.clone(),
                created_at: now,
            };
            let same_mapping = |t: &&TrustRow| {
                t.issuer_id == candidate.issuer_id && t.external_id == candidate.external_id
            };
            if let Some(same) = data.trust.values().filter(same_mapping).find(|t| {
                t.identity_id == candidate.identity_id
                    && t.git_ref == candidate.git_ref
                    && t.environment == candidate.environment
                    && t.step == candidate.step
                    && t.triggers == candidate.triggers
            }) {
                return Ok(Err((OidcTrustId::new(same.id), false)));
            }
            if let EnvironmentCondition::Exact { environment, .. } = &candidate.environment {
                let key = (mapping.repository.to_string(), environment.to_string());
                if data.protected.contains_key(&key) && too_wide_for_protection(&candidate) {
                    return Err(OidcError::ProtectedEnvironment {
                        repository: mapping.repository.clone(),
                        environment: environment.clone(),
                    }
                    .into());
                }
            }
            if let EnvironmentCondition::Exact { claim, .. } = &candidate.environment {
                let alias = data.trust.values().filter(same_mapping).find_map(|t| {
                    match (&t.environment, &candidate.environment) {
                        (
                            EnvironmentCondition::Exact {
                                claim: other_claim,
                                environment: other,
                            },
                            EnvironmentCondition::Exact { environment, .. },
                        ) if other_claim == claim && other != environment => Some(other.clone()),
                        _ => None,
                    }
                });
                if let Some(environment) = alias {
                    return Err(OidcError::EnvironmentAlias {
                        claim: claim.clone(),
                        environment,
                    }
                    .into());
                }
            }
            if let Some(other) = data
                .trust
                .values()
                .filter(same_mapping)
                .find(|t| !same_result(&candidate, t) && policies_overlap(&candidate, t))
            {
                return Err(OidcError::PolicyConflict(OidcTrustId::new(other.id)).into());
            }
            if data.trust.len() >= MAX_OIDC_POLICIES {
                return Err(OidcError::TooMany {
                    what: "trust policies",
                    limit: MAX_OIDC_POLICIES,
                }
                .into());
            }
            let detail = format!(
                "policy {id} issuer {} repository id {} ({}) identity {}: {}",
                spec.issuer,
                show(&spec.external_id),
                mapping.repository,
                spec.identity,
                conditions_text(&candidate)
            );
            data.trust.insert(id, candidate);
            Ok(Ok((
                (OidcTrustId::new(id), true),
                action::OIDC_TRUST_ADD,
                detail,
            )))
        })
    }

    /// Removes one trust policy.
    ///
    /// # Errors
    ///
    /// [`OidcError::NoSuchPolicy`]; the usual refusals.
    pub fn remove_oidc_trust_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        id: OidcTrustId,
    ) -> Result<(), AccessError> {
        self.container_change(actor, |data, _| {
            let Some(row) = data.trust.remove(&id.id()) else {
                return Err(OidcError::NoSuchPolicy(id).into());
            };
            let info = trust_info(data, &row, &HashSet::new());
            let detail = format!(
                "policy {id} issuer {} repository id {} identity {}: {}",
                info.issuer
                    .as_ref()
                    .map_or_else(|| row.issuer_id.to_string(), ToString::to_string),
                show(&row.external_id),
                info.identity
                    .as_ref()
                    .map_or_else(|| row.identity_id.to_string(), ToString::to_string),
                conditions_text(&row)
            );
            Ok(Ok(((), action::OIDC_TRUST_REMOVE, detail)))
        })
    }

    // ---- job identities ----

    /// Creates a job identity. It is active at once and has no certificate and no token; `expires_at`
    /// is optional, in the future and within the usual maximum.
    ///
    /// # Errors
    ///
    /// [`OidcError::InvalidExpiry`]; [`AccessError::IdentityExists`]; the usual refusals.
    pub fn create_job_identity_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
        expires_at: Option<i64>,
    ) -> Result<IdentityInfo, AccessError> {
        let id = IdentityId::generate().map_err(|_| AccessError::Store(StoreError::Random))?;
        self.container_change(actor, |data, now| {
            check_expiry(expires_at, now)?;
            if data.identities.values().any(|i| &i.name == name) {
                return Err(AccessError::IdentityExists);
            }
            let row = IdentityRow {
                id,
                kind: IdentityKind::Job,
                name: name.clone(),
                status: IdentityStatus::Active,
                expires_at,
                created_at: now,
                enrolled_at: None,
            };
            let info = to_info(data, &row, None, true);
            data.identities.insert(id, row);
            Ok(Ok((
                info,
                action::IDENTITY_CREATE,
                format!(
                    "identity {name} (job) id {id}; expires {}",
                    expiry_text(expires_at)
                ),
            )))
        })
    }

    /// What allowing a revoked job identity again would make live: all its policies and all its
    /// rules, with the issuer state and the expiry. Writes nothing.
    ///
    /// # Errors
    ///
    /// [`AccessError::NoSuchIdentity`]; [`OidcError::ReinstateNotJob`]; [`OidcError::NotRevoked`];
    /// the usual refusals.
    pub fn plan_job_identity_reinstatement(
        &self,
        name: &IdentityName,
    ) -> Result<JobReinstatement, AccessError> {
        self.with_unsealed_as(|_, _| reinstatement_of(&self.ready()?.data, name))
    }

    /// Allows a revoked job identity again. `reviewed` must be exactly what
    /// [`Store::plan_job_identity_reinstatement`] gives now: a policy, a rule, an issuer state or
    /// the expiry that changed since refuses the call and changes nothing. The entry in the
    /// audit log names the policy ids and every rule.
    ///
    /// # Errors
    ///
    /// As [`Store::plan_job_identity_reinstatement`], and [`OidcError::ReviewChanged`].
    pub fn reinstate_job_identity_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        name: &IdentityName,
        reviewed: &JobReinstatement,
    ) -> Result<(), AccessError> {
        self.container_change(actor, |data, _| {
            let current = reinstatement_of(data, name)?;
            if &current != reviewed {
                return Err(OidcError::ReviewChanged(name.clone()).into());
            }
            if let Some(row) = data.identities.get_mut(&current.identity) {
                row.status = IdentityStatus::Active;
            }
            let ids: Vec<String> = current
                .policies
                .iter()
                .map(|p| p.policy.id.to_string())
                .collect();
            Ok(Ok((
                (),
                action::IDENTITY_REINSTATE,
                format!(
                    "identity {name} id {}; policies [{}]; {}; expires {}",
                    current.identity,
                    ids.join(","),
                    rules_text(&current.rules),
                    expiry_text(current.expires_at)
                ),
            )))
        })
    }

    // ---- environments ----

    /// Protects an environment or lifts its protection. It works even when policies exist for which
    /// it matters; they are returned both ways (see [`EnvironmentProtection::affected`]), so that
    /// the caller can warn, and the audit entry names them.
    ///
    /// # Errors
    ///
    /// The usual refusals.
    pub fn protect_environment_as<'a>(
        &self,
        actor: impl Into<Acting<'a>>,
        repository: &RepositorySlug,
        environment: &EnvironmentName,
        protected: bool,
    ) -> Result<EnvironmentProtection, AccessError> {
        let mut affected = Vec::new();
        let changed = self.container_change(actor, |data, now| {
            affected = affected_policies(data, repository, environment);
            let key = (repository.to_string(), environment.to_string());
            if data.protected.contains_key(&key) == protected {
                return Ok(Err(false));
            }
            if protected {
                data.protected.insert(
                    key.clone(),
                    ProtectedRow {
                        repository: key.0,
                        environment: key.1,
                        created_at: now,
                    },
                );
            } else {
                data.protected.remove(&key);
            }
            let act = if protected {
                action::ENVIRONMENT_PROTECT
            } else {
                action::ENVIRONMENT_UNPROTECT
            };
            let ids: Vec<String> = affected.iter().map(|t| t.id.to_string()).collect();
            let detail = if ids.is_empty() {
                format!("{repository}/{environment}")
            } else if protected {
                format!(
                    "{repository}/{environment}; policies it now holds back: [{}]",
                    ids.join(",")
                )
            } else {
                format!(
                    "{repository}/{environment}; policies it no longer holds back: [{}]",
                    ids.join(",")
                )
            };
            Ok(Ok((true, act, detail)))
        })?;
        Ok(EnvironmentProtection { changed, affected })
    }

    // ---- lists ----

    /// The data to show an operator: the verified copy, or after a failed check the rows as they
    /// are in the database. The second part holds the rows that are not shown to be current: for
    /// the tables of the job-token data, those the proofs do not cover; for the others, those that
    /// failed or differ from the copy verified last.
    fn oidc_review(
        &self,
        mk: &crate::crypto::MasterKey,
        conn: &Connection,
    ) -> Result<(AccessData, HashSet<(Table, String)>), AccessError> {
        match self.ready() {
            Ok(snap) => Ok((snap.data.clone(), HashSet::new())),
            Err(AccessError::AccessIntegrity) => {
                let loaded = load(conn, &AccessKey::derive(mk)?)?;
                let mut unverified = self.review_marks(&loaded);
                unverified.retain(|(table, _)| {
                    !matches!(
                        table,
                        Table::OidcIssuers | Table::OidcRepositories | Table::OidcTrust
                    )
                });
                unverified.extend(
                    self.oidc_assess(&loaded)
                        .rows
                        .iter()
                        .filter(|r| r.state != OidcRowState::Current)
                        .map(|r| (r.table, r.key.to_string())),
                );
                Ok((loaded.data, unverified))
            }
            Err(e) => Err(e),
        }
    }

    /// The issuers, by name. Works after a failed check too; rows that are not proven current
    /// are marked `verified: false`.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] unless unsealed.
    pub fn list_oidc_issuers(&self) -> Result<Vec<OidcIssuerInfo>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let (data, unverified) = self.oidc_review(mk, conn)?;
            let mut out: Vec<OidcIssuerInfo> = data
                .issuers
                .values()
                .map(|row| OidcIssuerInfo {
                    verified: !unverified.contains(&(Table::OidcIssuers, row.key())),
                    issuer: row.clone(),
                })
                .collect();
            out.sort_by(|a, b| a.issuer.name.cmp(&b.issuer.name));
            Ok(out)
        })
    }

    /// The repository mappings, by issuer name, then id, with the name last seen in a token. The
    /// name is read apart from the rows, escaped on every read and never matched.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] unless unsealed.
    pub fn list_oidc_repositories(&self) -> Result<Vec<OidcRepositoryInfo>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let (data, unverified) = self.oidc_review(mk, conn)?;
            let seen = seen_names(conn)?;
            let mut out: Vec<OidcRepositoryInfo> = data
                .repositories
                .values()
                .map(|row| {
                    let (name, at) = seen
                        .get(&(row.issuer_id.to_bytes(), row.external_id.clone()))
                        .cloned()
                        .unwrap_or((None, None));
                    let issuer = data
                        .issuers
                        .get(&row.issuer_id)
                        .filter(|i| !unverified.contains(&(Table::OidcIssuers, i.key())));
                    OidcRepositoryInfo {
                        verified: issuer.is_some()
                            && !unverified.contains(&(Table::OidcRepositories, row.key())),
                        issuer: issuer.map(|i| i.name.clone()),
                        mapping: row.clone(),
                        seen_name: name.map(|n| sanitize_claim(&n)),
                        seen_at: at,
                    }
                })
                .collect();
            out.sort_by(|a, b| {
                (&a.issuer, &a.mapping.external_id).cmp(&(&b.issuer, &b.mapping.external_id))
            });
            Ok(out)
        })
    }

    /// The trust policies, by identity name, then id; only those of `identity` if one is given.
    /// Works after a failed check too.
    ///
    /// # Errors
    ///
    /// [`AccessError::NoSuchIdentity`] for an unknown name; [`AccessError::Sealed`].
    pub fn list_oidc_trust(
        &self,
        identity: Option<&IdentityName>,
    ) -> Result<Vec<OidcTrustInfo>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let (data, unverified) = self.oidc_review(mk, conn)?;
            let only = identity.map(|n| find_identity(&data, n)).transpose()?;
            let mut out: Vec<OidcTrustInfo> = data
                .trust
                .values()
                .filter(|t| only.is_none_or(|i| i.id == t.identity_id))
                .map(|t| trust_info(&data, t, &unverified))
                .collect();
            out.sort_by(|a, b| (&a.identity, a.id).cmp(&(&b.identity, b.id)));
            Ok(out)
        })
    }
}

type SeenKey = ([u8; 16], String);
/// The last-seen name and time of a mapping.
type Seen = (Option<String>, Option<i64>);

/// The last-seen names, read apart from the rows (they are outside the MAC).
fn seen_names(conn: &Connection) -> Result<HashMap<SeenKey, Seen>, StoreError> {
    let mut stmt =
        conn.prepare("SELECT issuer_id, external_id, seen_name, seen_at FROM oidc_repositories")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2).unwrap_or(None),
            r.get::<_, Option<i64>>(3).unwrap_or(None),
        ))
    })?;
    let mut map = HashMap::new();
    for row in rows.flatten() {
        let (issuer, external, name, at) = row;
        if let Ok(issuer) = <[u8; 16]>::try_from(issuer.as_slice()) {
            map.insert((issuer, external), (name, at));
        }
    }
    Ok(map)
}
