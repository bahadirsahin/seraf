//! Tests of a job token at the store (ADR 0027): finding the issuer, signing in, the check at
//! every read, what the caller is told and what is written. Every token is signed for real, the
//! rows are written by the real operations, and the MACs are the real ones.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::needless_pass_by_value,
    clippy::assert_is_empty,
    clippy::semicolon_if_nothing_returned,
    clippy::ignored_unit_patterns
)]

use std::collections::BTreeSet;
use std::net::SocketAddr;

use seraf_auth::audit::Actor;
use seraf_core::{
    Context, EnvironmentName, IdentityKind, IdentityName, OidcIssuerName, OidcPresetName,
    RepositorySlug, SecretValue, VariableName,
};
use seraf_oidc::{Algorithm, ClaimMap, Field, IssuerRules, Presence, VerifiedToken};

use super::token_testing::{Alg, Claims, GITHUB, jwks, sign, verify_with};
use super::{
    EnvironmentCondition, IssuerKeys, OidcIssuerChange, OidcIssuerSpec, OidcRepositorySpec,
    OidcTrustId, OidcTrustSpec, PinnedKeys, RefCondition, TrustConditions,
};
use crate::access::{
    AccessError, DenyReason, IdentityStatus, JobTokenRefusal, Pattern, Principal, Rule,
};
use crate::keystore::now;
use crate::store::Store;
use crate::variables::Target;

pub(super) fn peer() -> SocketAddr {
    "127.0.0.1:4000".parse().unwrap()
}

pub(super) fn c() -> Actor {
    Actor::Container
}

pub(super) fn ident(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

pub(super) fn slug(s: &str) -> RepositorySlug {
    RepositorySlug::new(s).unwrap()
}

pub(super) fn envname(s: &str) -> EnvironmentName {
    EnvironmentName::new(s).unwrap()
}

pub(super) fn var(s: &str) -> VariableName {
    VariableName::new(s).unwrap()
}

pub(super) fn val(s: &str) -> SecretValue {
    SecretValue::new(s.to_owned()).unwrap()
}

pub(super) fn context(environment: Option<&str>) -> Context {
    Context {
        repository: slug("web"),
        environment: environment.map(envname),
    }
}

pub(super) fn repo_rule(repository: &str) -> Rule {
    Rule::Repository(Pattern::Exact(slug(repository)))
}

pub(super) fn env_rule(environment: &str, allow_protected: bool) -> Rule {
    Rule::Environment {
        repository: Pattern::Exact(slug("web")),
        environment: Pattern::Exact(envname(environment)),
        allow_protected,
    }
}

pub(super) fn exact_ref(git_ref: &str) -> TrustConditions {
    TrustConditions {
        git_ref: RefCondition::Exact(git_ref.to_owned()),
        environment: EnvironmentCondition::Any,
        step: None,
        extra_triggers: BTreeSet::new(),
    }
}

pub(super) fn rules(url: &str, audience: &str) -> IssuerRules {
    let map = ClaimMap::new("repository_id")
        .unwrap()
        .with(Field::Owner, "repository_owner_id", Presence::Required)
        .unwrap()
        .with(Field::Ref, "ref", Presence::Required)
        .unwrap()
        .with(Field::Environment, "environment", Presence::Optional)
        .unwrap()
        .with(Field::Pipeline, "run_id", Presence::Required)
        .unwrap()
        .with(Field::Step, "job_workflow_ref", Presence::Optional)
        .unwrap()
        .with(Field::Trigger, "event_name", Presence::Required)
        .unwrap()
        .with(Field::DisplayName, "repository", Presence::Optional)
        .unwrap();
    IssuerRules::new(url, audience, &[Algorithm::Rs256, Algorithm::Es256], map).unwrap()
}

/// A store with the issuer `github` (ES256 and RS256, the test keys pinned), the repository
/// 74 of owner 65 mapped to `web`, the job identity `web-deploy` with a rule for `web`, a policy
/// for pushes to `refs/heads/main`, and a secured variable `DEPLOY` of `web`.
pub(super) struct Tw {
    pub(super) store: Store,
    pub(super) policy: OidcTrustId,
}

pub(super) fn tw() -> Tw {
    tw_in(Store::open_in_memory().unwrap())
}

/// [`tw`] in a store that was just opened (and is not initialized yet).
pub(super) fn tw_in(store: Store) -> Tw {
    store
        .initialize(
            &crate::passphrase::Passphrase::from_bytes(b"correct horse battery staple").unwrap(),
            &crate::recovery::RecoveryKey::generate().unwrap(),
            crate::kdf::KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store
        .add_oidc_issuer_as(
            &c(),
            &OidcIssuerSpec {
                name: OidcIssuerName::new("github").unwrap(),
                preset: Some(OidcPresetName::new("github-actions").unwrap()),
                rules: rules(GITHUB, "https://seraf.example"),
                keys: IssuerKeys::Pinned(PinnedKeys::new(&jwks(true))),
                triggers: super::testing::triggers(&["push", "workflow_dispatch"]),
            },
        )
        .unwrap();
    store
        .add_oidc_repository_as(
            &c(),
            &OidcRepositorySpec {
                issuer: OidcIssuerName::new("github").unwrap(),
                external_id: "74".to_owned(),
                owner_id: Some("65".to_owned()),
                repository: slug("web"),
            },
        )
        .unwrap();
    store
        .create_job_identity_as(&c(), &ident("web-deploy"), None)
        .unwrap();
    store
        .add_rule_as(&c(), &ident("web-deploy"), &repo_rule("web"))
        .unwrap();
    let policy = add_policy(&store, "web-deploy", exact_ref("refs/heads/main"));
    let web = store.ensure_repository(&slug("web")).unwrap();
    store
        .set_variable(
            &Target::Repository(web),
            &var("DEPLOY"),
            &val("the-secret"),
            true,
        )
        .unwrap();
    Tw { store, policy }
}

pub(super) fn add_policy(
    store: &Store,
    identity: &str,
    conditions: TrustConditions,
) -> OidcTrustId {
    store
        .add_oidc_trust_as(
            &c(),
            &OidcTrustSpec {
                issuer: OidcIssuerName::new("github").unwrap(),
                external_id: "74".to_owned(),
                identity: ident(identity),
                conditions,
            },
        )
        .unwrap()
        .0
}

/// Verifies `claims` as a token issued at `at`, as the server will at that time.
pub(super) fn verify_at(
    store: &Store,
    claims: &Claims,
    at: i64,
) -> (super::TokenIssuer, VerifiedToken) {
    let issuer = store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let signed = sign(Alg::Es256, &claims.clone().issued_at(at));
    let token =
        super::token_testing::verify_str_at(&issuer, &signed, u64::try_from(at).unwrap()).unwrap();
    (issuer, token)
}

/// Verifies `claims` against the stored issuer, as the server will.
pub(super) fn verify(
    store: &Store,
    alg: Alg,
    claims: &Claims,
) -> (super::TokenIssuer, VerifiedToken) {
    let issuer = store.oidc_issuer_for(GITHUB).unwrap().unwrap();
    let token = verify_with(&issuer, alg, claims).unwrap();
    (issuer, token)
}

pub(super) fn sign_in_with(
    store: &Store,
    alg: Alg,
    claims: &Claims,
) -> Result<Principal, AccessError> {
    let (issuer, token) = verify(store, alg, claims);
    store.authenticate_token(&issuer, &token, now(), peer())
}

pub(super) fn sign_in(store: &Store, claims: &Claims) -> Result<Principal, AccessError> {
    sign_in_with(store, Alg::Es256, claims)
}

pub(super) fn read(
    store: &Store,
    p: &Principal,
    environment: Option<&str>,
) -> Result<Option<String>, AccessError> {
    store
        .read_variable(p, &context(environment), &var("DEPLOY"), None, peer())
        .map(|v| v.map(|v| v.value.expose_secret().to_owned()))
}

pub(super) fn audits(store: &Store, action: &str) -> Vec<crate::AuditEvent> {
    store
        .audit_events(10_000)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == action)
        .collect()
}

pub(super) fn audit_total(store: &Store) -> usize {
    store.audit_events(10_000).unwrap().len()
}

pub(super) fn generation(store: &Store) -> u64 {
    store.ready().unwrap().generation
}

pub(super) fn refused(r: Result<impl std::fmt::Debug, AccessError>) -> JobTokenRefusal {
    match r {
        Err(AccessError::TokenRefused(refusal)) => refusal,
        other => panic!("not a refused token: {other:?}"),
    }
}

pub(super) fn production() -> Claims {
    Claims::github().text("environment", "production")
}

// ---- the end: a real token reads a real variable ----

#[test]
fn a_real_rs256_token_reads_a_secured_variable_through_the_real_tables() {
    let w = tw();
    let claims = Claims::github();
    let p = sign_in_with(&w.store, Alg::Rs256, &claims).unwrap();
    assert_eq!(p.kind, IdentityKind::Job);
    assert_eq!(p.name.as_str(), "web-deploy");
    assert_eq!(p.serial(), None);
    assert!(!p.is_in_grace());
    assert_eq!(p.token_context(), Some(&context(None)));
    assert_eq!(
        read(&w.store, &p, None).unwrap().as_deref(),
        Some("the-secret")
    );
    // The entry of the secured read names who read, by the token's claims, and never the token.
    let reads = audits(&w.store, "variable.read");
    assert_eq!(reads.len(), 1);
    let text = &reads[0].detail;
    for part in [
        "issuer github",
        "repo:octo/web:ref:refs/heads/main",
        "jti-1",
        "run \"9001\"",
        "token ",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    let token = sign(Alg::Rs256, &claims);
    assert!(!text.contains(&token));
    for piece in token.split('.') {
        assert!(!text.contains(piece));
    }
    // The fingerprint is the token's own, so that a log line can be matched with a job's log.
    let (_, verified) = verify(&w.store, Alg::Rs256, &claims);
    assert!(text.contains(verified.fingerprint()), "{text}");
    // It is the only credential: status shows the identity and no certificate.
    let status = w.store.principal_status(&p).unwrap();
    assert_eq!(status.name.as_str(), "web-deploy");
    assert_eq!(status.status, IdentityStatus::Active);
    assert!(status.certificate.is_none());
}

#[test]
fn a_protected_environment_is_read_with_an_exact_policy_and_refused_with_a_wide_one() {
    let w = tw();
    w.store
        .add_rule_as(&c(), &ident("web-deploy"), &env_rule("production", true))
        .unwrap();
    w.store
        .set_environment_protected_as(&c(), &slug("web"), &envname("production"), true)
        .unwrap();
    let web = w.store.ensure_repository(&slug("web")).unwrap();
    let prod = w
        .store
        .ensure_environment(&web, &envname("production"))
        .unwrap();
    w.store
        .set_variable(
            &Target::Environment(prod),
            &var("DEPLOY"),
            &val("prod-secret"),
            true,
        )
        .unwrap();
    // A policy with any environment cannot reach it; the token is refused as the others are.
    let claims = production();
    let before = audit_total(&w.store);
    let _ = refused(sign_in(&w.store, &claims));
    assert_eq!(audits(&w.store, "oidc.denied").len(), 1);
    assert!(audit_total(&w.store) > before);
    assert!(
        audits(&w.store, "oidc.denied")[0]
            .detail
            .contains("protected")
    );
    // An exact environment and an exact branch can.
    let exact = TrustConditions {
        git_ref: RefCondition::Exact("refs/heads/main".to_owned()),
        environment: super::testing::exact_env("production", "production"),
        step: None,
        extra_triggers: BTreeSet::new(),
    };
    w.store.remove_oidc_trust_as(&c(), w.policy).unwrap();
    add_policy(&w.store, "web-deploy", exact);
    let p = sign_in(&w.store, &claims).unwrap();
    assert_eq!(p.token_context(), Some(&context(Some("production"))));
    assert_eq!(
        read(&w.store, &p, Some("production")).unwrap().as_deref(),
        Some("prod-secret")
    );
    // A pull request ref cannot be added for it.
    let pr = TrustConditions {
        git_ref: RefCondition::Exact("refs/pull/1/merge".to_owned()),
        environment: super::testing::exact_env("production", "production"),
        step: None,
        extra_triggers: BTreeSet::new(),
    };
    let err = w
        .store
        .add_oidc_trust_as(
            &c(),
            &OidcTrustSpec {
                issuer: OidcIssuerName::new("github").unwrap(),
                external_id: "74".to_owned(),
                identity: ident("web-deploy"),
                conditions: pr,
            },
        )
        .unwrap_err();
    assert!(matches!(
        err,
        AccessError::Oidc(crate::OidcError::ProtectedEnvironment { .. })
    ));
}

// ---- finding the issuer ----

#[test]
fn the_issuer_is_found_by_its_exact_url_and_only_when_usable() {
    let w = tw();
    assert!(w.store.oidc_issuer_for(GITHUB).unwrap().is_some());
    for other in [
        "",
        "https://token.actions.githubusercontent.com/",
        "https://TOKEN.actions.githubusercontent.com",
        "http://token.actions.githubusercontent.com",
        "https://token.actions.githubusercontent.com ",
        "https://other.example",
    ] {
        assert!(
            w.store.oidc_issuer_for(other).unwrap().is_none(),
            "{other:?}"
        );
    }
    // Switched off.
    w.store
        .set_oidc_issuer_enabled_as(&c(), &OidcIssuerName::new("github").unwrap(), false)
        .unwrap();
    assert!(w.store.oidc_issuer_for(GITHUB).unwrap().is_none());
    w.store
        .set_oidc_issuer_enabled_as(&c(), &OidcIssuerName::new("github").unwrap(), true)
        .unwrap();
    assert!(w.store.oidc_issuer_for(GITHUB).unwrap().is_some());
    // A preset that this version does not know.
    w.store.plant(|d| {
        for row in d.issuers.values_mut() {
            row.preset = Some(OidcPresetName::new("bitbucket-pipelines").unwrap());
        }
    });
    assert!(w.store.oidc_issuer_for(GITHUB).unwrap().is_none());
    w.store.plant(|d| {
        for row in d.issuers.values_mut() {
            row.preset = None;
        }
    });
    assert!(w.store.oidc_issuer_for(GITHUB).unwrap().is_some());
}

#[test]
fn a_row_that_does_not_build_is_an_error_and_lets_no_token_in() {
    let w = tw();
    // The schema refuses such a row, so its checks are switched off for the planting only: the
    // question is what the server does with a row that a bug or an old version left behind.
    w.store.with_conn_raw(|c| {
        c.execute_batch("PRAGMA ignore_check_constraints = ON")
            .unwrap()
    });
    w.store.plant(|d| {
        for row in d.issuers.values_mut() {
            row.skew = 301;
        }
    });
    w.store.with_conn_raw(|c| {
        c.execute_batch("PRAGMA ignore_check_constraints = OFF")
            .unwrap()
    });
    assert!(matches!(
        w.store.oidc_issuer_for(GITHUB),
        Err(AccessError::Oidc(crate::OidcError::Rules(
            seraf_oidc::RulesError::SkewTooLarge
        )))
    ));
}

#[test]
fn a_sealed_store_and_a_failed_check_refuse_before_any_lookup() {
    let w = tw();
    let (issuer, token) = verify(&w.store, Alg::Es256, &Claims::github());
    let p = w
        .store
        .authenticate_token(&issuer, &token, now(), peer())
        .unwrap();
    // The check fails: a change behind the store's back.
    w.store.with_conn_raw(|c| {
        c.execute_batch("UPDATE access_integrity SET generation = generation + 5")
            .unwrap()
    });
    let probe = ident("probe");
    assert!(matches!(
        w.store.create_identity(&probe, IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(
        w.store.oidc_issuer_for(GITHUB),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(
        w.store.authenticate_token(&issuer, &token, now(), peer()),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(
        read(&w.store, &p, None),
        Err(AccessError::AccessIntegrity)
    ));
    assert!(matches!(
        w.store.principal_status(&p),
        Err(AccessError::AccessIntegrity)
    ));
    // Sealed.
    let w = tw();
    let (issuer, token) = verify(&w.store, Alg::Es256, &Claims::github());
    let p = w
        .store
        .authenticate_token(&issuer, &token, now(), peer())
        .unwrap();
    w.store.seal();
    assert!(matches!(
        w.store.oidc_issuer_for(GITHUB),
        Err(AccessError::Sealed)
    ));
    assert!(matches!(
        w.store.authenticate_token(&issuer, &token, now(), peer()),
        Err(AccessError::Sealed)
    ));
    assert!(matches!(read(&w.store, &p, None), Err(AccessError::Sealed)));
    assert!(matches!(
        w.store.principal_status(&p),
        Err(AccessError::Sealed)
    ));
}

#[test]
fn a_token_is_refused_if_the_issuers_row_is_not_the_one_it_was_verified_against() {
    let w = tw();
    let (issuer, token) = verify(&w.store, Alg::Es256, &Claims::github());
    w.store
        .update_oidc_issuer_as(
            &c(),
            &OidcIssuerName::new("github").unwrap(),
            &OidcIssuerChange {
                skew: Some(30),
                ..OidcIssuerChange::default()
            },
        )
        .unwrap();
    assert_eq!(
        refused(w.store.authenticate_token(&issuer, &token, now(), peer())),
        JobTokenRefusal::IssuerChanged
    );
    // Looked up again, it works.
    let (issuer, token) = verify(&w.store, Alg::Es256, &Claims::github());
    w.store
        .authenticate_token(&issuer, &token, now(), peer())
        .unwrap();
}

// ---- the context ----

#[test]
fn the_claims_fix_the_context_and_another_one_is_denied_and_audited() {
    let w = tw();
    w.store
        .add_rule_as(&c(), &ident("web-deploy"), &env_rule("staging", false))
        .unwrap();
    let p = sign_in(&w.store, &Claims::github()).unwrap();
    for ctx in [context(Some("staging")), context(Some("production"))] {
        let err = w
            .store
            .read_variable(&p, &ctx, &var("DEPLOY"), None, peer())
            .unwrap_err();
        assert!(matches!(
            err,
            AccessError::ContextDenied(DenyReason::NotTheTokensContext)
        ));
    }
    let other = Context {
        repository: slug("api"),
        environment: None,
    };
    assert!(matches!(
        w.store.read_variable_names(&p, &other, peer()),
        Err(AccessError::ContextDenied(DenyReason::NotTheTokensContext))
    ));
    let denied = audits(&w.store, "access.denied");
    assert!(!denied.is_empty());
    assert!(
        denied[0]
            .detail
            .contains("a job token reads only the context its claims name")
    );
    assert!(denied[0].detail.contains("jti-1"));
    assert!(denied[0].detail.contains("issuer github"));
    // The right context still works.
    assert!(read(&w.store, &p, None).unwrap().is_some());
    assert_eq!(
        DenyReason::NotTheTokensContext.key(),
        "not-the-tokens-context"
    );
}

#[test]
fn the_status_of_a_token_shows_only_the_rules_of_its_context_and_no_certificate() {
    let w = tw();
    w.store
        .add_rule_as(&c(), &ident("web-deploy"), &repo_rule("api"))
        .unwrap();
    w.store
        .add_rule_as(&c(), &ident("web-deploy"), &env_rule("staging", false))
        .unwrap();
    w.store
        .add_rule_as(&c(), &ident("web-deploy"), &Rule::Global)
        .unwrap();
    let p = sign_in(&w.store, &Claims::github()).unwrap();
    let status = w.store.principal_status(&p).unwrap();
    assert!(status.certificate.is_none());
    // Nothing about `api`.
    let shown = format!("{:?}", status.rules);
    assert!(!shown.contains("api"), "{shown}");
    assert!(status.rules.contains(&repo_rule("web")));
    assert!(!status.rules.contains(&repo_rule("api")));
}

// ---- every read decides again ----

/// Signs in, runs `change`, and checks that the read and the status both refuse.
fn after(change: impl FnOnce(&Tw), claims: Claims) {
    let w = tw();
    w.store
        .add_rule_as(&c(), &ident("web-deploy"), &env_rule("production", true))
        .unwrap();
    let p = sign_in(&w.store, &claims).unwrap();
    let ctx = p.token_context().unwrap().clone();
    assert!(w.store.read_variable_names(&p, &ctx, peer()).is_ok());
    change(&w);
    for result in [
        w.store.read_variable_names(&p, &ctx, peer()).map(|_| ()),
        w.store.principal_status(&p).map(|_| ()),
    ] {
        match result {
            Err(AccessError::TokenRefused(_)) => {}
            other => panic!("not refused: {other:?}"),
        }
    }
}

#[test]
fn a_policy_that_is_removed_stops_the_token_at_its_next_read() {
    after(
        |w| w.store.remove_oidc_trust_as(&c(), w.policy).unwrap(),
        Claims::github(),
    );
}

#[test]
fn a_policy_replaced_by_another_with_the_same_result_stops_the_token_too() {
    // The new policy would let the same job in, but the token was signed in under the old one:
    // it signs in again. This is deliberate and documented: a read never trusts a policy that
    // the operator replaced.
    after(
        |w| {
            // Another policy row (the add refuses a second one that overlaps) that gives the
            // same identity in the same context.
            let old = w.policy.id();
            w.store.plant(|d| {
                let mut copy = d.trust.get(&old).unwrap().clone();
                copy.id = super::testing::id(0x98);
                d.trust.insert(copy.id, copy);
            });
            w.store.remove_oidc_trust_as(&c(), w.policy).unwrap();
        },
        Claims::github(),
    );
}

#[test]
fn a_mapping_that_changed_stops_the_token() {
    after(
        |w| {
            w.store.plant(|d| {
                for row in d.repositories.values_mut() {
                    row.owner_id = "66".to_owned();
                }
            });
        },
        Claims::github(),
    );
    after(
        |w| {
            w.store.plant(|d| {
                d.trust.clear();
                d.repositories.clear();
            });
        },
        Claims::github(),
    );
    // The mapping now leads to another repository: the context is not the one of sign-in.
    after(
        |w| {
            w.store.ensure_repository(&slug("api")).unwrap();
            w.store.plant(|d| {
                for row in d.repositories.values_mut() {
                    row.repository = slug("api");
                }
            });
        },
        Claims::github(),
    );
}

#[test]
fn an_issuer_that_was_switched_off_or_changed_stops_the_token() {
    after(
        |w| {
            w.store
                .set_oidc_issuer_enabled_as(&c(), &OidcIssuerName::new("github").unwrap(), false)
                .unwrap();
        },
        Claims::github(),
    );
    after(
        |w| {
            w.store
                .update_oidc_issuer_as(
                    &c(),
                    &OidcIssuerName::new("github").unwrap(),
                    &OidcIssuerChange {
                        audience: Some("https://other.example".to_owned()),
                        ..OidcIssuerChange::default()
                    },
                )
                .unwrap();
        },
        Claims::github(),
    );
    after(
        |w| {
            w.store
                .remove_oidc_issuer_as(&c(), &OidcIssuerName::new("github").unwrap())
                .ok();
            // Removal may need its policies and mappings gone first; plant it away.
            w.store.plant(|d| {
                d.trust.clear();
                d.repositories.clear();
                d.issuers.clear();
            });
        },
        Claims::github(),
    );
}

#[test]
fn an_environment_that_became_protected_stops_a_token_that_a_wide_policy_let_in() {
    after(
        |w| {
            w.store
                .set_environment_protected_as(&c(), &slug("web"), &envname("production"), true)
                .unwrap();
        },
        production(),
    );
}

#[test]
fn an_identity_that_was_revoked_expired_or_replaced_stops_the_token() {
    after(
        |w| {
            w.store
                .revoke_identity_as(&c(), &ident("web-deploy"))
                .unwrap()
        },
        Claims::github(),
    );
    after(
        |w| {
            w.store.plant(|d| {
                for row in d.identities.values_mut() {
                    row.expires_at = Some(1);
                }
            });
        },
        Claims::github(),
    );
    // Deleted and made again under the same name: another id, so another identity.
    after(
        |w| {
            w.store.plant(|d| {
                d.trust.clear();
            });
            w.store
                .delete_identity_as(&c(), &ident("web-deploy"))
                .unwrap();
            w.store
                .create_job_identity_as(&c(), &ident("web-deploy"), None)
                .unwrap();
        },
        Claims::github(),
    );
}

#[test]
fn a_rule_that_was_removed_denies_the_context_at_the_next_read() {
    let w = tw();
    let p = sign_in(&w.store, &Claims::github()).unwrap();
    assert!(read(&w.store, &p, None).is_ok());
    w.store
        .remove_rule_as(&c(), &ident("web-deploy"), &repo_rule("web"))
        .unwrap();
    assert!(matches!(
        read(&w.store, &p, None),
        Err(AccessError::ContextDenied(_))
    ));
}

// ---- a token only reads ----

#[test]
fn a_token_may_only_read() {
    let w = tw();
    let p = sign_in(&w.store, &Claims::github()).unwrap();
    let (before, audited) = (generation(&w.store), audit_total(&w.store));
    let new = crate::access::NewCertificate {
        serial: [7; 16],
        ca_id: 1,
        issued_at: 1,
        not_after: 2,
    };
    assert_eq!(
        refused(w.store.renewal_cap(&p, now())),
        JobTokenRefusal::ReadOnly
    );
    assert_eq!(
        refused(w.store.record_renewal(&p, &new, now(), peer())),
        JobTokenRefusal::ReadOnly
    );
    assert_eq!(
        refused(w.store.unenroll(&p, now(), peer())),
        JobTokenRefusal::ReadOnly
    );
    // Nothing changed but one `oidc.denied` entry, for the first call: the others are left out
    // by the throttle (same issuer, same reason) and counted.
    assert_eq!(generation(&w.store), before);
    assert_eq!(audit_total(&w.store), audited + 1);
    let denied = audits(&w.store, "oidc.denied");
    assert_eq!(denied.len(), 1);
    assert!(
        denied[0]
            .detail
            .starts_with("a job token may only read variables and its own status; issuer github;"),
        "{}",
        denied[0].detail
    );
    w.store.flush_withheld_final();
    let denied = audits(&w.store, "oidc.denied");
    assert_eq!(denied.len(), 2);
    assert!(
        denied[0]
            .detail
            .ends_with("; 2 more refusals left out since the entry before; reason oidc-read-only"),
        "{}",
        denied[0].detail
    );
    // The identity is still active and the token still reads.
    assert!(read(&w.store, &p, None).is_ok());
    assert!(w.store.principal_status(&p).is_ok());
    assert!(
        w.store
            .read_variables(&p, &context(None), true, &[], peer())
            .is_ok()
    );
    assert!(
        w.store
            .read_variable_names(&p, &context(None), peer())
            .is_ok()
    );
    let go_on = std::ops::ControlFlow::Continue(());
    assert!(
        w.store
            .read_variables_each(&p, &context(None), true, &[], peer(), |_| go_on)
            .is_ok()
    );
    assert!(
        w.store
            .read_variable_names_each(&p, &context(None), peer(), |_, _| go_on)
            .is_ok()
    );
}

#[test]
fn every_function_that_takes_a_principal_is_known_to_this_test() {
    // A new function that takes a principal must be added to `a_token_may_only_read` or
    // `a_token_reads_everywhere_it_may`, or to the known private helpers, by whoever adds it.
    let ops = include_str!("../ops.rs");
    let count = ops
        .lines()
        .filter(|l| l.contains("principal: &Principal"))
        .count();
    // authorize, note_reuse, note_denied, audit_secured (private), and the twelve public ones.
    assert_eq!(
        count, 16,
        "a function that takes a principal was added or removed"
    );
}

// ---- what the caller is told ----

#[test]
fn the_refusal_text_is_the_same_for_every_reason() {
    let w = tw();
    let other_owner = Claims::github().text("repository_owner_id", "66");
    let unmapped = Claims::github().text("repository_id", "75");
    let no_policy = Claims::github().text("ref", "refs/heads/other");
    let protected_wide = production();
    w.store
        .add_rule_as(&c(), &ident("web-deploy"), &env_rule("production", true))
        .unwrap();
    w.store
        .set_environment_protected_as(&c(), &slug("web"), &envname("production"), true)
        .unwrap();
    let mut texts = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for claims in [other_owner, unmapped, no_policy, protected_wide] {
        let err = sign_in(&w.store, &claims).unwrap_err();
        assert_eq!(format!("{err:?}"), "TokenRefused");
        let AccessError::TokenRefused(r) = &err else {
            panic!("{err:?}")
        };
        keys.insert(r.key());
        texts.insert(err.to_string());
    }
    assert_eq!(keys.len(), 4);
    assert_eq!(texts.len(), 1, "{texts:?}");
    let text = texts.into_iter().next().unwrap();
    for hidden in ["web", "production", "65", "74", "github", "refs/"] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    assert_eq!(
        text,
        "no policy lets this job in: run `seraf claims` in the job and give its output to an operator, who can add one with `serafd oidc trust add`"
    );
    // A refusal that comes at a read, after sign-in, says the same.
    let p = sign_in(&w.store, &Claims::github()).unwrap();
    w.store.remove_oidc_trust_as(&c(), w.policy).unwrap();
    let err = w.store.principal_status(&p).unwrap_err();
    assert_eq!(err.to_string(), text);
    assert_eq!(format!("{err:?}"), "TokenRefused");
    // Two identities in an ambiguity and a revoked identity say the same.
    let w = tw();
    w.store
        .create_job_identity_as(&c(), &ident("other-job"), None)
        .unwrap();
    // The add refuses a second policy for the same jobs, so the row is planted.
    w.store.plant(|d| {
        let mut second = d.trust.get(&w.policy.id()).unwrap().clone();
        second.id = super::testing::id(0x99);
        second.identity_id = d
            .identities
            .values()
            .find(|i| i.name.as_str() == "other-job")
            .unwrap()
            .id;
        d.trust.insert(second.id, second);
    });
    let ambiguous = sign_in(&w.store, &Claims::github()).unwrap_err();
    assert_eq!(ambiguous.to_string(), text);
    let w = tw();
    w.store
        .revoke_identity_as(&c(), &ident("web-deploy"))
        .unwrap();
    assert_eq!(
        sign_in(&w.store, &Claims::github())
            .unwrap_err()
            .to_string(),
        text
    );
}

// ---- what is written ----

#[test]
fn what_a_token_says_about_itself_is_escaped_and_cut_in_every_entry() {
    let w = tw();
    let evil_sub = "x\"; peer 6.6.6.6\n\u{202e}admin";
    let evil_jti = "j\"\r\nissuer fake";
    let long = "y".repeat(900);
    let claims = Claims::github()
        .text("sub", evil_sub)
        .text("jti", evil_jti)
        .text("run_id", &long);
    let p = sign_in(&w.store, &claims).unwrap();
    read(&w.store, &p, None).unwrap();
    let _ = w
        .store
        .read_variable(&p, &context(Some("x")), &var("DEPLOY"), None, peer());
    let refused_claims = claims.clone().text("ref", "refs/heads/other");
    let _ = sign_in(&w.store, &refused_claims);
    let mut details: Vec<String> = Vec::new();
    for action in ["variable.read", "access.denied", "oidc.denied"] {
        let found = audits(&w.store, action);
        assert!(!found.is_empty(), "{action}");
        details.extend(found.into_iter().map(|e| e.detail));
    }
    for d in details {
        assert!(
            !d.contains('\n') && !d.contains('\r') && !d.contains('\u{202e}'),
            "{d}"
        );
        assert!(!d.contains("x\""), "{d}");
        assert!(d.contains("x\\u{22}"), "{d}");
        assert!(!d.contains(&long), "{d}");
        assert!(d.contains(seraf_oidc::CUT_MARK), "{d}");
    }
}

#[test]
fn refusals_are_audited_once_a_minute_per_issuer_and_reason_with_a_bounded_map() {
    let w = tw();
    let first = Claims::github().text("ref", "refs/heads/other");
    let (issuer, token) = verify(&w.store, Alg::Es256, &first);
    let t0 = now();
    for i in 0..5 {
        let r = w.store.authenticate_token(&issuer, &token, t0 + i, peer());
        assert_eq!(refused(r).key(), "oidc-no-policy");
    }
    assert_eq!(audits(&w.store, "oidc.denied").len(), 1);
    // Another reason is another entry.
    let unmapped = Claims::github().text("repository_id", "75");
    let (issuer2, token2) = verify(&w.store, Alg::Es256, &unmapped);
    let _ = w
        .store
        .authenticate_token(&issuer2, &token2, t0 + 5, peer());
    assert_eq!(audits(&w.store, "oidc.denied").len(), 2);
    // After a minute, the same reason is written again.
    let _ = w.store.authenticate_token(&issuer, &token, t0 + 61, peer());
    assert_eq!(audits(&w.store, "oidc.denied").len(), 3);
    // The entry says the exact reason and what to do.
    let entry = &audits(&w.store, "oidc.denied")[0];
    assert!(entry.detail.contains("peer 127.0.0.1:4000"));
    assert_eq!(entry.actor, "anonymous");
    // An attacker who varies the claims makes no new key.
    for i in 0..300 {
        let (issuer, token) = verify(
            &w.store,
            Alg::Es256,
            &Claims::github().text("repository_id", &format!("9{i}")),
        );
        let _ = w.store.authenticate_token(&issuer, &token, t0 + 62, peer());
    }
    assert_eq!(audits(&w.store, "oidc.denied").len(), 3);
    assert!(w.store.oidc_throttle.lock().unwrap().len() <= 8);
    // No counter refuses a good token, however many were refused.
    assert!(sign_in(&w.store, &Claims::github()).is_ok());
}

#[test]
fn a_good_token_updates_the_last_seen_time_of_its_identity() {
    let w = tw();
    let last = |w: &Tw| -> Option<i64> {
        w.store.with_conn_raw(|c| {
            c.query_row(
                "SELECT last_seen_at FROM identities WHERE name = 'web-deploy'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        })
    };
    assert_eq!(last(&w), None);
    sign_in(&w.store, &Claims::github()).unwrap();
    let seen = last(&w).unwrap();
    assert!(seen >= now() - 5);
    // A refused token writes none.
    let w = tw();
    let _ = sign_in(&w.store, &Claims::github().text("ref", "refs/heads/other"));
    assert_eq!(last(&w), None);
}

pub(super) fn seen(w: &Tw) -> (Option<String>, Option<i64>) {
    w.store.with_conn_raw(|c| {
        c.query_row(
            "SELECT seen_name, seen_at FROM oidc_repositories WHERE external_id = '74'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    })
}

#[test]
fn the_seen_name_is_written_when_it_changes_or_hourly_and_a_rename_is_audited() {
    let w = tw();
    assert_eq!(seen(&w), (None, None));
    let (issuer, token) = verify(&w.store, Alg::Es256, &Claims::github());
    let t0 = now();
    w.store
        .authenticate_token(&issuer, &token, t0, peer())
        .unwrap();
    assert_eq!(seen(&w), (Some("octo/web".to_owned()), Some(t0)));
    // The first name is no rename.
    assert!(audits(&w.store, "oidc.rename-seen").is_empty());
    // The same name within the hour writes nothing.
    w.store
        .authenticate_token(&issuer, &token, t0 + 100, peer())
        .unwrap();
    assert_eq!(seen(&w).1, Some(t0));
    // After the hour, only the time moves.
    let (issuer, token) = verify_at(&w.store, &Claims::github(), t0 + 3600);
    w.store
        .authenticate_token(&issuer, &token, t0 + 3600, peer())
        .unwrap();
    assert_eq!(seen(&w).1, Some(t0 + 3600));
    assert!(audits(&w.store, "oidc.rename-seen").is_empty());
    // A changed name is written at once and audited.
    let renamed = Claims::github().text("repository", "octo/web-renamed");
    let (issuer, token) = verify_at(&w.store, &renamed, t0 + 3700);
    w.store
        .authenticate_token(&issuer, &token, t0 + 3700, peer())
        .unwrap();
    assert_eq!(
        seen(&w),
        (Some("octo/web-renamed".to_owned()), Some(t0 + 3700))
    );
    let entries = audits(&w.store, "oidc.rename-seen");
    assert_eq!(entries.len(), 1);
    assert!(entries[0].detail.contains("octo/web"));
    assert!(entries[0].detail.contains("octo/web-renamed"));
    assert_eq!(entries[0].actor, "identity:web-deploy");
    // The name decides nothing: a token that names another repository still maps by its id.
    let lies = Claims::github().text("repository", "evil/api");
    assert!(sign_in(&w.store, &lies).is_ok());
}

#[test]
fn a_seen_name_that_cannot_be_written_never_refuses_a_good_token() {
    let w = tw();
    w.store.with_conn_raw(|c| {
        c.execute_batch(
            "CREATE TRIGGER no_seen BEFORE UPDATE OF seen_name ON oidc_repositories \
             BEGIN SELECT RAISE(ABORT, 'no'); END;",
        )
        .unwrap();
    });
    let p = sign_in(&w.store, &Claims::github()).unwrap();
    assert!(read(&w.store, &p, None).is_ok());
    assert_eq!(seen(&w), (None, None));
}

#[test]
fn a_name_is_cut_on_a_character_boundary_at_the_column_limit() {
    use super::token_auth::cut_on_boundary;
    assert_eq!(cut_on_boundary("abc", 3), "abc");
    assert_eq!(cut_on_boundary("abcd", 3), "abc");
    // Two bytes per letter: 1024 bytes hold 512 letters, and an odd limit stops before a split.
    let twos = "\u{15f}".repeat(600);
    assert_eq!(cut_on_boundary(&twos, 1024).len(), 1024);
    assert_eq!(cut_on_boundary(&twos, 1023).len(), 1022);
    // Three bytes per letter.
    let threes = "\u{20ac}".repeat(600);
    for limit in [1024, 1023, 1022] {
        let cut = cut_on_boundary(&threes, limit);
        assert!(cut.len() <= limit && limit - cut.len() < 3);
        assert!(threes.starts_with(cut));
    }
    assert_eq!(cut_on_boundary("\u{20ac}", 2), "");
    // A name at the limit goes through a token whole.
    let w = tw();
    let name = "n".repeat(1024);
    sign_in(&w.store, &Claims::github().text("repository", &name)).unwrap();
    assert_eq!(seen(&w).0.unwrap().len(), 1024);
}

#[test]
fn a_policy_that_now_gives_another_identity_stops_the_token() {
    // The same policy id and the same context, but the policy now gives another job.
    after(
        |w| {
            w.store
                .create_job_identity_as(&c(), &ident("other-job"), None)
                .unwrap();
            let policy = w.policy.id();
            w.store.plant(|d| {
                let other = d
                    .identities
                    .values()
                    .find(|i| i.name.as_str() == "other-job")
                    .unwrap()
                    .id;
                d.trust.get_mut(&policy).unwrap().identity_id = other;
            });
        },
        Claims::github(),
    );
}
