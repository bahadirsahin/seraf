//! Tests of the decision from a verified token to access: a table for each condition and each
//! rule of the protected environment, the order of the checks, what the refusals say, and two
//! properties over random policy sets (one for sets that pass the link rules, one for sets that
//! do not). Every token is a real signed token, checked by `seraf-oidc`.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::needless_pass_by_value,
    clippy::type_complexity,
    clippy::collapsible_if,
    clippy::assert_is_empty
)]

use std::collections::BTreeSet;

use proptest::prelude::*;
use seraf_core::{EnvironmentName, IdentityId, IdentityKind, OidcPresetName};
use seraf_oidc::Field;

use super::*;
use crate::access::oidc::links::check_links;
use crate::access::oidc::testing::{self as t, id};
use crate::access::oidc::token_auth::TokenIssuer;
use crate::access::oidc::token_testing::{Alg, Claims, issuer_row, verified, verify_with};
use crate::access::snapshot::{AccessData, IdentityRow, ProtectedRow};

/// The time of the tokens (see `token_testing::now_u`), as the decision takes it.
fn now_i() -> i64 {
    i64::try_from(crate::access::oidc::token_testing::now_u()).unwrap()
}
/// Two job identities.
const A: u8 = 0x22;
const B: u8 = 0x23;

// ---- the world of a test ----

/// The data of one issuer, one mapping (repository id 74, owner 65, to `web`) and two job
/// identities, to which a test adds policies.
#[derive(Clone)]
struct Fx {
    data: AccessData,
    row: IssuerRow,
}

impl Fx {
    fn new() -> Self {
        let row = issuer_row(false);
        let mut data = AccessData::default();
        data.issuers.insert(row.id, row.clone());
        data.repositories
            .insert((row.id, "74".to_owned()), t::mapping(row.id, "74"));
        data.identities.insert(id(A), t::job_row(A, "ci-a"));
        data.identities.insert(id(B), t::job_row(B, "ci-b"));
        Self { data, row }
    }

    fn issuer(mut self, f: impl FnOnce(&mut IssuerRow)) -> Self {
        f(&mut self.row);
        self.data.issuers.insert(self.row.id, self.row.clone());
        self
    }

    fn policy(mut self, p: TrustRow) -> Self {
        self.data.trust.insert(p.id, p);
        self
    }

    fn protect(mut self, environment: &str) -> Self {
        self.data.protected.insert(
            ("web".to_owned(), environment.to_owned()),
            ProtectedRow {
                repository: "web".to_owned(),
                environment: environment.to_owned(),
                created_at: 1,
            },
        );
        self
    }

    fn identity(mut self, who: u8, f: impl FnOnce(&mut IdentityRow)) -> Self {
        f(self.data.identities.get_mut(&id(who)).unwrap());
        self
    }

    fn run_at(&self, claims: &Claims, now: i64) -> Result<TokenMatch, TokenRefusal> {
        decide_token(&self.data, &self.row, &verified(&self.row, claims), now)
    }

    fn run(&self, claims: &Claims) -> Result<TokenMatch, TokenRefusal> {
        decide_token(&self.data, &self.row, &verified(&self.row, claims), now_i())
    }

    /// The token is verified against `verify_row`, and decided against this world.
    fn run_verified_with(
        &self,
        verify_row: &IssuerRow,
        claims: &Claims,
    ) -> Result<TokenMatch, TokenRefusal> {
        decide_token(
            &self.data,
            &self.row,
            &verified(verify_row, claims),
            now_i(),
        )
    }
}

/// A policy of identity `who`: the exact ref `refs/heads/main`, any environment, any workflow,
/// no extra trigger.
fn pol(seed: u8, who: u8) -> TrustRow {
    TrustRow {
        id: id(seed),
        issuer_id: id(0x66),
        external_id: "74".to_owned(),
        identity_id: id(who),
        git_ref: RefCondition::Exact("refs/heads/main".to_owned()),
        environment: EnvironmentCondition::Any,
        step: None,
        triggers: BTreeSet::new(),
        created_at: 1,
    }
}

fn with_ref(git_ref: RefCondition) -> TrustRow {
    TrustRow {
        git_ref,
        ..pol(1, A)
    }
}

fn with_env(environment: EnvironmentCondition) -> TrustRow {
    TrustRow {
        environment,
        ..pol(1, A)
    }
}

fn with_step(step: StepCondition) -> TrustRow {
    TrustRow {
        step: Some(step),
        ..pol(1, A)
    }
}

fn exact(r: &str) -> RefCondition {
    RefCondition::Exact(r.to_owned())
}

fn prefix(r: &str) -> RefCondition {
    RefCondition::Prefix(r.to_owned())
}

fn env_is(claim: &str, name: &str) -> EnvironmentCondition {
    t::exact_env(claim, name)
}

fn name(s: &str) -> EnvironmentName {
    EnvironmentName::new(s).unwrap()
}

fn claims() -> Claims {
    Claims::github()
}

// ---- reading the answers ----

fn ok(r: Result<TokenMatch, TokenRefusal>) -> TokenMatch {
    r.unwrap_or_else(|e| panic!("refused: {e}"))
}

fn refused(r: Result<TokenMatch, TokenRefusal>) -> TokenRefusal {
    r.unwrap_err()
}

/// The one policy of the mapping that did not match, and why.
fn only_miss(r: Result<TokenMatch, TokenRefusal>) -> &'static str {
    match refused(r) {
        TokenRefusal::NoPolicy(misses) => {
            assert_eq!(misses.len(), 1, "{misses:?}");
            misses[0].reason.as_str()
        }
        other => panic!("not a miss: {other}"),
    }
}

fn key(r: Result<TokenMatch, TokenRefusal>) -> &'static str {
    refused(r).key()
}

// ---- step 1: the issuer ----

#[test]
fn the_token_must_come_from_the_issuer_of_the_row() {
    let fx = Fx::new().policy(pol(1, A));
    let token = verified(&fx.row, &claims());
    let other = IssuerRow {
        url: "https://other.example".to_owned(),
        ..fx.row.clone()
    };
    let mut data = fx.data.clone();
    data.issuers.insert(other.id, other.clone());
    assert_eq!(
        decide_token(&data, &other, &token, now_i()),
        Err(TokenRefusal::IssuerMismatch)
    );
    assert!(decide_token(&fx.data, &fx.row, &token, now_i()).is_ok());
}

#[test]
fn a_switched_off_issuer_lets_nothing_in() {
    let fx = Fx::new().policy(pol(1, A)).issuer(|i| i.enabled = false);
    assert_eq!(key(fx.run(&claims())), "oidc-issuer-disabled");
}

#[test]
fn only_a_known_or_absent_preset_is_usable() {
    let github = OidcPresetName::new("github-actions").unwrap();
    for (preset, usable) in [
        (Some(github), true),
        (None, true),
        (
            Some(OidcPresetName::new("bitbucket-pipelines").unwrap()),
            false,
        ),
        (Some(OidcPresetName::new("GitHub-Actions").unwrap()), false),
        (
            Some(OidcPresetName::new("github-actions-2").unwrap()),
            false,
        ),
    ] {
        let fx = Fx::new()
            .policy(pol(1, A))
            .issuer(|i| i.preset = preset.clone());
        let got = fx.run(&claims());
        assert_eq!(got.is_ok(), usable, "{preset:?}");
        if !usable {
            assert!(matches!(got, Err(TokenRefusal::PresetUnknown(_))));
        }
        assert_eq!(preset_usable(preset.as_ref()), usable);
    }
}

#[test]
fn an_issuer_row_that_is_not_the_one_in_the_data_is_refused() {
    let fx = Fx::new().policy(pol(1, A));
    let token = verified(&fx.row, &claims());
    // Changed since the token was verified.
    let mut changed = fx.data.clone();
    changed.issuers.get_mut(&fx.row.id).unwrap().audience = "https://other.example".to_owned();
    assert_eq!(
        decide_token(&changed, &fx.row, &token, now_i()),
        Err(TokenRefusal::IssuerChanged)
    );
    // Removed.
    let mut removed = fx.data.clone();
    removed.issuers.clear();
    assert_eq!(
        decide_token(&removed, &fx.row, &token, now_i()),
        Err(TokenRefusal::IssuerChanged)
    );
    // Even a change of the update time counts: the row is compared whole.
    let mut touched = fx.data.clone();
    touched.issuers.get_mut(&fx.row.id).unwrap().updated_at += 1;
    assert_eq!(
        decide_token(&touched, &fx.row, &token, now_i()),
        Err(TokenRefusal::IssuerChanged)
    );
}

// ---- steps 2 and 3: the mapping and the owner ----

#[test]
fn the_repository_is_found_by_its_exact_id() {
    let fx = Fx::new().policy(pol(1, A));
    for bad in ["75", "074", "74 ", " 74", "７４"] {
        let got = fx.run(&claims().text("repository_id", bad));
        assert!(
            matches!(got, Err(TokenRefusal::RepositoryNotMapped(_))),
            "{bad}"
        );
    }
    assert!(fx.run(&claims()).is_ok());
    // A mapping of another issuer with the same id is not this issuer's.
    let mut data = fx.data.clone();
    let other = IssuerRow {
        id: id(0x67),
        name: seraf_core::OidcIssuerName::new("other").unwrap(),
        url: "https://other.example".to_owned(),
        ..fx.row.clone()
    };
    data.issuers.insert(other.id, other.clone());
    data.repositories
        .remove(&(fx.row.id, "74".to_owned()))
        .unwrap();
    data.repositories
        .insert((other.id, "74".to_owned()), t::mapping(other.id, "74"));
    assert!(matches!(
        decide_token(&data, &fx.row, &verified(&fx.row, &claims()), now_i()),
        Err(TokenRefusal::RepositoryNotMapped(_))
    ));
}

#[test]
fn the_owner_must_equal_the_mappings_exactly() {
    let fx = Fx::new().policy(pol(1, A));
    for bad in ["66", "065", "65 ", "", "6５"] {
        // An empty owner is not a token: it is checked below with an empty stored owner.
        if bad.is_empty() {
            continue;
        }
        let got = fx.run(&claims().text("repository_owner_id", bad));
        assert!(matches!(got, Err(TokenRefusal::OwnerMismatch(_))), "{bad}");
    }
    assert!(fx.run(&claims()).is_ok());
}

#[test]
fn an_empty_stored_owner_never_matches_a_mapped_owner_claim() {
    let mut fx = Fx::new().policy(pol(1, A));
    fx.data
        .repositories
        .get_mut(&(fx.row.id, "74".to_owned()))
        .unwrap()
        .owner_id = String::new();
    assert!(matches!(
        fx.run(&claims()),
        Err(TokenRefusal::OwnerMismatch(_))
    ));
}

#[test]
fn a_token_without_the_owner_is_refused_when_the_issuer_maps_one() {
    let fx = Fx::new().policy(pol(1, A)).issuer(|i| {
        i.claims.0[usize::from(crate::access::oidc::field_code(Field::Owner)) - 1]
            .as_mut()
            .unwrap()
            .required = false;
    });
    assert_eq!(
        refused(fx.run(&claims().without("repository_owner_id"))),
        TokenRefusal::OwnerMissing
    );
}

#[test]
fn an_issuer_that_maps_no_owner_checks_none() {
    let fx = Fx::new().policy(pol(1, A)).issuer(|i| {
        i.claims.0[usize::from(crate::access::oidc::field_code(Field::Owner)) - 1] = None;
    });
    assert!(fx.run(&claims().text("repository_owner_id", "999")).is_ok());
}

// ---- step 4: the conditions, one by one ----

#[test]
fn the_ref_condition() {
    let main = "refs/heads/main";
    let cases: Vec<(&str, RefCondition, &str, Result<(), &str>)> = vec![
        ("exact, same", exact(main), main, Ok(())),
        (
            "exact, other case",
            exact("refs/heads/Main"),
            main,
            Err("the ref differs"),
        ),
        (
            "exact, longer",
            exact("refs/heads/main2"),
            main,
            Err("the ref differs"),
        ),
        (
            "exact, a prefix of the token's",
            exact("refs/heads/ma"),
            main,
            Err("the ref differs"),
        ),
        (
            "exact, a pull request ref",
            exact("refs/pull/1/merge"),
            "refs/pull/1/merge",
            Ok(()),
        ),
        (
            "exact, another pull request",
            exact("refs/pull/1/merge"),
            "refs/pull/2/merge",
            Err("the ref differs"),
        ),
        (
            "exact, trailing space",
            exact(main),
            "refs/heads/main ",
            Err("the ref differs"),
        ),
        (
            "prefix, one level below",
            prefix("refs/heads/release/"),
            "refs/heads/release/1",
            Ok(()),
        ),
        (
            "prefix, the same without the slash",
            prefix("refs/heads/release/"),
            "refs/heads/release",
            Err("the ref differs"),
        ),
        (
            "prefix, a name that only starts alike",
            prefix("refs/heads/release/"),
            "refs/heads/release-x",
            Err("the ref differs"),
        ),
        (
            "prefix, the prefix itself",
            prefix("refs/heads/release/"),
            "refs/heads/release/",
            Ok(()),
        ),
        (
            "prefix, deeper",
            prefix("refs/heads/release/"),
            "refs/heads/release/1/x",
            Ok(()),
        ),
        (
            "prefix, a tag is not a branch",
            prefix("refs/heads/release/"),
            "refs/tags/release/1",
            Err("the ref differs"),
        ),
        ("any", RefCondition::Any, "refs/tags/anything", Ok(())),
        (
            "composed against composed",
            exact("refs/heads/feature-\u{15f}"),
            "refs/heads/feature-\u{15f}",
            Ok(()),
        ),
        (
            "composed against decomposed",
            exact("refs/heads/feature-\u{15f}"),
            "refs/heads/feature-s\u{327}",
            Err("the ref differs"),
        ),
        (
            "decomposed against composed",
            exact("refs/heads/feature-s\u{327}"),
            "refs/heads/feature-\u{15f}",
            Err("the ref differs"),
        ),
        (
            "prefix with letters, composed against decomposed",
            prefix("refs/heads/\u{15f}/"),
            "refs/heads/s\u{327}/x",
            Err("the ref differs"),
        ),
        (
            "prefix with letters, same",
            prefix("refs/heads/\u{15f}/"),
            "refs/heads/\u{15f}/x",
            Ok(()),
        ),
    ];
    for (what, condition, token_ref, want) in cases {
        let fx = Fx::new().policy(with_ref(condition));
        let got = fx.run(&claims().text("ref", token_ref));
        match want {
            Ok(()) => {
                ok(got);
            }
            Err(reason) => assert_eq!(only_miss(got), reason, "{what}"),
        }
    }
}

#[test]
fn an_empty_condition_never_matches_because_no_token_value_is_empty() {
    // A token with an empty claim is refused by the verifier, so no value is ever empty.
    let issuer = TokenIssuer::from_row(&issuer_row(false)).unwrap();
    for claim in [
        "ref",
        "environment",
        "job_workflow_ref",
        "repository_owner_id",
        "event_name",
    ] {
        let got = verify_with(&issuer, Alg::Es256, &claims().text(claim, ""));
        assert!(got.is_err(), "{claim}");
    }
    // A condition that holds the empty string (the text rules never store one) matches nothing.
    let fx = Fx::new().policy(with_ref(exact("")));
    assert_eq!(only_miss(fx.run(&claims())), "the ref differs");
    let fx = Fx::new().policy(with_env(env_is("", "production")));
    assert_eq!(
        only_miss(fx.run(&claims().text("environment", "Production"))),
        "the environment differs"
    );
    let fx = Fx::new().policy(with_step(StepCondition::Exact(String::new())));
    assert_eq!(only_miss(fx.run(&claims())), "the workflow differs");
}

#[test]
fn a_ref_condition_needs_the_ref_claim() {
    let unmapped = |i: &mut IssuerRow| {
        i.claims.0[usize::from(crate::access::oidc::field_code(Field::Ref)) - 1] = None;
    };
    for (condition, reason) in [
        (
            exact("refs/heads/main"),
            Some("the issuer maps no ref claim"),
        ),
        (prefix("refs/heads/"), Some("the issuer maps no ref claim")),
        (RefCondition::Any, None),
    ] {
        let fx = Fx::new().policy(with_ref(condition)).issuer(unmapped);
        match reason {
            Some(reason) => assert_eq!(only_miss(fx.run(&claims())), reason),
            None => {
                ok(fx.run(&claims()));
            }
        }
    }
    // A mapped claim that the token lacks.
    let optional = |i: &mut IssuerRow| {
        i.claims.0[usize::from(crate::access::oidc::field_code(Field::Ref)) - 1]
            .as_mut()
            .unwrap()
            .required = false;
    };
    for condition in [exact("refs/heads/main"), prefix("refs/heads/")] {
        let fx = Fx::new().policy(with_ref(condition)).issuer(optional);
        assert_eq!(
            only_miss(fx.run(&claims().without("ref"))),
            "the token has no ref"
        );
    }
    let fx = Fx::new()
        .policy(with_ref(RefCondition::Any))
        .issuer(optional);
    ok(fx.run(&claims().without("ref")));
}

#[test]
fn a_ref_not_named_leaves_the_ref_to_the_environment() {
    let fx = Fx::new().policy(TrustRow {
        git_ref: RefCondition::NotNamed,
        environment: env_is("Production", "production"),
        ..pol(1, A)
    });
    let m = ok(fx.run(
        &claims()
            .text("environment", "Production")
            .text("ref", "refs/heads/any-branch"),
    ));
    assert_eq!(m.context.environment, Some(name("production")));
    // The ref is not looked at, but the environment is.
    assert_eq!(
        only_miss(fx.run(&claims().text("ref", "refs/heads/main"))),
        "the token has no environment"
    );
}

#[test]
fn the_environment_condition() {
    let cases: Vec<(
        &str,
        EnvironmentCondition,
        Option<&str>,
        Result<Option<&str>, &str>,
    )> = vec![
        ("absent, none", EnvironmentCondition::Absent, None, Ok(None)),
        (
            "absent, one",
            EnvironmentCondition::Absent,
            Some("Production"),
            Err("the token has an environment"),
        ),
        (
            "exact, same",
            env_is("Production", "production"),
            Some("Production"),
            Ok(Some("production")),
        ),
        (
            "exact, differs only in case",
            env_is("Production", "production"),
            Some("production"),
            Err("the environment differs"),
        ),
        (
            "exact, other",
            env_is("Production", "production"),
            Some("Staging"),
            Err("the environment differs"),
        ),
        (
            "exact, none",
            env_is("Production", "production"),
            None,
            Err("the token has no environment"),
        ),
        (
            "exact, trailing space",
            env_is("Production", "production"),
            Some("Production "),
            Err("the environment differs"),
        ),
        (
            "exact with letters, same",
            env_is("Pr\u{f6}d-\u{15f}", "prod"),
            Some("Pr\u{f6}d-\u{15f}"),
            Ok(Some("prod")),
        ),
        (
            "exact with letters, decomposed",
            env_is("Pr\u{f6}d-\u{15f}", "prod"),
            Some("Pr\u{f6}d-s\u{327}"),
            Err("the environment differs"),
        ),
        ("any, none", EnvironmentCondition::Any, None, Ok(None)),
        (
            "any, a valid name",
            EnvironmentCondition::Any,
            Some("Production"),
            Ok(Some("Production")),
        ),
        (
            "any, a space in the name",
            EnvironmentCondition::Any,
            Some("pre prod"),
            Err("the environment is not a valid environment name"),
        ),
        (
            "any, a letter outside ASCII",
            EnvironmentCondition::Any,
            Some("pro\u{15f}"),
            Err("the environment is not a valid environment name"),
        ),
        (
            "any, a slash",
            EnvironmentCondition::Any,
            Some("a/b"),
            Err("the environment is not a valid environment name"),
        ),
    ];
    for (what, condition, token_env, want) in cases {
        let fx = Fx::new().policy(with_env(condition));
        let mut c = claims();
        if let Some(e) = token_env {
            c = c.text("environment", e);
        }
        match want {
            Ok(environment) => {
                let m = ok(fx.run(&c));
                assert_eq!(m.context.environment, environment.map(name), "{what}");
                assert_eq!(m.context.repository.as_str(), "web", "{what}");
            }
            Err(reason) => assert_eq!(only_miss(fx.run(&c)), reason, "{what}"),
        }
    }
}

#[test]
fn an_environment_condition_needs_the_environment_claim_even_for_none_and_any() {
    let unmapped = |i: &mut IssuerRow| {
        i.claims.0[usize::from(crate::access::oidc::field_code(Field::Environment)) - 1] = None;
    };
    for condition in [
        EnvironmentCondition::Absent,
        EnvironmentCondition::Any,
        env_is("Production", "production"),
    ] {
        let fx = Fx::new().policy(with_env(condition)).issuer(unmapped);
        assert_eq!(
            only_miss(fx.run(&claims())),
            "the issuer maps no environment claim"
        );
    }
}

#[test]
fn a_claim_the_issuer_does_not_map_is_not_there_even_if_the_token_holds_it() {
    // The token was verified against a row that maps the environment; the row in the data does
    // not. `VerifiedToken::field` answers for the claim, but the decision asks the row first.
    let verify_row = issuer_row(false);
    let fx = Fx::new().issuer(|i| {
        i.claims.0[usize::from(crate::access::oidc::field_code(Field::Environment)) - 1] = None;
    });
    let c = claims().text("environment", "Production");
    for condition in [
        env_is("Production", "production"),
        EnvironmentCondition::Any,
        EnvironmentCondition::Absent,
    ] {
        let fx = Fx {
            data: fx.data.clone(),
            row: fx.row.clone(),
        }
        .policy(with_env(condition));
        // The token holds the environment...
        assert_eq!(verified(&verify_row, &c).environment(), Some("Production"));
        // ...and the decision does not see it.
        assert_eq!(
            only_miss(fx.run_verified_with(&verify_row, &c)),
            "the issuer maps no environment claim"
        );
    }
    // The same for the ref and the workflow.
    let fx = Fx::new()
        .policy(with_ref(exact("refs/heads/main")))
        .issuer(|i| {
            i.claims.0[usize::from(crate::access::oidc::field_code(Field::Ref)) - 1] = None;
        });
    assert_eq!(
        only_miss(fx.run_verified_with(&verify_row, &claims())),
        "the issuer maps no ref claim"
    );
    let fx = Fx::new()
        .policy(with_step(StepCondition::Prefix("octo/".to_owned())))
        .issuer(|i| {
            i.claims.0[usize::from(crate::access::oidc::field_code(Field::Step)) - 1] = None;
        });
    assert_eq!(
        only_miss(fx.run_verified_with(&verify_row, &claims())),
        "the issuer maps no workflow claim"
    );
}

#[test]
fn the_step_condition() {
    let deploy = "octo/web/.github/workflows/deploy.yml@refs/heads/main";
    let cases: Vec<(&str, StepCondition, Option<&str>, Result<(), &str>)> = vec![
        (
            "exact, same",
            StepCondition::Exact(deploy.to_owned()),
            Some(deploy),
            Ok(()),
        ),
        (
            "exact, other",
            StepCondition::Exact(deploy.to_owned()),
            Some("octo/web/.github/workflows/test.yml@refs/heads/main"),
            Err("the workflow differs"),
        ),
        (
            "exact, absent",
            StepCondition::Exact(deploy.to_owned()),
            None,
            Err("the token has no workflow"),
        ),
        (
            "prefix, same file",
            StepCondition::Prefix("octo/web/.github/workflows/deploy.yml@".to_owned()),
            Some(deploy),
            Ok(()),
        ),
        (
            "prefix, a file that starts alike",
            StepCondition::Prefix("octo/web/.github/workflows/deploy.yml@".to_owned()),
            Some("octo/web/.github/workflows/deploy.yml.other@refs/heads/main"),
            Err("the workflow differs"),
        ),
        (
            "prefix, absent",
            StepCondition::Prefix("octo/".to_owned()),
            None,
            Err("the token has no workflow"),
        ),
        (
            "prefix with letters, decomposed",
            StepCondition::Prefix("octo/\u{15f}/".to_owned()),
            Some("octo/s\u{327}/x"),
            Err("the workflow differs"),
        ),
    ];
    for (what, condition, token_step, want) in cases {
        let fx = Fx::new().policy(with_step(condition)).issuer(|i| {
            i.claims.0[usize::from(crate::access::oidc::field_code(Field::Step)) - 1]
                .as_mut()
                .unwrap()
                .required = false;
        });
        let mut c = claims().without("job_workflow_ref");
        if let Some(s) = token_step {
            c = c.text("job_workflow_ref", s);
        }
        match want {
            Ok(()) => {
                ok(fx.run(&c));
            }
            Err(reason) => assert_eq!(only_miss(fx.run(&c)), reason, "{what}"),
        }
    }
    // No step condition: any workflow, or none.
    let fx = Fx::new().policy(pol(1, A));
    ok(fx.run(&claims().without("job_workflow_ref")));
    ok(fx.run(&claims().text("job_workflow_ref", "anything")));
}

fn extra(list: &[&str]) -> BTreeSet<seraf_core::OidcTrigger> {
    t::triggers(list)
}

#[test]
fn the_trigger_condition() {
    // The issuer's own triggers are push and workflow_dispatch.
    let fx = Fx::new().policy(pol(1, A));
    ok(fx.run(&claims().text("event_name", "push")));
    ok(fx.run(&claims().text("event_name", "workflow_dispatch")));
    for other in ["release", "schedule", "pull_request", "Push", "push "] {
        assert_eq!(
            only_miss(fx.run(&claims().text("event_name", other))),
            "the trigger is not allowed",
            "{other}"
        );
    }
    // The policy's own triggers add to the issuer's.
    let fx = Fx::new().policy(TrustRow {
        triggers: extra(&["release"]),
        ..pol(1, A)
    });
    ok(fx.run(&claims().text("event_name", "release")));
    ok(fx.run(&claims().text("event_name", "push")));
    assert_eq!(
        only_miss(fx.run(&claims().text("event_name", "schedule"))),
        "the trigger is not allowed"
    );
}

#[test]
fn a_trigger_that_the_token_lacks_is_refused_when_the_issuer_maps_the_claim() {
    // The link rules make the trigger claim required; the decision does not rely on it.
    let fx = Fx::new().policy(pol(1, A)).issuer(|i| {
        i.claims.0[usize::from(crate::access::oidc::field_code(Field::Trigger)) - 1]
            .as_mut()
            .unwrap()
            .required = false;
    });
    assert_eq!(
        only_miss(fx.run(&claims().without("event_name"))),
        "the token has no trigger"
    );
}

#[test]
fn triggers_without_a_trigger_claim_match_nothing() {
    let unmapped = |i: &mut IssuerRow| {
        i.claims.0[usize::from(crate::access::oidc::field_code(Field::Trigger)) - 1] = None;
    };
    // The issuer has triggers but maps no claim for them.
    let fx = Fx::new().policy(pol(1, A)).issuer(unmapped);
    assert_eq!(
        only_miss(fx.run(&claims())),
        "the issuer maps no trigger claim"
    );
    // No triggers and no claim: the trigger is not tested.
    let fx = Fx::new().policy(pol(1, A)).issuer(|i| {
        unmapped(i);
        i.triggers.clear();
    });
    ok(fx.run(&claims()));
    ok(fx.run(&claims().text("event_name", "anything")));
    // A policy with its own triggers needs the claim.
    let fx = Fx::new()
        .policy(TrustRow {
            triggers: extra(&["release"]),
            ..pol(1, A)
        })
        .issuer(|i| {
            unmapped(i);
            i.triggers.clear();
        });
    assert_eq!(
        only_miss(fx.run(&claims())),
        "the issuer maps no trigger claim"
    );
}

// ---- step 5: none, several, one ----

#[test]
fn no_policy_names_every_policy_and_why() {
    let fx = Fx::new();
    assert_eq!(refused(fx.run(&claims())), TokenRefusal::NoPolicy(vec![]));
    let fx = Fx::new()
        .policy(with_ref(exact("refs/heads/other")))
        .policy(TrustRow {
            id: id(2),
            ..with_env(env_is("Production", "production"))
        });
    let TokenRefusal::NoPolicy(misses) = refused(fx.run(&claims())) else {
        panic!("not a miss");
    };
    let got: Vec<(IdentityId, &str)> = misses
        .iter()
        .map(|m| (m.policy.id(), m.reason.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            (id(1), "the ref differs"),
            (id(2), "the token has no environment")
        ]
    );
    // The raw value is held for `explain`, and every way to print it escapes it.
    let fx = Fx::new().policy(with_ref(exact("refs/heads/other")));
    let evil = "refs/heads/\"; peer 6.6.6.6\n\u{202e}";
    let TokenRefusal::NoPolicy(misses) = refused(fx.run(&claims().text("ref", evil))) else {
        panic!("not a miss");
    };
    let MissReason::RefDiffers(value) = &misses[0].reason else {
        panic!("not a ref miss");
    };
    assert_eq!(value.raw(), evil);
    for text in [
        format!("{misses:?}"),
        format!("{value}"),
        format!("{value:?}"),
        TokenRefusal::NoPolicy(misses.clone()).to_string(),
    ] {
        assert!(!text.contains('\n') && !text.contains('\u{202e}'), "{text}");
        assert!(!text.contains("\"; peer"), "{text}");
    }
}

#[test]
fn equal_results_take_the_lowest_policy_id() {
    // Two policies of one identity that both match: the lowest id is the policy of the match,
    // however they are stored.
    for order in [[3_u8, 1, 2], [1, 2, 3], [2, 3, 1]] {
        let mut fx = Fx::new();
        for seed in order {
            fx = fx.policy(pol(seed, A));
        }
        let m = ok(fx.run(&claims()));
        assert_eq!((m.policy.id(), m.identity), (id(1), id(A)));
    }
}

#[test]
fn different_results_are_ambiguous() {
    // Another identity.
    let fx = Fx::new().policy(pol(1, A)).policy(pol(2, B));
    assert_eq!(
        refused(fx.run(&claims())),
        TokenRefusal::Ambiguous(vec![OidcTrustId::new(id(1)), OidcTrustId::new(id(2))])
    );
    // The same identity and another environment.
    let fx = Fx::new()
        .policy(with_env(env_is("Production", "production")))
        .policy(TrustRow {
            id: id(2),
            ..with_env(EnvironmentCondition::Any)
        });
    assert_eq!(
        key(fx.run(&claims().text("environment", "Production"))),
        "oidc-ambiguous"
    );
    // "No environment" and "any environment" give the same result for a token without one, and
    // only the second matches a token with one: neither is ambiguous.
    let fx = Fx::new()
        .policy(with_env(EnvironmentCondition::Absent))
        .policy(TrustRow {
            id: id(2),
            ..with_env(EnvironmentCondition::Any)
        });
    assert_eq!(ok(fx.run(&claims())).policy.id(), id(1));
    let m = ok(fx.run(&claims().text("environment", "Production")));
    assert_eq!(m.policy.id(), id(2));
    assert_eq!(m.context.environment, Some(name("Production")));
}

#[test]
fn revoking_one_identity_never_settles_an_ambiguity_for_the_other() {
    let fx = Fx::new()
        .policy(pol(1, A))
        .policy(pol(2, B))
        .identity(A, |i| i.status = IdentityStatus::Revoked);
    assert_eq!(key(fx.run(&claims())), "oidc-ambiguous");
    let fx = Fx::new()
        .policy(pol(1, A))
        .policy(pol(2, B))
        .identity(B, |i| i.expires_at = Some(now_i() - 1));
    assert_eq!(key(fx.run(&claims())), "oidc-ambiguous");
}

// ---- step 6: a protected environment ----

/// The token of a push to `refs/heads/main` for the environment `Production`.
fn production() -> Claims {
    claims().text("environment", "Production")
}

fn exact_policy(seed: u8, git_ref: &str) -> TrustRow {
    TrustRow {
        id: id(seed),
        git_ref: exact(git_ref),
        environment: env_is("Production", "production"),
        ..pol(seed, A)
    }
}

#[test]
fn a_protected_environment_needs_a_policy_that_names_it_and_one_exact_branch_or_tag() {
    let cases: Vec<(&str, TrustRow, Claims, Result<(), ProtectedWhy>)> = vec![
        (
            "exact environment, exact branch",
            exact_policy(1, "refs/heads/main"),
            production(),
            Ok(()),
        ),
        (
            "exact environment, exact tag",
            exact_policy(1, "refs/tags/v1"),
            production().text("ref", "refs/tags/v1"),
            Ok(()),
        ),
        (
            "any environment",
            TrustRow {
                environment: EnvironmentCondition::Any,
                ..exact_policy(1, "refs/heads/main")
            },
            production().text("environment", "production"),
            Err(ProtectedWhy::NoExactPolicy),
        ),
        (
            "a prefix of branches",
            TrustRow {
                git_ref: prefix("refs/heads/"),
                ..exact_policy(1, "refs/heads/main")
            },
            production(),
            Err(ProtectedWhy::NoExactPolicy),
        ),
        (
            "any ref",
            TrustRow {
                git_ref: RefCondition::Any,
                ..exact_policy(1, "refs/heads/main")
            },
            production(),
            Err(ProtectedWhy::NoExactPolicy),
        ),
        (
            "no ref named",
            TrustRow {
                git_ref: RefCondition::NotNamed,
                ..exact_policy(1, "refs/heads/main")
            },
            production(),
            Err(ProtectedWhy::NoExactPolicy),
        ),
        (
            "an exact pull request ref",
            exact_policy(1, "refs/pull/1/merge"),
            production().text("ref", "refs/pull/1/merge"),
            Err(ProtectedWhy::NoExactPolicy),
        ),
        (
            "an exact ref of another kind",
            exact_policy(1, "refs/notes/commits"),
            production().text("ref", "refs/notes/commits"),
            Err(ProtectedWhy::NoExactPolicy),
        ),
        (
            "an exact ref that only starts like a branch",
            exact_policy(1, "refs/headsx/main"),
            production().text("ref", "refs/headsx/main"),
            Err(ProtectedWhy::NoExactPolicy),
        ),
        (
            "an extra trigger, even if the token's own trigger is the issuer's",
            TrustRow {
                triggers: extra(&["release"]),
                ..exact_policy(1, "refs/heads/main")
            },
            production(),
            Err(ProtectedWhy::NoExactPolicy),
        ),
        (
            "an extra trigger that the token uses",
            TrustRow {
                triggers: extra(&["release"]),
                ..exact_policy(1, "refs/heads/main")
            },
            production().text("event_name", "release"),
            Err(ProtectedWhy::NoExactPolicy),
        ),
    ];
    for (what, policy, token, want) in cases {
        let fx = Fx::new().policy(policy).protect("production");
        let got = fx.run(&token);
        match want {
            Ok(()) => {
                let m = ok(got);
                assert_eq!(m.context.environment, Some(name("production")), "{what}");
            }
            Err(why) => assert_eq!(
                refused(got),
                TokenRefusal::ProtectedEnvironment {
                    context: Context {
                        repository: seraf_core::RepositorySlug::new("web").unwrap(),
                        environment: Some(name("production")),
                    },
                    why,
                },
                "{what}"
            ),
        }
    }
}

#[test]
fn what_protection_holds_back_is_served_while_the_environment_is_not_protected() {
    for (policy, token) in [
        (
            TrustRow {
                environment: EnvironmentCondition::Any,
                ..exact_policy(1, "refs/heads/main")
            },
            claims().text("environment", "production"),
        ),
        (
            TrustRow {
                git_ref: prefix("refs/heads/"),
                ..exact_policy(1, "refs/heads/main")
            },
            production(),
        ),
        (
            TrustRow {
                triggers: extra(&["release"]),
                ..exact_policy(1, "refs/heads/main")
            },
            production(),
        ),
        (
            exact_policy(1, "refs/pull/1/merge"),
            production().text("ref", "refs/pull/1/merge"),
        ),
    ] {
        let open = Fx::new().policy(policy);
        ok(open.run(&token));
        assert_eq!(
            key(open.clone().protect("production").run(&token)),
            "oidc-protected-environment"
        );
    }
}

#[test]
fn one_policy_that_reaches_is_enough_when_others_match_too() {
    let wide = TrustRow {
        git_ref: RefCondition::Any,
        ..exact_policy(2, "refs/heads/main")
    };
    let fx = Fx::new()
        .policy(exact_policy(1, "refs/heads/main"))
        .policy(wide.clone())
        .protect("production");
    assert_eq!(ok(fx.run(&production())).policy.id(), id(1));
    // Without the exact one, the wide one alone is held back.
    let fx = Fx::new().policy(wide).protect("production");
    assert_eq!(key(fx.run(&production())), "oidc-protected-environment");
    // The exact one counts even if it has the higher id.
    let fx = Fx::new()
        .policy(TrustRow {
            git_ref: RefCondition::Any,
            ..exact_policy(1, "refs/heads/main")
        })
        .policy(exact_policy(2, "refs/heads/main"))
        .protect("production");
    assert_eq!(ok(fx.run(&production())).policy.id(), id(1));
}

#[test]
fn protection_applies_to_the_repository_and_environment_of_the_context() {
    // Another environment of the repository, another repository, and a context without an
    // environment are not held back.
    let fx = Fx::new()
        .policy(TrustRow {
            environment: EnvironmentCondition::Any,
            ..pol(1, A)
        })
        .protect("production");
    ok(fx.run(&claims().text("environment", "staging")));
    ok(fx.run(&claims()));
    let mut other_repository = Fx::new().policy(TrustRow {
        environment: EnvironmentCondition::Any,
        ..pol(1, A)
    });
    other_repository.data.protected.insert(
        ("api".to_owned(), "production".to_owned()),
        ProtectedRow {
            repository: "api".to_owned(),
            environment: "production".to_owned(),
            created_at: 1,
        },
    );
    ok(other_repository.run(&claims().text("environment", "production")));
    // "Production" and "production" are two environments.
    let fx = Fx::new()
        .policy(TrustRow {
            environment: EnvironmentCondition::Any,
            ..pol(1, A)
        })
        .protect("production");
    ok(fx.run(&claims().text("environment", "Production")));
    assert!(fx.run(&claims().text("environment", "production")).is_err());
}

#[test]
fn a_protected_environment_needs_the_trigger_to_be_mapped() {
    // The issuer maps no trigger claim and has no triggers: the policy matches, but nothing
    // tells the trigger, so the protected environment is not served.
    let fx = Fx::new()
        .policy(exact_policy(1, "refs/heads/main"))
        .issuer(|i| {
            i.claims.0[usize::from(crate::access::oidc::field_code(Field::Trigger)) - 1] = None;
            i.triggers.clear();
        })
        .protect("production");
    assert_eq!(
        refused(fx.run(&production())),
        TokenRefusal::ProtectedEnvironment {
            context: Context {
                repository: seraf_core::RepositorySlug::new("web").unwrap(),
                environment: Some(name("production")),
            },
            why: ProtectedWhy::TriggerNotMapped,
        }
    );
    // The same policy serves the environment while it is not protected.
    let open = Fx::new()
        .policy(exact_policy(1, "refs/heads/main"))
        .issuer(|i| {
            i.claims.0[usize::from(crate::access::oidc::field_code(Field::Trigger)) - 1] = None;
            i.triggers.clear();
        });
    ok(open.run(&production()));
}

#[test]
fn the_protected_environment_check_also_holds_the_trigger_on_its_own() {
    // Step 4 already lets only the issuer's triggers through a policy without extra triggers, so
    // the trigger part of step 6 cannot be reached with real policies: it is called directly.
    let fx = Fx::new()
        .policy(exact_policy(1, "refs/heads/main"))
        .protect("production");
    let context = Context {
        repository: seraf_core::RepositorySlug::new("web").unwrap(),
        environment: Some(name("production")),
    };
    let policy = fx.data.trust.get(&id(1)).unwrap();
    let matched = [Matched {
        row: policy,
        environment: Some(name("production")),
    }];
    let check = |c: &Claims| {
        let token = verified(&fx.row, c);
        check_protected(&fx.data, &fx.row, &token, &context, &matched)
    };
    assert_eq!(check(&production()), Ok(()));
    assert_eq!(
        check(&production().text("event_name", "release")),
        Err(ProtectedWhy::TriggerNotTheIssuers)
    );
    let optional = Fx::new()
        .policy(exact_policy(1, "refs/heads/main"))
        .protect("production")
        .issuer(|i| {
            i.claims.0[usize::from(crate::access::oidc::field_code(Field::Trigger)) - 1]
                .as_mut()
                .unwrap()
                .required = false;
        });
    let policy = optional.data.trust.get(&id(1)).unwrap();
    let matched = [Matched {
        row: policy,
        environment: Some(name("production")),
    }];
    let token = verified(&optional.row, &production().without("event_name"));
    assert_eq!(
        check_protected(&optional.data, &optional.row, &token, &context, &matched),
        Err(ProtectedWhy::TriggerMissing)
    );
}

#[test]
fn the_policy_side_of_protection_is_one_function() {
    for (policy, reaches) in [
        (exact_policy(1, "refs/heads/main"), true),
        (exact_policy(1, "refs/tags/v1"), true),
        (exact_policy(1, "refs/pull/1/merge"), false),
        (exact_policy(1, "refs/heads"), false),
        (
            TrustRow {
                triggers: extra(&["release"]),
                ..exact_policy(1, "refs/heads/main")
            },
            false,
        ),
        (
            TrustRow {
                git_ref: prefix("refs/heads/"),
                ..exact_policy(1, "refs/heads/main")
            },
            false,
        ),
        (
            TrustRow {
                environment: EnvironmentCondition::Any,
                ..exact_policy(1, "refs/heads/main")
            },
            false,
        ),
        (
            TrustRow {
                environment: EnvironmentCondition::Absent,
                ..exact_policy(1, "refs/heads/main")
            },
            false,
        ),
    ] {
        assert_eq!(
            reaches_protected_environment(&policy),
            reaches,
            "{policy:?}"
        );
    }
}

// ---- step 7: the identity ----

#[test]
fn only_an_active_job_that_has_not_expired_serves() {
    let revoke = |i: &mut IdentityRow| i.status = IdentityStatus::Revoked;
    let pending = |i: &mut IdentityRow| i.status = IdentityStatus::Pending;
    let runner = |i: &mut IdentityRow| i.kind = IdentityKind::Runner;
    let expired = |i: &mut IdentityRow| i.expires_at = Some(now_i());
    let almost = |i: &mut IdentityRow| i.expires_at = Some(now_i() + 1);
    let never = |i: &mut IdentityRow| i.expires_at = None;
    let cases: Vec<(&str, &dyn Fn(&mut IdentityRow), Result<(), &str>)> = vec![
        ("revoked", &revoke, Err("oidc-identity-not-active")),
        ("pending", &pending, Err("oidc-identity-not-active")),
        ("a runner", &runner, Err("oidc-identity-not-a-job")),
        (
            "expired this second",
            &expired,
            Err("oidc-identity-expired"),
        ),
        ("expires in a second", &almost, Ok(())),
        ("never expires", &never, Ok(())),
    ];
    for (what, edit, want) in cases {
        let fx = Fx::new().policy(pol(1, A)).identity(A, edit);
        match want {
            Ok(()) => {
                ok(fx.run(&claims()));
            }
            Err(k) => assert_eq!(key(fx.run(&claims())), k, "{what}"),
        }
    }
    // The identity is gone.
    let mut fx = Fx::new().policy(pol(1, A));
    fx.data.identities.remove(&id(A));
    assert_eq!(key(fx.run(&claims())), "oidc-identity-missing");
}

// ---- the order of the checks ----

#[test]
fn the_first_failure_wins() {
    // Everything is wrong at once: the issuer comes first, then the repository, the owner, the
    // policies, the protected environment and last the identity.
    let wrong_all = Fx::new()
        .policy(exact_policy(1, "refs/pull/1/merge"))
        .protect("production")
        .identity(A, |i| i.status = IdentityStatus::Revoked);
    let c = production()
        .text("repository_owner_id", "66")
        .text("ref", "refs/heads/other");
    let off = wrong_all.clone().issuer(|i| i.enabled = false);
    let unmapped = c.clone().text("repository_id", "75");
    assert_eq!(key(off.run(&unmapped)), "oidc-issuer-disabled");
    assert_eq!(key(wrong_all.run(&unmapped)), "oidc-repository-not-mapped");
    assert_eq!(key(wrong_all.run(&c)), "oidc-owner-mismatch");
    let c = c.text("repository_owner_id", "65");
    assert_eq!(key(wrong_all.run(&c)), "oidc-no-policy");
    // A policy that matches, in a protected environment that it cannot serve, with a revoked
    // identity: the protection is reported, not the identity.
    let c = production().text("ref", "refs/pull/1/merge");
    assert_eq!(key(wrong_all.run(&c)), "oidc-protected-environment");
    // Without the protection the identity is what stops it.
    let open = Fx::new()
        .policy(exact_policy(1, "refs/pull/1/merge"))
        .identity(A, |i| i.status = IdentityStatus::Revoked);
    assert_eq!(key(open.run(&c)), "oidc-identity-not-active");
}

#[test]
fn every_refusal_has_its_own_key_and_text() {
    let context = Context {
        repository: seraf_core::RepositorySlug::new("web").unwrap(),
        environment: None,
    };
    let all = [
        TokenRefusal::IssuerMismatch,
        TokenRefusal::IssuerDisabled,
        TokenRefusal::PresetUnknown(OidcPresetName::new("x").unwrap()),
        TokenRefusal::IssuerChanged,
        TokenRefusal::TokenTooOld,
        TokenRefusal::TokenNotYetValid,
        TokenRefusal::RepositoryNotMapped(ClaimValue::new("1")),
        TokenRefusal::OwnerMissing,
        TokenRefusal::OwnerMismatch(ClaimValue::new("1")),
        TokenRefusal::NoPolicy(vec![]),
        TokenRefusal::Ambiguous(vec![]),
        TokenRefusal::ProtectedEnvironment {
            context,
            why: ProtectedWhy::NoExactPolicy,
        },
        TokenRefusal::Identity(IdentityRefusal::Missing(id(1))),
        TokenRefusal::Identity(IdentityRefusal::NotAJob(id(1))),
        TokenRefusal::Identity(IdentityRefusal::NotActive(id(1))),
        TokenRefusal::Identity(IdentityRefusal::Expired(id(1), 5)),
        TokenRefusal::ChangedSinceSignIn,
        TokenRefusal::ReadOnly,
    ];
    let keys: BTreeSet<&str> = all.iter().map(TokenRefusal::key).collect();
    assert_eq!(keys.len(), all.len());
    let texts: BTreeSet<String> = all.iter().map(ToString::to_string).collect();
    assert_eq!(texts.len(), all.len());
    for k in keys {
        assert!(k.starts_with("oidc-") && k.bytes().all(|b| b == b'-' || b.is_ascii_lowercase()));
    }
}

#[test]
fn short_texts_are_escaped_and_cut_with_the_mark() {
    assert_eq!(short("main"), "main");
    assert_eq!(short("a\"b\\c\nd"), "a\\u{22}b\\u{5c}c\\u{a}d");
    let long = "x".repeat(ENTRY_CHARS + 1);
    assert_eq!(
        short(&long),
        format!("{}{}", "x".repeat(ENTRY_CHARS), CUT_MARK)
    );
    assert_eq!(short(&"x".repeat(ENTRY_CHARS)), "x".repeat(ENTRY_CHARS));
    // Characters, not bytes: an escape counts as one character before the cut.
    let wide = "\u{e9}".repeat(ENTRY_CHARS + 3);
    assert_eq!(
        short(&wide),
        format!("{}{}", "\\u{e9}".repeat(ENTRY_CHARS), CUT_MARK)
    );
    // A value cannot imitate the cut mark.
    assert_eq!(short("main\\[cut]"), "main\\u{5c}[cut]");
    // The raw value is still held whole.
    assert_eq!(ClaimValue::new(&long).raw(), long);
}

// ---- properties over random policy sets ----

const REFS: [&str; 5] = [
    "refs/heads/main",
    "refs/heads/release/1",
    "refs/tags/v1",
    "refs/pull/1/merge",
    "refs/heads/feature-\u{15f}",
];
const PREFIXES: [&str; 3] = ["refs/heads/", "refs/heads/release/", "refs/tags/"];
const ENVS: [&str; 3] = ["Production", "Staging", "pre prod"];
const STEPS: [&str; 2] = [
    "octo/web/.github/workflows/deploy.yml@refs/heads/main",
    "octo/web/.github/workflows/test.yml@refs/heads/main",
];
const TRIGGERS: [&str; 4] = ["push", "workflow_dispatch", "release", "pull_request"];

fn ref_condition() -> impl Strategy<Value = RefCondition> {
    prop_oneof![
        Just(RefCondition::NotNamed),
        Just(RefCondition::Any),
        prop::sample::select(REFS.to_vec()).prop_map(|r| RefCondition::Exact(r.to_owned())),
        prop::sample::select(PREFIXES.to_vec()).prop_map(|r| RefCondition::Prefix(r.to_owned())),
    ]
}

fn environment_condition() -> impl Strategy<Value = EnvironmentCondition> {
    prop_oneof![
        Just(EnvironmentCondition::Absent),
        Just(EnvironmentCondition::Any),
        (
            prop::sample::select(vec!["Production", "Staging"]),
            prop::sample::select(vec!["production", "staging", "prod"])
        )
            .prop_map(|(claim, environment)| EnvironmentCondition::Exact {
                claim: claim.to_owned(),
                environment: name(environment),
            }),
    ]
}

fn step_condition() -> impl Strategy<Value = Option<StepCondition>> {
    prop_oneof![
        Just(None),
        prop::sample::select(STEPS.to_vec()).prop_map(|s| Some(StepCondition::Exact(s.to_owned()))),
        Just(Some(StepCondition::Prefix(
            "octo/web/.github/workflows/deploy.yml@".to_owned()
        ))),
    ]
}

fn policy_strategy() -> impl Strategy<
    Value = (
        RefCondition,
        EnvironmentCondition,
        Option<StepCondition>,
        Vec<&'static str>,
        bool,
    ),
> {
    (
        ref_condition(),
        environment_condition(),
        step_condition(),
        prop::sample::subsequence(TRIGGERS.to_vec(), 0..3),
        any::<bool>(),
    )
}

#[derive(Clone, Debug)]
struct TokenCase {
    git_ref: &'static str,
    environment: Option<&'static str>,
    step: Option<&'static str>,
    trigger: &'static str,
}

fn token_strategy() -> impl Strategy<Value = TokenCase> {
    (
        prop::sample::select(REFS.to_vec()),
        prop::option::of(prop::sample::select(ENVS.to_vec())),
        prop::option::of(prop::sample::select(STEPS.to_vec())),
        prop::sample::select(TRIGGERS.to_vec()),
    )
        .prop_map(|(git_ref, environment, step, trigger)| TokenCase {
            git_ref,
            environment,
            step,
            trigger,
        })
}

fn claims_of(case: &TokenCase) -> Claims {
    let mut c = claims()
        .text("ref", case.git_ref)
        .text("event_name", case.trigger)
        .without("job_workflow_ref");
    if let Some(e) = case.environment {
        c = c.text("environment", e);
    }
    if let Some(s) = case.step {
        c = c.text("job_workflow_ref", s);
    }
    c
}

/// Builds a world from policy descriptions. With `keep_valid`, a policy that breaks a link rule
/// is left out, so the set passes `check_links`.
fn world_of(
    policies: &[(
        RefCondition,
        EnvironmentCondition,
        Option<StepCondition>,
        Vec<&'static str>,
        bool,
    )],
    protected: bool,
    keep_valid: bool,
) -> Fx {
    let mut fx = Fx::new();
    if protected {
        fx = fx.protect("production").protect("Production");
    }
    for (n, (git_ref, environment, step, triggers, second)) in policies.iter().enumerate() {
        let seed = u8::try_from(n + 1).unwrap();
        let mut row = TrustRow {
            git_ref: git_ref.clone(),
            environment: environment.clone(),
            step: step.clone(),
            triggers: extra(triggers),
            ..pol(seed, if *second { B } else { A })
        };
        // A policy that names neither a ref nor an environment is not one an operator can add.
        if matches!(row.git_ref, RefCondition::NotNamed)
            && !matches!(row.environment, EnvironmentCondition::Exact { .. })
        {
            row.git_ref = RefCondition::Any;
        }
        let before = fx.data.clone();
        fx.data.trust.insert(row.id, row);
        if keep_valid && !check_links(&fx.data).is_empty() {
            fx.data = before;
        }
    }
    fx
}

/// An independent version of steps 4 to 7, written the plain way, to compare with.
fn oracle(
    fx: &Fx,
    case: &TokenCase,
) -> Result<(IdentityId, Option<EnvironmentName>), &'static str> {
    let token_env = case.environment;
    let mut results: Vec<(IdentityId, Option<EnvironmentName>, &TrustRow)> = Vec::new();
    for p in fx.data.trust.values() {
        let ref_ok = match &p.git_ref {
            RefCondition::NotNamed | RefCondition::Any => true,
            RefCondition::Exact(r) => r == case.git_ref,
            RefCondition::Prefix(r) => case.git_ref.starts_with(r.as_str()),
        };
        let env_result: Option<Option<EnvironmentName>> = match &p.environment {
            EnvironmentCondition::Absent => token_env.is_none().then_some(None),
            EnvironmentCondition::Exact { claim, environment } => {
                (token_env == Some(claim.as_str())).then(|| Some(environment.clone()))
            }
            EnvironmentCondition::Any => match token_env {
                None => Some(None),
                Some(e) => EnvironmentName::new(e).ok().map(Some),
            },
        };
        let step_ok = match &p.step {
            None => true,
            Some(StepCondition::Exact(s)) => case.step == Some(s.as_str()),
            Some(StepCondition::Prefix(s)) => case.step.is_some_and(|c| c.starts_with(s.as_str())),
        };
        let trigger_ok = ["push", "workflow_dispatch"].contains(&case.trigger)
            || p.triggers.iter().any(|t| t.as_str() == case.trigger);
        if let (true, Some(environment), true, true) = (ref_ok, env_result, step_ok, trigger_ok) {
            results.push((p.identity_id, environment, p));
        }
    }
    let Some((identity, environment, _)) = results.first().cloned() else {
        return Err("oidc-no-policy");
    };
    if results
        .iter()
        .any(|(i, e, _)| (*i, e) != (identity, &environment))
    {
        return Err("oidc-ambiguous");
    }
    if let Some(e) = &environment {
        if fx.data.is_protected("web", e.as_str()) {
            let reaches = results.iter().any(|(_, _, p)| {
                matches!(p.environment, EnvironmentCondition::Exact { .. })
                    && matches!(&p.git_ref, RefCondition::Exact(r) if r.starts_with("refs/heads/") || r.starts_with("refs/tags/"))
                    && p.triggers.is_empty()
            });
            if !reaches {
                return Err("oidc-protected-environment");
            }
        }
    }
    Ok((identity, environment))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// For sets that pass the link rules: never ambiguous, the same answer as an independent
    /// version of the rules, removing a policy never turns a refusal into access or changes
    /// the identity, and a match on a protected environment always has the properties of step 6.
    #[test]
    fn a_valid_set_is_never_ambiguous_and_removing_a_policy_never_adds_access(
        policies in prop::collection::vec(policy_strategy(), 0..7),
        case in token_strategy(),
        protected in any::<bool>(),
    ) {
        let fx = world_of(&policies, protected, true);
        prop_assert!(check_links(&fx.data).is_empty());
        let claims = claims_of(&case);
        let got = fx.run(&claims);
        prop_assert!(!matches!(got, Err(TokenRefusal::Ambiguous(_))), "{got:?}");
        // The same answer as the plain version.
        match (&got, oracle(&fx, &case)) {
            (Ok(m), Ok((identity, environment))) => {
                prop_assert_eq!(m.identity, identity);
                prop_assert_eq!(&m.context.environment, &environment);
            }
            (Err(e), Err(k)) => prop_assert_eq!(e.key(), k),
            (g, o) => prop_assert!(false, "{g:?} against {o:?}"),
        }
        // A match on a protected environment is one that step 6 allows.
        if let Ok(m) = &got {
            if let Some(e) = &m.context.environment {
                if fx.data.is_protected("web", e.as_str()) {
                    let ok = fx.data.trust.values().any(|p| {
                        reaches_protected_environment(p)
                            && matches!(&p.environment, EnvironmentCondition::Exact { environment, .. } if environment == e)
                            && matches!(&p.git_ref, RefCondition::Exact(r) if r == case.git_ref)
                            && ["push", "workflow_dispatch"].contains(&case.trigger)
                    });
                    prop_assert!(ok, "{m:?}");
                }
            }
        }
        // Removing any policy.
        for removed in fx.data.trust.keys().copied().collect::<Vec<_>>() {
            let mut less = Fx { data: fx.data.clone(), row: fx.row.clone() };
            less.data.trust.remove(&removed);
            let after = less.run(&claims);
            match (&got, &after) {
                (Err(_), Ok(m)) => prop_assert!(false, "a refusal became access: {m:?}"),
                (Ok(before), Ok(now)) => {
                    prop_assert_eq!(before.identity, now.identity);
                    prop_assert_eq!(&before.context, &now.context);
                }
                _ => {}
            }
        }
    }

    /// For any set, valid or not: the results of the matching policies differ exactly when the
    /// token is refused as ambiguous.
    #[test]
    fn differing_results_are_always_ambiguous_and_only_they(
        policies in prop::collection::vec(policy_strategy(), 1..7),
        case in token_strategy(),
        protected in any::<bool>(),
    ) {
        let fx = world_of(&policies, protected, false);
        let got = fx.run(&claims_of(&case));
        match oracle(&fx, &case) {
            Err("oidc-ambiguous") => prop_assert!(matches!(got, Err(TokenRefusal::Ambiguous(_))), "{got:?}"),
            _ => prop_assert!(!matches!(got, Err(TokenRefusal::Ambiguous(_))), "{got:?}"),
        }
    }
}

#[test]
fn a_policy_of_another_mapping_or_issuer_never_matches() {
    // The token is of repository 74. A policy that would match it, but belongs to the mapping
    // 75 of the same issuer, or to 74 of another issuer, is not looked at.
    let mut fx = Fx::new();
    fx.data
        .repositories
        .insert((fx.row.id, "75".to_owned()), t::mapping(fx.row.id, "75"));
    let mut elsewhere = pol(1, A);
    elsewhere.external_id = "75".to_owned();
    fx = fx.policy(elsewhere);
    let TokenRefusal::NoPolicy(misses) = refused(fx.run(&claims())) else {
        panic!("matched a policy of another mapping");
    };
    assert!(misses.is_empty());
    let mut other_issuer = pol(2, A);
    other_issuer.issuer_id = id(0x67);
    let fx = Fx::new().policy(other_issuer);
    assert_eq!(refused(fx.run(&claims())), TokenRefusal::NoPolicy(vec![]));
}

#[test]
fn the_time_limits_of_the_token_hold_at_the_second_with_the_issuers_limits() {
    // The issuer's skew is 60 and its maximum age 900. The token: issued at now_i(), expires at
    // now_i() + 600.
    let fx = Fx::new().policy(pol(1, A));
    let c = claims();
    // Expiry: refused once now minus the skew reaches exp.
    ok(fx.run_at(&c, now_i() + 659));
    assert_eq!(key(fx.run_at(&c, now_i() + 660)), "oidc-token-too-old");
    assert_eq!(key(fx.run_at(&c, now_i() + 5000)), "oidc-token-too-old");
    // Age: with a long lifetime, refused after more than 900 seconds since iat.
    let long = claims().raw("exp", &(now_i() + 5000).to_string());
    ok(fx.run_at(&long, now_i() + 900));
    assert_eq!(key(fx.run_at(&long, now_i() + 901)), "oidc-token-too-old");
    // The issuer's own limits count: a skew of 10 and an age of 100.
    let tight = Fx::new().policy(pol(1, A)).issuer(|i| {
        i.skew = 10;
        i.max_token_age = 100;
    });
    let at = |claims: &Claims, now: i64| {
        decide_token(
            &tight.data,
            &tight.row,
            &verified(&issuer_row(false), claims),
            now,
        )
    };
    ok(at(&long, now_i() + 100));
    assert_eq!(key(at(&long, now_i() + 101)), "oidc-token-too-old");
    ok(at(&c, now_i() + 100));
    assert_eq!(key(at(&c, now_i() + 610)), "oidc-token-too-old");
    // It comes before everything else: an unmapped repository on an old token is "too old".
    let unmapped = claims().text("repository_id", "75");
    assert_eq!(
        key(fx.run_at(&unmapped, now_i() + 660)),
        "oidc-token-too-old"
    );
    ok(fx.run_at(&c, now_i()));
    // Before the issue time is no reason: the verifier checks it, the read does not.
    // A token from the future, by the issuer's skew of 60: refused with its own reason.
    ok(fx.run_at(&c, now_i() - 60));
    assert_eq!(key(fx.run_at(&c, now_i() - 61)), "oidc-token-not-yet-valid");
    assert_eq!(
        key(fx.run_at(&c, now_i() - 10_000)),
        "oidc-token-not-yet-valid"
    );
    // A clock before 1970 refuses, even for a token that is old enough to look fine at time 0.
    let early = claims().raw("iat", "10").raw("exp", "100");
    let early_token = {
        let issuer = TokenIssuer::from_row(&fx.row).unwrap();
        crate::access::oidc::token_testing::verify_str_at(
            &issuer,
            &crate::access::oidc::token_testing::sign(
                crate::access::oidc::token_testing::Alg::Es256,
                &early,
            ),
            50,
        )
        .unwrap()
    };
    ok(decide_token(&fx.data, &fx.row, &early_token, 50));
    assert_eq!(
        key(decide_token(&fx.data, &fx.row, &early_token, -5)),
        "oidc-token-not-yet-valid"
    );
    assert_eq!(key(fx.run_at(&c, -5)), "oidc-token-not-yet-valid");
    assert_eq!(key(fx.run_at(&c, i64::MIN)), "oidc-token-not-yet-valid");
    assert_eq!(
        TokenRefusal::TokenNotYetValid.to_string(),
        "the token is not valid yet: check the clock of this server"
    );
}
