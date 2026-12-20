//! Tests of the job-token operations (ADR 0027): issuers, repository mappings, trust policies,
//! job identities, the protection of environments and the lists. What they check: one audit
//! entry and one generation per change, nothing written on a refusal, the removal rules, the
//! limits at their edge, the refusals while sealed or after a failed check, and that what is
//! written is loaded again unchanged.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]

use std::collections::BTreeSet;
use std::fmt::Debug;

use proptest::prelude::*;
use seraf_auth::audit::Actor;
use seraf_core::{
    EnvironmentName, IdentityId, IdentityKind, IdentityName, OidcIssuerName, OidcPresetName,
    RepositorySlug,
};
use seraf_oidc::{Algorithm, ClaimMap, Field, IssuerRules, Presence};

use super::removal_tests::state_sql;
use super::testing::{self as t};
use super::tests::{World, at_rest, fail, is_failed, open, pass, report};
use super::{
    EnvironmentCondition, IssuerKeys, MAX_OIDC_ISSUERS, MAX_OIDC_POLICIES, MAX_OIDC_REPOSITORIES,
    OidcError, OidcIssuerChange, OidcIssuerSpec, OidcRepositorySpec, OidcTrustId, OidcTrustSpec,
    PinnedKeys, RefCondition, RepositoryRow, StepCondition, TrustConditions, TrustRow,
};
use crate::access::{AccessError, IdentityStatus, Rule};
use crate::kdf::KdfParams;
use crate::keystore::now;
use crate::lifecycle::MAX_EXPIRY_SECS;
use crate::recovery::RecoveryKey;
use crate::store::Store;

const GITHUB: &str = "https://token.actions.githubusercontent.com";
/// A key set with one key, for the pins. Its key id and coordinates must show up nowhere.
const KID: &str = "pinned-key-marker";
const X: &str = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY";

fn jwks() -> Vec<u8> {
    format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"{KID}","x":"{X}","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}}]}}"#
    )
    .into_bytes()
}

fn c() -> Actor {
    Actor::Container
}

fn ident(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

fn issuer(s: &str) -> OidcIssuerName {
    OidcIssuerName::new(s).unwrap()
}

fn slug(s: &str) -> RepositorySlug {
    RepositorySlug::new(s).unwrap()
}

fn envname(s: &str) -> EnvironmentName {
    EnvironmentName::new(s).unwrap()
}

fn rules(url: &str) -> IssuerRules {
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
    IssuerRules::new(url, "https://seraf.example", &[Algorithm::Rs256], map).unwrap()
}

fn issuer_spec(name: &str, url: &str) -> OidcIssuerSpec {
    OidcIssuerSpec {
        name: issuer(name),
        preset: Some(OidcPresetName::new("github-actions").unwrap()),
        rules: rules(url),
        keys: IssuerKeys::Fetched {
            allow_private: false,
        },
        triggers: t::triggers(&["push", "workflow_dispatch"]),
    }
}

/// An issuer that maps the repository and the ref only (no owner, environment, step or trigger).
fn narrow_spec(name: &str, url: &str, owner: bool) -> OidcIssuerSpec {
    let mut map = ClaimMap::new("rid").unwrap();
    if owner {
        map = map.with(Field::Owner, "oid", Presence::Required).unwrap();
    }
    map = map.with(Field::Ref, "ref", Presence::Required).unwrap();
    OidcIssuerSpec {
        rules: IssuerRules::new(url, "aud", &[Algorithm::Rs256], map).unwrap(),
        triggers: BTreeSet::new(),
        ..issuer_spec(name, url)
    }
}

fn repo_spec(issuer_name: &str, external: &str, repository: &str) -> OidcRepositorySpec {
    OidcRepositorySpec {
        issuer: issuer(issuer_name),
        external_id: external.to_owned(),
        owner_id: Some("65".to_owned()),
        repository: slug(repository),
    }
}

fn exact(git_ref: &str) -> TrustConditions {
    TrustConditions {
        git_ref: RefCondition::Exact(git_ref.to_owned()),
        environment: EnvironmentCondition::Any,
        step: None,
        extra_triggers: BTreeSet::new(),
    }
}

fn spec(identity: &str, conditions: TrustConditions) -> OidcTrustSpec {
    OidcTrustSpec {
        issuer: issuer("github"),
        external_id: "74".to_owned(),
        identity: ident(identity),
        conditions,
    }
}

// ---- the store and what it wrote ----

fn fresh() -> World {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    let store = Store::open(&path).unwrap();
    store
        .initialize(
            &pass(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    World { dir, path, store }
}

/// A store with the issuer `github`, the mapping of repository id 74 to `web`, and the job
/// identity `web-deploy`, all made through the operations.
fn world() -> World {
    let w = fresh();
    let s = &w.store;
    s.add_oidc_issuer_as(&c(), &issuer_spec("github", GITHUB))
        .unwrap();
    s.add_oidc_repository_as(&c(), &repo_spec("github", "74", "web"))
        .unwrap();
    s.create_job_identity_as(&c(), &ident("web-deploy"), None)
        .unwrap();
    w
}

/// Stops the server and starts it again on the same files.
fn restarted(w: World) -> World {
    drop(w.store);
    let store = open(&w.path);
    World { store, ..w }
}

fn generation(store: &Store) -> u64 {
    store.ready().unwrap().generation
}

fn audit_len(store: &Store) -> usize {
    store.audit_events(100_000).unwrap().len()
}

fn last_audit(store: &Store) -> crate::AuditEvent {
    store.audit_events(1).unwrap().remove(0)
}

/// Everything a change writes: the rows, the integrity row and the number of audit entries.
fn marks(store: &Store) -> (String, usize) {
    (state_sql(store), audit_len(store))
}

/// Runs a change that must succeed: one more generation, one more audit entry, `action`.
fn one_entry<T>(w: &World, action: &str, f: impl FnOnce(&Store) -> Result<T, AccessError>) -> T {
    let (g, n) = (generation(&w.store), audit_len(&w.store));
    let value = f(&w.store).unwrap();
    assert_eq!(generation(&w.store), g + 1, "{action}: generation");
    assert_eq!(audit_len(&w.store), n + 1, "{action}: audit entries");
    let entry = last_audit(&w.store);
    assert_eq!(entry.action, action);
    assert_eq!(entry.actor, "container");
    value
}

/// Runs a request that changes nothing and succeeds: no byte and no audit entry changes.
fn nothing_changes<T>(w: &World, f: impl FnOnce(&Store) -> Result<T, AccessError>) -> T {
    let before = marks(&w.store);
    let value = f(&w.store).unwrap();
    assert_eq!(marks(&w.store), before);
    value
}

/// Runs a request that must be refused: the generation, the audit log and every row stay.
fn refused<T: Debug>(w: &World, f: impl FnOnce(&Store) -> Result<T, AccessError>) -> AccessError {
    let before = marks(&w.store);
    let error = f(&w.store).unwrap_err();
    assert_eq!(marks(&w.store), before, "a refusal wrote something");
    error
}

fn oidc_error<T: Debug>(w: &World, f: impl FnOnce(&Store) -> Result<T, AccessError>) -> OidcError {
    match refused(w, f) {
        AccessError::Oidc(e) => e,
        other => panic!("not a job-token refusal: {other:?}"),
    }
}

fn add_policy(w: &World, identity: &str, conditions: TrustConditions) -> OidcTrustId {
    let (id, added) = w
        .store
        .add_oidc_trust_as(&c(), &spec(identity, conditions))
        .unwrap();
    assert!(added);
    id
}

fn trust_ids(store: &Store) -> Vec<OidcTrustId> {
    store
        .list_oidc_trust(None)
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect()
}

// ---- every change: one entry, one generation ----

#[test]
fn every_change_adds_one_entry_and_one_generation() {
    let w = fresh();
    let s = &w.store;
    one_entry(&w, "oidc.issuer.add", |s| {
        s.add_oidc_issuer_as(&c(), &issuer_spec("github", GITHUB))
    });
    one_entry(&w, "oidc.issuer.update", |s| {
        s.update_oidc_issuer_as(
            &c(),
            &issuer("github"),
            &OidcIssuerChange {
                audience: Some("https://other.example".to_owned()),
                max_token_age: Some(600),
                ..OidcIssuerChange::default()
            },
        )
    });
    one_entry(&w, "oidc.issuer.update", |s| {
        s.set_oidc_issuer_enabled_as(&c(), &issuer("github"), false)
    });
    one_entry(&w, "oidc.issuer.update", |s| {
        s.set_oidc_issuer_enabled_as(&c(), &issuer("github"), true)
    });
    one_entry(&w, "oidc.map.add", |s| {
        s.add_oidc_repository_as(&c(), &repo_spec("github", "74", "web"))
    });
    let at = now() + 86_400;
    one_entry(&w, "identity.create", |s| {
        s.create_job_identity_as(&c(), &ident("web-deploy"), Some(at))
    });
    let id = one_entry(&w, "oidc.trust.add", |s| {
        s.add_oidc_trust_as(&c(), &spec("web-deploy", exact("refs/heads/main")))
    })
    .0;
    s.revoke_identity_as(&c(), &ident("web-deploy")).unwrap();
    let plan = s
        .plan_job_identity_reinstatement(&ident("web-deploy"))
        .unwrap();
    one_entry(&w, "identity.reinstate", |s| {
        s.reinstate_job_identity_as(&c(), &ident("web-deploy"), &plan)
    });
    one_entry(&w, "oidc.trust.rm", |s| s.remove_oidc_trust_as(&c(), id));
    one_entry(&w, "oidc.map.rm", |s| {
        s.remove_oidc_repository_as(&c(), &issuer("github"), "74")
    });
    one_entry(&w, "oidc.issuer.rm", |s| {
        s.remove_oidc_issuer_as(&c(), &issuer("github"))
    });
    // A job identity made with the operations is a job with no certificate.
    let info = s
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name.as_str() == "web-deploy")
        .unwrap();
    assert_eq!(info.kind, IdentityKind::Job);
    assert_eq!(info.status, IdentityStatus::Active);
    assert_eq!(info.expires_at, Some(at));
    assert_eq!(info.certificate_serial, None);
    assert!(report(s).is_ok());
    let w = restarted(w);
    assert!(w.store.list_oidc_issuers().unwrap().is_empty());
}

#[test]
fn a_request_that_changes_nothing_writes_nothing() {
    let w = world();
    add_policy(&w, "web-deploy", exact("refs/heads/main"));
    assert!(!nothing_changes(&w, |s| s.add_oidc_repository_as(
        &c(),
        &repo_spec("github", "74", "web")
    )));
    let (_, added) = nothing_changes(&w, |s| {
        s.add_oidc_trust_as(&c(), &spec("web-deploy", exact("refs/heads/main")))
    });
    assert!(!added);
    assert!(!nothing_changes(&w, |s| s.update_oidc_issuer_as(
        &c(),
        &issuer("github"),
        &OidcIssuerChange::default()
    )));
    assert!(!nothing_changes(&w, |s| s.set_oidc_issuer_enabled_as(
        &c(),
        &issuer("github"),
        true
    )));
    assert!(!nothing_changes(&w, |s| s
        .protect_environment_as(&c(), &slug("web"), &envname("production"), false)
        .map(|p| p.changed)));
    // The same audience again is no change either.
    assert!(!nothing_changes(&w, |s| s.update_oidc_issuer_as(
        &c(),
        &issuer("github"),
        &OidcIssuerChange {
            audience: Some("https://seraf.example".to_owned()),
            skew: Some(60),
            algorithms: Some(vec![Algorithm::Rs256]),
            ..OidcIssuerChange::default()
        }
    )));
}

#[test]
fn issuer_refusals_name_what_to_do_and_write_nothing() {
    let w = world();
    let error = |f: &dyn Fn(&Store) -> Result<(), AccessError>| oidc_error(&w, f);
    // The name and the url are taken.
    let e = error(&|s| {
        s.add_oidc_issuer_as(&c(), &issuer_spec("github", "https://other.example"))
            .map(drop)
    });
    assert_eq!(e, OidcError::IssuerExists(issuer("github")));
    assert_eq!(
        e.to_string(),
        "issuer github exists already: change it with `serafd oidc issuer set github ...`"
    );
    let e = error(&|s| {
        s.add_oidc_issuer_as(&c(), &issuer_spec("other", GITHUB))
            .map(drop)
    });
    assert_eq!(e, OidcError::IssuerUrlTaken(issuer("github")));
    // Texts that the token check could never match.
    for url in [
        "http://ci.example",
        "https://",
        "https:///x",
        "https://a.example/x y",
        "https://u@a.example",
        "https://a.example/?q",
    ] {
        let e = error(&|s| {
            s.add_oidc_issuer_as(&c(), &issuer_spec("bad", url))
                .map(drop)
        });
        assert!(
            matches!(e, OidcError::InvalidIssuer { field: "url", .. }),
            "{url}: {e:?}"
        );
    }
    // Keys that are not a key set.
    let mut bad = issuer_spec("pinned", "https://pinned.example");
    bad.keys = IssuerKeys::Pinned(PinnedKeys::new(b"not json"));
    let e = error(&|s| s.add_oidc_issuer_as(&c(), &bad).map(drop));
    assert!(matches!(e, OidcError::Keys(_)), "{e:?}");
    assert!(e.to_string().contains("JWKS"));
    // An update that the rules refuse.
    for (change, field) in [
        (
            OidcIssuerChange {
                algorithms: Some(vec![]),
                ..OidcIssuerChange::default()
            },
            "algorithms",
        ),
        (
            OidcIssuerChange {
                skew: Some(301),
                ..OidcIssuerChange::default()
            },
            "skew",
        ),
        (
            OidcIssuerChange {
                max_token_age: Some(0),
                ..OidcIssuerChange::default()
            },
            "age",
        ),
        (
            OidcIssuerChange {
                max_lifetime: Some(8 * 86_400),
                ..OidcIssuerChange::default()
            },
            "lifetime",
        ),
        (
            OidcIssuerChange {
                audience: Some("two words".to_owned()),
                ..OidcIssuerChange::default()
            },
            "audience",
        ),
        (
            OidcIssuerChange {
                keys: Some(IssuerKeys::Pinned(PinnedKeys::new(b"{}"))),
                ..OidcIssuerChange::default()
            },
            "keys",
        ),
    ] {
        let e = error(&|s| {
            s.update_oidc_issuer_as(&c(), &issuer("github"), &change)
                .map(drop)
        });
        assert!(
            matches!(
                e,
                OidcError::Rules(_) | OidcError::Keys(_) | OidcError::InvalidIssuer { .. }
            ),
            "{field}: {e:?}"
        );
    }
    let e = error(&|s| {
        s.update_oidc_issuer_as(&c(), &issuer("nope"), &OidcIssuerChange::default())
            .map(drop)
    });
    assert_eq!(e, OidcError::NoSuchIssuer(issuer("nope")));
    // It still has a repository.
    let e = error(&|s| s.remove_oidc_issuer_as(&c(), &issuer("github")));
    assert_eq!(
        e.to_string(),
        "issuer github still has 1 repository: remove them first (`serafd oidc repo ls`)"
    );
}

#[test]
fn an_issuer_with_pinned_keys_never_puts_them_in_the_audit_log() {
    let w = fresh();
    let mut pinned = issuer_spec("pinned", "https://pinned.example");
    pinned.keys = IssuerKeys::Pinned(PinnedKeys::new(&jwks()));
    let row = w.store.add_oidc_issuer_as(&c(), &pinned).unwrap();
    let again = OidcIssuerChange {
        keys: Some(IssuerKeys::Fetched {
            allow_private: false,
        }),
        ..OidcIssuerChange::default()
    };
    w.store
        .update_oidc_issuer_as(&c(), &issuer("pinned"), &again)
        .unwrap();
    let back = OidcIssuerChange {
        keys: Some(IssuerKeys::Pinned(PinnedKeys::new(&jwks()))),
        ..OidcIssuerChange::default()
    };
    w.store
        .update_oidc_issuer_as(&c(), &issuer("pinned"), &back)
        .unwrap();
    for event in w.store.audit_events(100).unwrap() {
        assert!(!event.detail.contains(KID), "{}", event.detail);
        assert!(!event.detail.contains(X), "{}", event.detail);
    }
    let fingerprint = PinnedKeys::new(&jwks()).fingerprint();
    assert!(last_audit(&w.store).detail.contains(&fingerprint));
    assert_eq!(row.keys, pinned.keys);
    // The pinned set survives a reopen byte for byte.
    let reopened = restarted(w).store;
    let listed = reopened.list_oidc_issuers().unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].verified);
    assert_eq!(
        listed[0].issuer.keys,
        IssuerKeys::Pinned(PinnedKeys::new(&jwks()))
    );
}

#[test]
fn an_issuer_can_change_only_what_may_change() {
    let w = world();
    let before = w.store.list_oidc_issuers().unwrap().remove(0).issuer;
    assert!(
        w.store
            .update_oidc_issuer_as(
                &c(),
                &issuer("github"),
                &OidcIssuerChange {
                    audience: Some("https://new.example".to_owned()),
                    algorithms: Some(vec![Algorithm::Es256, Algorithm::Rs256]),
                    skew: Some(120),
                    max_token_age: Some(300),
                    max_lifetime: Some(3600),
                    ..OidcIssuerChange::default()
                },
            )
            .unwrap()
    );
    let after = w.store.list_oidc_issuers().unwrap().remove(0).issuer;
    assert_eq!(after.audience, "https://new.example");
    assert_eq!(after.algorithms, 3);
    assert_eq!(
        (after.skew, after.max_token_age, after.max_lifetime),
        (120, 300, 3600)
    );
    assert!(after.updated_at >= before.updated_at);
    // Name, url, preset, claim map, triggers and creation time are as they were.
    assert_eq!(
        (
            &after.name,
            &after.url,
            &after.preset,
            &after.claims,
            &after.triggers,
            after.created_at,
            after.id
        ),
        (
            &before.name,
            &before.url,
            &before.preset,
            &before.claims,
            &before.triggers,
            before.created_at,
            before.id
        )
    );
}

// ---- repository mappings ----

#[test]
fn repository_mapping_rules() {
    let w = world();
    let s = &w.store;
    s.add_oidc_issuer_as(&c(), &narrow_spec("plain", "https://plain.example", false))
        .unwrap();
    // The same id for another repository, or with another owner, is refused.
    let e = oidc_error(&w, |s| {
        s.add_oidc_repository_as(&c(), &repo_spec("github", "74", "other"))
    });
    assert_eq!(
        e,
        OidcError::RepositoryMapped {
            issuer: issuer("github"),
            external_id: "74".to_owned(),
            repository: slug("web"),
        }
    );
    assert_eq!(
        e.to_string(),
        "id 74 of issuer github is mapped to web already: if that is wrong, remove it with `serafd oidc repo rm web --issuer github` and add it again"
    );
    let mut other_owner = repo_spec("github", "74", "web");
    other_owner.owner_id = Some("66".to_owned());
    let e = oidc_error(&w, |s| s.add_oidc_repository_as(&c(), &other_owner));
    assert!(matches!(e, OidcError::RepositoryMapped { .. }));
    // The owner id goes with the issuer's owner claim.
    let mut none = repo_spec("github", "75", "web");
    none.owner_id = None;
    assert_eq!(
        oidc_error(&w, |s| s.add_oidc_repository_as(&c(), &none)),
        OidcError::OwnerRequired(issuer("github"))
    );
    none.owner_id = Some(String::new());
    assert_eq!(
        oidc_error(&w, |s| s.add_oidc_repository_as(&c(), &none)),
        OidcError::OwnerRequired(issuer("github"))
    );
    let with_owner = repo_spec("plain", "75", "web");
    let e = oidc_error(&w, |s| s.add_oidc_repository_as(&c(), &with_owner));
    assert_eq!(e, OidcError::OwnerNotMapped(issuer("plain")));
    let mut no_owner = repo_spec("plain", "75", "web");
    no_owner.owner_id = None;
    assert!(s.add_oidc_repository_as(&c(), &no_owner).unwrap());
    // Texts and a missing issuer.
    for bad in ["", "with space", &"9".repeat(256)] {
        let e = oidc_error(&w, |s| {
            s.add_oidc_repository_as(&c(), &repo_spec("github", bad, "web"))
        });
        assert!(matches!(e, OidcError::InvalidRepository { .. }), "{bad:?}");
    }
    let e = oidc_error(&w, |s| {
        s.add_oidc_repository_as(&c(), &repo_spec("nope", "1", "web"))
    });
    assert_eq!(e, OidcError::NoSuchIssuer(issuer("nope")));
    // Removal.
    let e = oidc_error(&w, |s| {
        s.remove_oidc_repository_as(&c(), &issuer("github"), "999")
    });
    assert_eq!(
        e,
        OidcError::NoSuchRepository {
            issuer: issuer("github"),
            external_id: "999".to_owned()
        }
    );
    add_policy(&w, "web-deploy", exact("refs/heads/main"));
    add_policy(&w, "web-deploy", exact("refs/heads/dev"));
    let e = oidc_error(&w, |s| {
        s.remove_oidc_repository_as(&c(), &issuer("github"), "74")
    });
    assert_eq!(
        e.to_string(),
        "web still has 2 policies: remove them first (`serafd oidc trust ls`)"
    );
    s.remove_oidc_repository_as(&c(), &issuer("plain"), "75")
        .unwrap();
}

#[test]
fn the_last_seen_name_is_read_apart_and_escaped_on_every_read() {
    let w = world();
    let s = &w.store;
    let rows = s.list_oidc_repositories().unwrap();
    assert_eq!((rows[0].seen_name.clone(), rows[0].seen_at), (None, None));
    // 4b writes it with a plain update, outside the MAC; a writer of the volume may write
    // anything. Control characters, a backslash and a long text.
    let hostile = format!("octo/\u{1b}[31mweb\\u{{41}}\u{202e}\n{}", "x".repeat(400));
    s.with_conn_raw(|c| {
        c.execute(
            "UPDATE oidc_repositories SET seen_name = ?1, seen_at = 1234",
            [hostile.as_str()],
        )
        .unwrap();
    });
    let before = generation(s);
    let row = s.list_oidc_repositories().unwrap().remove(0);
    assert_eq!(row.seen_at, Some(1234));
    let shown = row.seen_name.unwrap();
    assert!(shown.is_ascii());
    assert!(!shown.contains('\u{1b}') && !shown.contains('\n'));
    assert!(
        shown.starts_with("octo/\\u{1b}[31mweb\\u{5c}u{41}"),
        "{shown}"
    );
    assert!(shown.ends_with(seraf_oidc::CUT_MARK));
    // It is not part of the data: nothing changed, the check passes, and a change leaves it be.
    assert_eq!(generation(s), before);
    assert!(report(s).is_ok());
    s.add_oidc_repository_as(&c(), &repo_spec("github", "75", "web"))
        .unwrap();
    let rows = s.list_oidc_repositories().unwrap();
    assert_eq!(rows[0].seen_at, Some(1234));
    assert_eq!(rows[1].seen_at, None);
    // A name that is not text at all is not shown, and nothing fails.
    s.with_conn_raw(|c| {
        c.execute(
            "UPDATE oidc_repositories SET seen_name = CAST(X'ff' AS TEXT) WHERE external_id = '74'",
            [],
        )
        .unwrap();
    });
    assert_eq!(s.list_oidc_repositories().unwrap().len(), 2);
}

// ---- trust policies ----

#[test]
fn trust_refusals() {
    let w = world();
    let s = &w.store;
    s.add_oidc_issuer_as(&c(), &narrow_spec("plain", "https://plain.example", true))
        .unwrap();
    s.add_oidc_repository_as(&c(), &repo_spec("plain", "9", "web"))
        .unwrap();
    s.create_identity_as(&c(), &ident("web-runner"), IdentityKind::Runner)
        .unwrap();
    let main = add_policy(&w, "web-deploy", exact("refs/heads/main"));
    let plain = |conditions: TrustConditions| OidcTrustSpec {
        issuer: issuer("plain"),
        external_id: "9".to_owned(),
        identity: ident("web-deploy"),
        conditions,
    };
    let env_prod = |claim: &str, env: &str| EnvironmentCondition::Exact {
        claim: claim.to_owned(),
        environment: envname(env),
    };
    let add = |sp: &OidcTrustSpec| {
        let sp = sp.clone();
        move |s: &Store| s.add_oidc_trust_as(&c(), &sp)
    };
    // Neither a ref nor an environment.
    for environment in [EnvironmentCondition::Any, EnvironmentCondition::Absent] {
        let mut conditions = exact("refs/heads/x");
        conditions.git_ref = RefCondition::NotNamed;
        conditions.environment = environment;
        let e = oidc_error(&w, add(&spec("web-deploy", conditions)));
        assert_eq!(e, OidcError::NoRefOrEnvironment);
        assert_eq!(
            e.to_string(),
            "say which jobs: add --branch, --tag or --env, or --any-ref to allow every branch and tag"
        );
    }
    // The target is not a job identity, or no identity.
    let e = oidc_error(&w, add(&spec("web-runner", exact("refs/heads/x"))));
    assert_eq!(
        e.to_string(),
        "web-runner is not a job identity: create one with `serafd identity add NAME --job`"
    );
    assert!(matches!(
        refused(&w, add(&spec("ghost", exact("refs/heads/x")))),
        AccessError::NoSuchIdentity
    ));
    // The repository is not mapped, or the issuer is unknown.
    let mut unmapped = spec("web-deploy", exact("refs/heads/x"));
    unmapped.external_id = "8".to_owned();
    assert!(matches!(
        oidc_error(&w, add(&unmapped)),
        OidcError::RepositoryNotMapped { .. }
    ));
    unmapped.issuer = issuer("nope");
    assert_eq!(
        oidc_error(&w, add(&unmapped)),
        OidcError::NoSuchIssuer(issuer("nope"))
    );
    // Conditions on claims the issuer does not map.
    let mut c1 = exact("refs/heads/x");
    c1.environment = env_prod("Production", "production");
    let mut c2 = exact("refs/heads/x");
    c2.step = Some(StepCondition::Exact("w.yml@refs/heads/x".to_owned()));
    let mut c3 = exact("refs/heads/x");
    c3.extra_triggers = t::triggers(&["release"]);
    let mut c4 = exact("refs/heads/x");
    c4.environment = EnvironmentCondition::Absent;
    for (conditions, field) in [
        (c1, Field::Environment),
        (c2, Field::Step),
        (c3, Field::Trigger),
        (c4, Field::Environment),
    ] {
        let e = oidc_error(&w, add(&plain(conditions)));
        assert_eq!(
            e,
            OidcError::ClaimNotMapped {
                issuer: issuer("plain"),
                field
            }
        );
    }
    // Texts that no token could match, or that a load would refuse.
    for bad in [
        RefCondition::Exact("heads/main".to_owned()),
        RefCondition::Exact("refs/heads/a b".to_owned()),
        RefCondition::Exact("refs/heads/a..b".to_owned()),
        RefCondition::Exact("refs/heads/\u{7}".to_owned()),
        RefCondition::Exact("refs/heads/".to_owned()),
        RefCondition::Exact(format!("refs/heads/{}", "a".repeat(502))),
        RefCondition::Prefix("refs/heads/x".to_owned()),
        RefCondition::Prefix("refs/heads/".to_owned()),
        RefCondition::Prefix("refs/other/x/".to_owned()),
    ] {
        let mut conditions = exact("refs/heads/x");
        conditions.git_ref = bad.clone();
        let e = oidc_error(&w, add(&spec("web-deploy", conditions)));
        assert!(matches!(e, OidcError::InvalidCondition { .. }), "{bad:?}");
    }
    for (environment, step, triggers) in [
        (env_prod("", "production"), None, 0),
        (env_prod(" lead", "production"), None, 0),
        (env_prod("a\nb", "production"), None, 0),
        (
            EnvironmentCondition::Any,
            Some(StepCondition::Prefix("deploy.yml".to_owned())),
            0,
        ),
        (
            EnvironmentCondition::Any,
            Some(StepCondition::Exact(String::new())),
            0,
        ),
        (EnvironmentCondition::Any, None, 33),
    ] {
        let mut conditions = exact("refs/heads/x");
        conditions.environment = environment;
        conditions.step = step;
        conditions.extra_triggers = (0..triggers)
            .map(|n| seraf_core::OidcTrigger::new(format!("e{n}")).unwrap())
            .collect();
        let e = oidc_error(&w, add(&spec("web-deploy", conditions)));
        assert!(matches!(e, OidcError::InvalidCondition { .. }), "{e:?}");
    }
    // Removal.
    let ghost = OidcTrustId::new(IdentityId::from_random([9; 16]));
    let e = oidc_error(&w, |s| s.remove_oidc_trust_as(&c(), ghost));
    assert_eq!(e, OidcError::NoSuchPolicy(ghost));
    assert!(e.to_string().contains("`serafd oidc trust ls`"));
    s.remove_oidc_trust_as(&c(), main).unwrap();
}

#[test]
fn a_protected_environment_needs_one_exact_ref_and_no_extra_trigger() {
    let w = world();
    let s = &w.store;
    s.protect_environment_as(&c(), &slug("web"), &envname("production"), true)
        .unwrap();
    let prod = |git_ref: RefCondition, triggers: &[&str]| TrustConditions {
        git_ref,
        environment: t::exact_env("Production EU", "production"),
        step: None,
        extra_triggers: t::triggers(triggers),
    };
    let expected = OidcError::ProtectedEnvironment {
        repository: slug("web"),
        environment: envname("production"),
    };
    for conditions in [
        prod(RefCondition::Any, &[]),
        prod(RefCondition::Prefix("refs/heads/rel/".to_owned()), &[]),
        prod(RefCondition::NotNamed, &[]),
        prod(
            RefCondition::Exact("refs/heads/main".to_owned()),
            &["release"],
        ),
    ] {
        let e = oidc_error(&w, |s| {
            s.add_oidc_trust_as(&c(), &spec("web-deploy", conditions.clone()))
        });
        assert_eq!(e, expected);
    }
    assert_eq!(
        expected.to_string(),
        "production of web is protected, so the policy must name it with --env and one exact --branch or --tag, without --allow-trigger"
    );
    // One exact ref is enough; a tag is a ref too.
    add_policy(
        &w,
        "web-deploy",
        prod(RefCondition::Exact("refs/tags/v1".to_owned()), &[]),
    );
    // Another environment of the same repository is not protected.
    let mut staging = prod(RefCondition::Any, &[]);
    staging.environment = t::exact_env("Staging", "staging");
    add_policy(&w, "web-deploy", staging);
}

#[test]
fn protecting_and_unprotecting_return_the_policies_it_matters_for() {
    let w = world();
    let s = &w.store;
    let prod_ref = |r: &str| TrustConditions {
        git_ref: RefCondition::Exact(r.to_owned()),
        environment: t::exact_env("Production", "production"),
        step: None,
        extra_triggers: BTreeSet::new(),
    };
    let fine = add_policy(&w, "web-deploy", prod_ref("refs/heads/main"));
    let mut with_trigger = prod_ref("refs/heads/rel");
    with_trigger.extra_triggers = t::triggers(&["release"]);
    let trigger = add_policy(&w, "web-deploy", with_trigger);
    let mut wide = prod_ref("x");
    wide.git_ref = RefCondition::Prefix("refs/heads/feat/".to_owned());
    let prefix = add_policy(&w, "web-deploy", wide);
    let mut any_env = prod_ref("refs/heads/nightly");
    any_env.environment = EnvironmentCondition::Any;
    let any = add_policy(&w, "web-deploy", any_env);
    // Another environment is not about production.
    let mut other = prod_ref("refs/heads/main");
    other.git_ref = RefCondition::Prefix("refs/heads/wip/".to_owned());
    other.environment = t::exact_env("Staging", "staging");
    add_policy(&w, "web-deploy", other);
    let outcome = one_entry(&w, "environment.protect", |s| {
        s.protect_environment_as(&c(), &slug("web"), &envname("production"), true)
    });
    assert!(outcome.changed);
    let mut ids: Vec<OidcTrustId> = outcome.affected.iter().map(|p| p.id).collect();
    ids.sort();
    let mut want = vec![trigger, prefix, any];
    want.sort();
    assert_eq!(ids, want);
    assert!(!ids.contains(&fine));
    assert_eq!(outcome.affected[0].repository, Some(slug("web")));
    assert_eq!(outcome.affected[0].identity, Some(ident("web-deploy")));
    let entry = last_audit(s);
    assert!(
        entry.detail.contains(&trigger.to_string()),
        "{}",
        entry.detail
    );
    assert!(entry.detail.contains(&prefix.to_string()));
    assert!(!entry.detail.contains(&fine.to_string()));
    // The old entry point still answers a bool.
    assert!(
        !s.set_environment_protected_as(&c(), &slug("web"), &envname("production"), true)
            .unwrap()
    );
    // Asking again names them again, and changes nothing.
    let again = nothing_changes(&w, |s| {
        s.protect_environment_as(&c(), &slug("web"), &envname("production"), true)
    });
    assert!(!again.changed);
    assert_eq!(again.affected.len(), 3);
    // Lifting the protection returns them again: they reach production again. The entry names
    // them.
    let off = one_entry(&w, "environment.unprotect", |s| {
        s.protect_environment_as(&c(), &slug("web"), &envname("production"), false)
    });
    let mut off_ids: Vec<OidcTrustId> = off.affected.iter().map(|p| p.id).collect();
    off_ids.sort();
    assert!(off.changed);
    assert_eq!(off_ids, want);
    let entry = last_audit(s);
    assert!(
        entry.detail.contains("no longer holds back"),
        "{}",
        entry.detail
    );
    for id in &want {
        assert!(entry.detail.contains(&id.to_string()));
    }
    assert!(!entry.detail.contains(&fine.to_string()));
    assert!(report(s).is_ok());
}

#[test]
fn an_overlap_names_the_other_policy_and_an_alias_is_refused() {
    let w = world();
    let s = &w.store;
    s.create_job_identity_as(&c(), &ident("other-job"), None)
        .unwrap();
    let main = add_policy(&w, "web-deploy", exact("refs/heads/rel/main"));
    // The same conditions for another identity: both would stop working.
    let e = oidc_error(&w, |s| {
        s.add_oidc_trust_as(&c(), &spec("other-job", exact("refs/heads/rel/main")))
    });
    assert_eq!(e, OidcError::PolicyConflict(main));
    assert_eq!(
        e.to_string(),
        format!(
            "policy {main} already covers some of these jobs with another result: remove it with `serafd oidc trust rm {main}`, or name a different branch or environment"
        )
    );
    // A prefix that covers the exact ref, a wider ref, and any ref.
    for git_ref in [
        RefCondition::Prefix("refs/heads/rel/".to_owned()),
        RefCondition::Any,
    ] {
        let mut conditions = exact("x");
        conditions.git_ref = git_ref;
        let e = oidc_error(&w, |s| {
            s.add_oidc_trust_as(&c(), &spec("other-job", conditions.clone()))
        });
        assert_eq!(e, OidcError::PolicyConflict(main));
    }
    // Another branch, or a step that cannot meet the other, does not overlap.
    add_policy(&w, "other-job", exact("refs/heads/dev"));
    // The same identity may overlap with itself when the result is the same.
    let mut broader = exact("x");
    broader.git_ref = RefCondition::Prefix("refs/heads/rel/".to_owned());
    add_policy(&w, "web-deploy", broader);
    // An environment result that differs is another result.
    let mut a = exact("refs/tags/v1");
    a.environment = t::exact_env("Production", "production");
    add_policy(&w, "web-deploy", a);
    let mut b = exact("refs/tags/v1");
    b.environment = EnvironmentCondition::Absent;
    add_policy(&w, "web-deploy", b);
    // One environment claim means one Seraf environment, whatever the refs.
    let mut alias = exact("refs/tags/other");
    alias.environment = t::exact_env("Production", "staging");
    let e = oidc_error(&w, |s| {
        s.add_oidc_trust_as(&c(), &spec("web-deploy", alias.clone()))
    });
    assert_eq!(
        e,
        OidcError::EnvironmentAlias {
            claim: "Production".to_owned(),
            environment: envname("production")
        }
    );
    assert!(report(s).is_ok());
}

#[test]
fn a_branch_with_other_letters_is_kept_byte_for_byte() {
    let w = world();
    let s = &w.store;
    s.create_job_identity_as(&c(), &ident("other-job"), None)
        .unwrap();
    let composed = "refs/heads/i\u{15f}";
    let decomposed = "refs/heads/is\u{327}";
    let cond = |r: &str| {
        let mut x = exact(r);
        x.environment = t::exact_env("Üretim EU", "production");
        x.step = Some(StepCondition::Prefix(
            "octo/web/.github/workflows/da\u{11f}\u{131}t.yml@".to_owned(),
        ));
        x
    };
    // No normalisation: the two spellings are two refs, so they do not overlap.
    let a = add_policy(&w, "web-deploy", cond(composed));
    let b = add_policy(&w, "other-job", cond(decomposed));
    let same_again = s
        .add_oidc_trust_as(&c(), &spec("web-deploy", cond(composed)))
        .unwrap();
    assert_eq!(same_again, (a, false));
    let check = |store: &Store| {
        let list = store.list_oidc_trust(None).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|p| p.verified));
        let get = |id| list.iter().find(|p| p.id == id).unwrap().policy.clone();
        assert_eq!(get(a).git_ref, RefCondition::Exact(composed.to_owned()));
        assert_eq!(get(b).git_ref, RefCondition::Exact(decomposed.to_owned()));
        assert_eq!(get(a).environment, t::exact_env("Üretim EU", "production"));
        assert_eq!(
            get(a).step,
            Some(StepCondition::Prefix(
                "octo/web/.github/workflows/da\u{11f}\u{131}t.yml@".to_owned()
            ))
        );
    };
    check(s);
    // Written, resealed and loaded again.
    drop(w.store);
    let reopened = open(&w.path);
    assert!(report(&reopened).is_ok());
    check(&reopened);
    // The audit entry shows the letters escaped, never raw.
    let detail = reopened
        .audit_events(100)
        .unwrap()
        .into_iter()
        .find(|e| e.action == "oidc.trust.add")
        .unwrap()
        .detail;
    assert!(detail.is_ascii(), "{detail}");
    assert!(detail.contains("\\u{15f}") || detail.contains("\\u{327}"));
}

// ---- job identities ----

#[test]
fn a_job_identity_has_a_valid_expiry_or_none() {
    let w = fresh();
    let s = &w.store;
    let t0 = now();
    for bad in [t0 - 10, t0, t0 + MAX_EXPIRY_SECS + 100, i64::MAX, i64::MIN] {
        let e = oidc_error(&w, |s| {
            s.create_job_identity_as(&c(), &ident("j"), Some(bad))
        });
        assert_eq!(e, OidcError::InvalidExpiry, "{bad}");
    }
    let near = t0 + 3600;
    s.create_job_identity_as(&c(), &ident("j"), Some(near))
        .unwrap();
    assert!(matches!(
        refused(&w, |s| s.create_job_identity_as(&c(), &ident("j"), None)),
        AccessError::IdentityExists
    ));
    // The limit is the same as for every other expiry.
    let at_max = t0 + MAX_EXPIRY_SECS - 5;
    s.create_job_identity_as(&c(), &ident("far"), Some(at_max))
        .unwrap();
    let info = s
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name.as_str() == "far")
        .unwrap();
    assert_eq!(
        (info.expires_at, info.status),
        (Some(at_max), IdentityStatus::Active)
    );
}

#[test]
fn the_other_paths_still_refuse_a_job_made_with_the_operations() {
    let w = world();
    let s = &w.store;
    assert!(matches!(
        refused(&w, |s| s.create_identity_as(
            &c(),
            &ident("again"),
            IdentityKind::Job
        )),
        AccessError::JobIdentity
    ));
    for kind in [IdentityKind::Runner, IdentityKind::Job] {
        assert!(matches!(
            refused(&w, |s| s.put_enrollment_token(
                &ident("web-deploy"),
                [5; 10],
                &[9; 32],
                kind,
                now(),
                now() + 900
            )),
            AccessError::JobIdentity
        ));
    }
    // Revoking keeps the job a job, with no certificate to revoke.
    s.revoke_identity_as(&c(), &ident("web-deploy")).unwrap();
    let info = s.list_identities().unwrap().remove(0);
    assert_eq!(
        (info.kind, info.status),
        (IdentityKind::Job, IdentityStatus::Revoked)
    );
    assert!(report(s).is_ok());
}

/// Sets the expiry of a job identity directly: no operation does it, an old or damaged row can
/// hold any value.
fn set_expiry(w: &World, name: &str, at: Option<i64>) {
    w.store.plant(|d| {
        for row in d.identities.values_mut() {
            if row.name.as_str() == name {
                row.expires_at = at;
            }
        }
    });
}

fn revoked_job_with_two_policies_and_two_rules() -> (World, OidcTrustId, OidcTrustId) {
    let w = world();
    let s = &w.store;
    let a = add_policy(&w, "web-deploy", exact("refs/heads/main"));
    let b = add_policy(&w, "web-deploy", exact("refs/heads/dev"));
    s.add_rule_as(&c(), &ident("web-deploy"), &Rule::Global)
        .unwrap();
    s.add_rule_as(
        &c(),
        &ident("web-deploy"),
        &Rule::Repository(crate::access::Pattern::Exact(slug("web"))),
    )
    .unwrap();
    set_expiry(&w, "web-deploy", Some(now() + 86_400));
    s.revoke_identity_as(&c(), &ident("web-deploy")).unwrap();
    (w, a, b)
}

#[test]
fn reinstating_shows_everything_that_becomes_live_and_is_audited() {
    let (w, a, b) = revoked_job_with_two_policies_and_two_rules();
    let s = &w.store;
    let plan = s
        .plan_job_identity_reinstatement(&ident("web-deploy"))
        .unwrap();
    let mut ids: Vec<OidcTrustId> = plan
        .policies
        .iter()
        .map(|p| OidcTrustId::new(p.policy.id))
        .collect();
    ids.sort();
    let mut want = vec![a, b];
    want.sort();
    assert_eq!(ids, want);
    assert_eq!(plan.rules.len(), 2);
    assert!(plan.expires_at.is_some());
    assert!(plan.policies.iter().all(|p| {
        p.issuer
            .as_ref()
            .is_some_and(|i| i.enabled && i.name == issuer("github"))
            && p.repository == Some(slug("web"))
    }));
    // The plan itself writes nothing.
    nothing_changes(&w, |s| {
        s.plan_job_identity_reinstatement(&ident("web-deploy"))
    });
    one_entry(&w, "identity.reinstate", |s| {
        s.reinstate_job_identity_as(&c(), &ident("web-deploy"), &plan)
    });
    let detail = last_audit(s).detail;
    assert!(
        detail.contains(&a.to_string()) && detail.contains(&b.to_string()),
        "{detail}"
    );
    assert!(detail.contains("2 rule(s)"), "{detail}");
    // Every rule is named, not only counted.
    for rule in s.list_rules(None).unwrap() {
        assert!(detail.contains(&rule.rule.to_string()), "{detail}");
    }
    let info = s.list_identities().unwrap().remove(0);
    assert_eq!(info.status, IdentityStatus::Active);
    assert_eq!(info.expires_at, plan.expires_at);
    // Rules and policies were never touched.
    assert_eq!(s.list_oidc_trust(None).unwrap().len(), 2);
    assert_eq!(s.list_rules(None).unwrap().len(), 2);
    // It is not revoked any more, so there is nothing to allow again.
    let e = oidc_error(&w, |s| {
        s.reinstate_job_identity_as(&c(), &ident("web-deploy"), &plan)
    });
    assert_eq!(e, OidcError::NotRevoked(ident("web-deploy")));
}

#[test]
fn a_review_that_is_no_longer_exact_refuses_and_changes_nothing() {
    type Change = Box<dyn Fn(&Store, OidcTrustId)>;
    let changes: Vec<(&str, Change)> = vec![
        (
            "a policy was added",
            Box::new(|s, _| {
                s.add_oidc_trust_as(&c(), &spec("web-deploy", exact("refs/heads/new")))
                    .unwrap();
            }),
        ),
        (
            "a policy was removed",
            Box::new(|s, a| s.remove_oidc_trust_as(&c(), a).unwrap()),
        ),
        (
            "a rule was added",
            Box::new(|s, _| {
                s.add_rule_as(
                    &c(),
                    &ident("web-deploy"),
                    &Rule::Environment {
                        repository: crate::access::Pattern::Any,
                        environment: crate::access::Pattern::Any,
                        allow_protected: false,
                    },
                )
                .unwrap();
            }),
        ),
        (
            "a rule was removed",
            Box::new(|s, _| {
                assert!(
                    s.remove_rule_as(&c(), &ident("web-deploy"), &Rule::Global)
                        .unwrap()
                );
            }),
        ),
        (
            "the expiry changed",
            Box::new(|s, _| {
                s.plant(|d| {
                    for row in d.identities.values_mut() {
                        row.expires_at = None;
                    }
                });
            }),
        ),
        (
            "the issuer was switched off",
            Box::new(|s, _| {
                s.set_oidc_issuer_enabled_as(&c(), &issuer("github"), false)
                    .unwrap();
            }),
        ),
        (
            "the name was deleted and made again",
            Box::new(|s, _| {
                s.delete_identity_as(&c(), &ident("web-deploy")).unwrap();
                s.create_job_identity_as(&c(), &ident("web-deploy"), None)
                    .unwrap();
                s.revoke_identity_as(&c(), &ident("web-deploy")).unwrap();
            }),
        ),
    ];
    for (what, change) in changes {
        let (w, a, _) = revoked_job_with_two_policies_and_two_rules();
        let s = &w.store;
        let plan = s
            .plan_job_identity_reinstatement(&ident("web-deploy"))
            .unwrap();
        change(s, a);
        let e = oidc_error(&w, |s| {
            s.reinstate_job_identity_as(&c(), &ident("web-deploy"), &plan)
        });
        assert_eq!(e, OidcError::ReviewChanged(ident("web-deploy")), "{what}");
        assert!(
            e.to_string()
                .contains("`serafd identity reinstate web-deploy`")
        );
        let info = s.list_identities().unwrap().remove(0);
        assert_eq!(info.status, IdentityStatus::Revoked, "{what}");
        // A fresh review goes through.
        let fresh_plan = s
            .plan_job_identity_reinstatement(&ident("web-deploy"))
            .unwrap();
        s.reinstate_job_identity_as(&c(), &ident("web-deploy"), &fresh_plan)
            .unwrap();
    }
}

#[test]
fn only_a_revoked_job_identity_is_allowed_again() {
    let w = world();
    let s = &w.store;
    s.create_identity_as(&c(), &ident("web-runner"), IdentityKind::Runner)
        .unwrap();
    let e = oidc_error(&w, |s| {
        s.plan_job_identity_reinstatement(&ident("web-runner"))
    });
    assert_eq!(
        e.to_string(),
        "web-runner is not a job identity: it comes back with a new token from `serafd token create web-runner`"
    );
    s.revoke_identity_as(&c(), &ident("web-runner")).unwrap();
    assert!(matches!(
        oidc_error(&w, |s| s
            .plan_job_identity_reinstatement(&ident("web-runner"))),
        OidcError::ReinstateNotJob(_)
    ));
    // An active job is not revoked.
    assert!(matches!(
        oidc_error(&w, |s| s
            .plan_job_identity_reinstatement(&ident("web-deploy"))),
        OidcError::NotRevoked(_)
    ));
    s.revoke_identity_as(&c(), &ident("web-deploy")).unwrap();
    let plan = s
        .plan_job_identity_reinstatement(&ident("web-deploy"))
        .unwrap();
    // A review of another identity does not pass.
    let mut other = plan.clone();
    other.identity = IdentityId::from_random([3; 16]);
    assert!(matches!(
        oidc_error(&w, |s| s.reinstate_job_identity_as(
            &c(),
            &ident("web-deploy"),
            &other
        )),
        OidcError::ReviewChanged(_)
    ));
    assert!(matches!(
        refused(&w, |s| s.plan_job_identity_reinstatement(&ident("ghost"))),
        AccessError::NoSuchIdentity
    ));
}

#[test]
fn deleting_an_identity_removes_its_rules_and_policies_and_names_them() {
    let (w, a, b) = revoked_job_with_two_policies_and_two_rules();
    let s = &w.store;
    s.create_job_identity_as(&c(), &ident("keeper"), None)
        .unwrap();
    let keep = add_policy(&w, "keeper", exact("refs/heads/keeper"));
    s.add_rule_as(&c(), &ident("keeper"), &Rule::Global)
        .unwrap();
    one_entry(&w, "identity.delete", |s| {
        s.delete_identity_as(&c(), &ident("web-deploy"))
    });
    let detail = last_audit(s).detail;
    assert!(
        detail.contains(&a.to_string()) && detail.contains(&b.to_string()),
        "{detail}"
    );
    assert!(!detail.contains(&keep.to_string()));
    assert_eq!(trust_ids(s), vec![keep]);
    let rules = s.list_rules(None).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].identity, ident("keeper"));
    // The mapping and the issuer stay.
    assert_eq!(s.list_oidc_repositories().unwrap().len(), 1);
    assert!(report(s).is_ok());
    let w = restarted(w);
    assert_eq!(w.store.list_oidc_trust(None).unwrap().len(), 1);
}

#[test]
fn delete_if_is_refused_while_the_identity_has_a_policy() {
    let w = world();
    let s = &w.store;
    let id = s
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name.as_str() == "web-deploy")
        .unwrap()
        .id;
    let policy = add_policy(&w, "web-deploy", exact("refs/heads/main"));
    assert!(matches!(
        refused(&w, |s| s.delete_identity_if_as(
            &c(),
            &ident("web-deploy"),
            id
        )),
        AccessError::IdentityInUse
    ));
    s.remove_oidc_trust_as(&c(), policy).unwrap();
    one_entry(&w, "identity.delete", |s| {
        s.delete_identity_if_as(&c(), &ident("web-deploy"), id)
    });
}

#[test]
fn removal_rules_for_issuers_mappings_and_policies() {
    let w = world();
    let s = &w.store;
    let p = add_policy(&w, "web-deploy", exact("refs/heads/main"));
    // Order of removal: policies, then mappings, then issuers.
    assert!(matches!(
        oidc_error(&w, |s| s.remove_oidc_issuer_as(&c(), &issuer("github"))),
        OidcError::IssuerInUse {
            repositories: 1,
            ..
        }
    ));
    assert!(matches!(
        oidc_error(&w, |s| s.remove_oidc_repository_as(
            &c(),
            &issuer("github"),
            "74"
        )),
        OidcError::RepositoryInUse { policies: 1, .. }
    ));
    s.remove_oidc_trust_as(&c(), p).unwrap();
    // The mapping can be removed and made again for another repository.
    s.remove_oidc_repository_as(&c(), &issuer("github"), "74")
        .unwrap();
    s.add_oidc_repository_as(&c(), &repo_spec("github", "74", "web-two"))
        .unwrap();
    s.remove_oidc_repository_as(&c(), &issuer("github"), "74")
        .unwrap();
    s.remove_oidc_issuer_as(&c(), &issuer("github")).unwrap();
    // A disabled issuer is the quick stop: it keeps its mappings.
    assert!(report(s).is_ok());
}

// ---- limits ----

fn many_id(n: u32) -> IdentityId {
    let mut bytes = [0xAB; 16];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    IdentityId::from_random(bytes)
}

#[test]
fn issuers_stop_at_sixteen() {
    let w = fresh();
    w.store.plant(|d| {
        for seed in 1..=15_u8 {
            d.issuers.insert(t::id(seed), t::issuer(seed));
        }
    });
    let n = audit_len(&w.store);
    w.store
        .add_oidc_issuer_as(&c(), &issuer_spec("sixteenth", "https://sixteen.example"))
        .unwrap();
    assert_eq!(w.store.list_oidc_issuers().unwrap().len(), MAX_OIDC_ISSUERS);
    let e = oidc_error(&w, |s| {
        s.add_oidc_issuer_as(
            &c(),
            &issuer_spec("seventeenth", "https://seventeen.example"),
        )
    });
    assert_eq!(
        e,
        OidcError::TooMany {
            what: "issuers",
            limit: 16
        }
    );
    assert_eq!(audit_len(&w.store), n + 1);
    // Removing one makes room, and the same name is still reported as existing, not as too many.
    assert_eq!(
        oidc_error(&w, |s| s.add_oidc_issuer_as(
            &c(),
            &issuer_spec("sixteenth", "https://another.example")
        )),
        OidcError::IssuerExists(issuer("sixteenth"))
    );
    w.store
        .remove_oidc_issuer_as(&c(), &issuer("sixteenth"))
        .unwrap();
    w.store
        .add_oidc_issuer_as(
            &c(),
            &issuer_spec("seventeenth", "https://seventeen.example"),
        )
        .unwrap();
}

#[test]
fn mappings_stop_at_two_thousand_and_policies_at_four_thousand() {
    let w = fresh();
    let s = &w.store;
    s.create_job_identity_as(&c(), &ident("job"), None).unwrap();
    let job = s.list_identities().unwrap().into_iter().next().unwrap().id;
    let seed = 1_u8;
    // 1999 mappings and 3999 policies (two or three on each, in one mapping each) are stored
    // directly: the operations are tested at the edge only.
    w.store.plant(|d| {
        d.issuers.insert(t::id(seed), t::issuer(seed));
        for n in 0..(MAX_OIDC_REPOSITORIES - 1) {
            let external = format!("m{n}");
            d.repositories.insert(
                (t::id(seed), external.clone()),
                RepositoryRow {
                    issuer_id: t::id(seed),
                    external_id: external,
                    owner_id: "65".to_owned(),
                    repository: slug("web"),
                    created_at: 1,
                },
            );
        }
        for n in 0..(MAX_OIDC_POLICIES - 1) {
            let external = format!("m{}", n % (MAX_OIDC_REPOSITORIES - 1));
            let id = many_id(n as u32);
            d.trust.insert(
                id,
                TrustRow {
                    id,
                    issuer_id: t::id(seed),
                    external_id: external,
                    identity_id: job,
                    git_ref: RefCondition::Exact(format!("refs/heads/b{n}")),
                    environment: EnvironmentCondition::Any,
                    step: None,
                    triggers: BTreeSet::new(),
                    created_at: 1,
                },
            );
        }
    });
    assert!(report(s).is_ok());
    let name = t::issuer(seed).name;
    let mapping = |external: &str| OidcRepositorySpec {
        issuer: name.clone(),
        external_id: external.to_owned(),
        owner_id: Some("65".to_owned()),
        repository: slug("web"),
    };
    // The 2000th mapping goes in; the 2001st does not; one that exists is unchanged, not refused.
    assert!(s.add_oidc_repository_as(&c(), &mapping("last")).unwrap());
    let e = oidc_error(&w, |s| {
        s.add_oidc_repository_as(&c(), &mapping("one-too-many"))
    });
    assert_eq!(
        e,
        OidcError::TooMany {
            what: "repository mappings",
            limit: 2000
        }
    );
    assert!(!nothing_changes(&w, |s| s.add_oidc_repository_as(&c(), &mapping("last"))));
    // The 4000th policy goes in; the 4001st does not; the same again is unchanged.
    let policy = |external: &str, git_ref: &str| OidcTrustSpec {
        issuer: name.clone(),
        external_id: external.to_owned(),
        identity: ident("job"),
        conditions: exact(git_ref),
    };
    let (_, added) = s
        .add_oidc_trust_as(&c(), &policy("last", "refs/heads/last"))
        .unwrap();
    assert!(added);
    let e = oidc_error(&w, |s| {
        s.add_oidc_trust_as(&c(), &policy("last", "refs/heads/too-many"))
    });
    assert_eq!(
        e,
        OidcError::TooMany {
            what: "trust policies",
            limit: 4000
        }
    );
    let (_, added) = nothing_changes(&w, |s| {
        s.add_oidc_trust_as(&c(), &policy("last", "refs/heads/last"))
    });
    assert!(!added);
    assert_eq!(s.list_oidc_trust(None).unwrap().len(), MAX_OIDC_POLICIES);
    assert_eq!(
        s.list_oidc_repositories().unwrap().len(),
        MAX_OIDC_REPOSITORIES
    );
    // Removing one makes room again.
    let first = trust_ids(s)[0];
    s.remove_oidc_trust_as(&c(), first).unwrap();
    s.add_oidc_trust_as(&c(), &policy("last", "refs/heads/too-many"))
        .unwrap();
}

#[test]
fn the_largest_texts_are_stored_and_loaded_again() {
    // What a write accepts is what the table and a load accept: every text at its limit.
    let w = fresh();
    let s = &w.store;
    let long_claim = |c: char| c.to_string().repeat(seraf_oidc::MAX_CLAIM_NAME_BYTES);
    let mut map = ClaimMap::new(&long_claim('a')).unwrap();
    for (field, ch) in [
        (Field::Owner, 'b'),
        (Field::Ref, 'c'),
        (Field::Environment, 'd'),
        (Field::Pipeline, 'e'),
        (Field::Step, 'f'),
        (Field::Trigger, 'g'),
        (Field::DisplayName, 'h'),
    ] {
        let presence = if matches!(field, Field::Owner | Field::Trigger) {
            Presence::Required
        } else {
            Presence::Optional
        };
        map = map.with(field, &long_claim(ch), presence).unwrap();
    }
    let url = format!("https://{}", "u".repeat(seraf_oidc::MAX_TEXT_BYTES - 8));
    let audience = "a".repeat(seraf_oidc::MAX_TEXT_BYTES);
    let rules = IssuerRules::new(
        &url,
        &audience,
        &[Algorithm::Rs256, Algorithm::Es256, Algorithm::Ps256],
        map,
    )
    .unwrap()
    .with_time_limits(300, 7 * 86_400, 7 * 86_400)
    .unwrap();
    let triggers: BTreeSet<_> = (0..32)
        .map(|n| seraf_core::OidcTrigger::new(format!("{n:02}{}", "t".repeat(62))).unwrap())
        .collect();
    let mut spec_issuer = issuer_spec("big", &url);
    spec_issuer.rules = rules;
    spec_issuer.triggers = triggers;
    s.add_oidc_issuer_as(&c(), &spec_issuer).unwrap();
    let external = "9".repeat(255);
    let owner = "8".repeat(255);
    s.add_oidc_repository_as(
        &c(),
        &OidcRepositorySpec {
            issuer: issuer("big"),
            external_id: external.clone(),
            owner_id: Some(owner),
            repository: slug(&"r".repeat(seraf_core::MAX_SLUG_LEN)),
        },
    )
    .unwrap();
    s.create_job_identity_as(&c(), &ident("job"), None).unwrap();
    // 255 bytes of environment name with two-byte letters, 512 bytes of ref and step.
    let environment_claim = format!("{} \u{15f}", "\u{15f}".repeat(126));
    assert_eq!(environment_claim.len(), 255);
    let git_ref = format!("refs/heads/{}", "\u{15f}".repeat(250));
    assert_eq!(git_ref.len(), 512 - 1);
    let step = format!("{}/", "w".repeat(511));
    let extra: BTreeSet<_> = (0..32)
        .map(|n| seraf_core::OidcTrigger::new(format!("{n:02}{}", "x".repeat(62))).unwrap())
        .collect();
    let (id, _) = s
        .add_oidc_trust_as(
            &c(),
            &OidcTrustSpec {
                issuer: issuer("big"),
                external_id: external,
                identity: ident("job"),
                conditions: TrustConditions {
                    git_ref: RefCondition::Exact(git_ref.clone()),
                    environment: t::exact_env(
                        &environment_claim,
                        &"e".repeat(seraf_core::MAX_ENVIRONMENT_LEN),
                    ),
                    step: Some(StepCondition::Prefix(step.clone())),
                    extra_triggers: extra,
                },
            },
        )
        .unwrap();
    assert!(report(s).is_ok());
    let before = s.list_oidc_trust(None).unwrap();
    drop(w.store);
    let reopened = open(&w.path);
    assert!(report(&reopened).is_ok());
    assert_eq!(reopened.list_oidc_trust(None).unwrap(), before);
    assert_eq!(before[0].id, id);
    assert!(before[0].verified);
    // One byte more is refused: nothing a load would refuse is ever written.
    let w2 = fresh();
    let too_long = format!("refs/heads/{}", "a".repeat(502));
    w2.store
        .add_oidc_issuer_as(&c(), &issuer_spec("github", GITHUB))
        .unwrap();
    w2.store
        .add_oidc_repository_as(&c(), &repo_spec("github", "74", "web"))
        .unwrap();
    w2.store
        .create_job_identity_as(&c(), &ident("web-deploy"), None)
        .unwrap();
    assert!(matches!(
        oidc_error(&w2, |s| s
            .add_oidc_trust_as(&c(), &spec("web-deploy", exact(&too_long)))),
        OidcError::InvalidCondition { .. }
    ));
    assert!(matches!(
        oidc_error(&w2, |s| s.add_oidc_repository_as(
            &c(),
            &repo_spec("github", &"9".repeat(256), "web")
        )),
        OidcError::InvalidRepository { .. }
    ));
}

// ---- sealed, and after a failed check ----

type Op = Box<dyn Fn(&Store) -> Result<(), AccessError>>;

fn every_change(job: IdentityId) -> Vec<(&'static str, Op)> {
    let reviewed = JobPlan::default();
    vec![
        (
            "add issuer",
            Box::new(|s| {
                s.add_oidc_issuer_as(&c(), &issuer_spec("more", "https://more.example"))
                    .map(drop)
            }),
        ),
        (
            "update issuer",
            Box::new(|s| {
                s.set_oidc_issuer_enabled_as(&c(), &issuer("github"), false)
                    .map(drop)
            }),
        ),
        (
            "remove issuer",
            Box::new(|s| s.remove_oidc_issuer_as(&c(), &issuer("github"))),
        ),
        (
            "add mapping",
            Box::new(|s| {
                s.add_oidc_repository_as(&c(), &repo_spec("github", "75", "web"))
                    .map(drop)
            }),
        ),
        (
            "remove mapping",
            Box::new(|s| s.remove_oidc_repository_as(&c(), &issuer("github"), "74")),
        ),
        (
            "add policy",
            Box::new(|s| {
                s.add_oidc_trust_as(&c(), &spec("web-deploy", exact("refs/heads/z")))
                    .map(drop)
            }),
        ),
        (
            "remove policy",
            Box::new(move |s| s.remove_oidc_trust_as(&c(), OidcTrustId::new(job))),
        ),
        (
            "create job identity",
            Box::new(|s| {
                s.create_job_identity_as(&c(), &ident("new-job"), None)
                    .map(drop)
            }),
        ),
        (
            "plan reinstatement",
            Box::new(|s| {
                s.plan_job_identity_reinstatement(&ident("web-deploy"))
                    .map(drop)
            }),
        ),
        (
            "reinstate",
            Box::new(move |s| s.reinstate_job_identity_as(&c(), &ident("web-deploy"), &reviewed.0)),
        ),
        (
            "protect",
            Box::new(|s| {
                s.protect_environment_as(&c(), &slug("web"), &envname("production"), true)
                    .map(drop)
            }),
        ),
        (
            "delete identity",
            Box::new(|s| s.delete_identity_as(&c(), &ident("web-deploy"))),
        ),
    ]
}

/// A review to hand to `reinstate`; whatever it holds, the call must be refused first.
struct JobPlan(super::JobReinstatement);

impl Default for JobPlan {
    fn default() -> Self {
        Self(super::JobReinstatement {
            identity: IdentityId::from_random([1; 16]),
            name: ident("web-deploy"),
            expires_at: None,
            policies: Vec::new(),
            rules: Vec::new(),
            protected: Vec::new(),
        })
    }
}

#[test]
fn nothing_works_while_sealed() {
    let w = world();
    let policy = add_policy(&w, "web-deploy", exact("refs/heads/main"));
    w.store.seal();
    let before = marks(&w.store);
    for (what, op) in every_change(policy.id()) {
        assert!(
            matches!(op(&w.store), Err(AccessError::Sealed)),
            "{what} while sealed"
        );
    }
    assert!(matches!(
        w.store.list_oidc_issuers(),
        Err(AccessError::Sealed)
    ));
    assert!(matches!(
        w.store.list_oidc_repositories(),
        Err(AccessError::Sealed)
    ));
    assert!(matches!(
        w.store.list_oidc_trust(None),
        Err(AccessError::Sealed)
    ));
    assert_eq!(marks(&w.store), before);
}

#[test]
fn nothing_changes_after_a_failed_check_but_the_lists_still_show() {
    for at_rest_start in [false, true] {
        let w = world();
        let policy = add_policy(&w, "web-deploy", exact("refs/heads/main"));
        let w = if at_rest_start {
            // A restart after the file was changed: no verified copy in memory.
            at_rest(w, "UPDATE access_integrity SET generation = generation + 5")
        } else {
            fail(&w);
            w
        };
        assert!(is_failed(&w.store));
        let before = marks(&w.store);
        for (what, op) in every_change(policy.id()) {
            assert!(
                matches!(op(&w.store), Err(AccessError::AccessIntegrity)),
                "{what} after a failed check (restart: {at_rest_start})"
            );
        }
        assert_eq!(marks(&w.store), before);
        // The lists work; rows that nothing proves current are marked, those the server
        // verified before the check failed are not.
        let issuers = w.store.list_oidc_issuers().unwrap();
        let repositories = w.store.list_oidc_repositories().unwrap();
        let policies = w.store.list_oidc_trust(None).unwrap();
        assert_eq!(
            (issuers.len(), repositories.len(), policies.len()),
            (1, 1, 1)
        );
        let verified = !at_rest_start;
        assert_eq!(issuers[0].verified, verified);
        assert_eq!(repositories[0].verified, verified);
        // A policy also needs its identity row verified. The set MAC does not match here, so no
        // identity row is, in either start.
        assert!(!policies[0].verified);
        assert_eq!(marks(&w.store), before);
    }
}

#[test]
fn a_changed_row_is_not_listed_as_verified() {
    let w = world();
    add_policy(&w, "web-deploy", exact("refs/heads/main"));
    // A row changed behind the server's back, with a valid-looking MAC left as it was.
    w.store.with_conn_raw(|c| {
        c.execute("UPDATE oidc_trust SET ref_value = 'refs/heads/other'", [])
            .unwrap();
        c.execute(
            "UPDATE access_integrity SET generation = generation + 1",
            [],
        )
        .unwrap();
    });
    let probe = ident("probe");
    assert!(
        w.store
            .create_identity(&probe, IdentityKind::Runner)
            .is_err()
    );
    let list = w.store.list_oidc_trust(None).unwrap();
    assert_eq!(list.len(), 1);
    assert!(!list[0].verified);
    assert!(
        w.store
            .list_oidc_issuers()
            .unwrap()
            .iter()
            .all(|i| i.verified)
    );
}

// ---- random specs survive write, reseal and load ----

#[derive(Clone, Debug)]
struct Pick {
    identity: usize,
    git_ref: usize,
    environment: usize,
    step: usize,
    triggers: usize,
}

fn picks() -> impl Strategy<Value = Vec<Pick>> {
    let pick = (0..2_usize, 0..6_usize, 0..6_usize, 0..3_usize, 0..2_usize).prop_map(
        |(identity, git_ref, environment, step, triggers)| Pick {
            identity,
            git_ref,
            environment,
            step,
            triggers,
        },
    );
    proptest::collection::vec(pick, 1..9)
}

fn conditions_of(p: &Pick) -> TrustConditions {
    let git_ref = [
        RefCondition::Exact("refs/heads/main".to_owned()),
        RefCondition::Exact("refs/heads/i\u{15f}".to_owned()),
        RefCondition::Exact("refs/tags/v1".to_owned()),
        RefCondition::Prefix("refs/heads/rel/".to_owned()),
        RefCondition::Any,
        RefCondition::NotNamed,
    ][p.git_ref]
        .clone();
    let environment = [
        EnvironmentCondition::Any,
        EnvironmentCondition::Absent,
        t::exact_env("Production EU", "production"),
        t::exact_env("Staging \u{130}", "staging"),
        t::exact_env("Production EU", "staging"),
        t::exact_env("Other", "production"),
    ][p.environment]
        .clone();
    let step = [
        None,
        Some(StepCondition::Exact(
            "octo/web/.github/w.yml@refs/heads/main".to_owned(),
        )),
        Some(StepCondition::Prefix("octo/web/.github/".to_owned())),
    ][p.step]
        .clone();
    TrustConditions {
        git_ref,
        environment,
        step,
        extra_triggers: if p.triggers == 0 {
            BTreeSet::new()
        } else {
            t::triggers(&["pull_request"])
        },
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Whatever specs are tried, the accepted ones are listed exactly as given, the check
    /// passes, and after a restart the list is the same and every row is verified.
    #[test]
    fn random_specs_are_written_and_loaded_unchanged(list in picks()) {
        let w = world();
        w.store.create_job_identity_as(&c(), &ident("other-job"), None).unwrap();
        let mut accepted: Vec<(OidcTrustId, TrustConditions, &str)> = Vec::new();
        for p in &list {
            let who = ["web-deploy", "other-job"][p.identity];
            let conditions = conditions_of(p);
            match w.store.add_oidc_trust_as(&c(), &spec(who, conditions.clone())) {
                Ok((id, true)) => accepted.push((id, conditions, who)),
                Ok((id, false)) => prop_assert!(accepted.iter().any(|a| a.0 == id)),
                Err(AccessError::Oidc(_)) => {}
                Err(other) => prop_assert!(false, "{other:?}"),
            }
        }
        let check = |store: &Store| -> Result<(), TestCaseError> {
            let rows = store.list_oidc_trust(None).unwrap();
            prop_assert_eq!(rows.len(), accepted.len());
            for (id, conditions, who) in &accepted {
                let row = rows.iter().find(|r| r.id == *id).unwrap();
                prop_assert!(row.verified);
                prop_assert_eq!(row.identity.as_ref().map(IdentityName::as_str), Some(*who));
                prop_assert_eq!(&row.policy.git_ref, &conditions.git_ref);
                prop_assert_eq!(&row.policy.environment, &conditions.environment);
                prop_assert_eq!(&row.policy.step, &conditions.step);
                prop_assert_eq!(&row.policy.triggers, &conditions.extra_triggers);
            }
            Ok(())
        };
        check(&w.store)?;
        prop_assert!(report(&w.store).is_ok());
        drop(w.store);
        let w = World { store: open(&w.path), ..w };
        prop_assert!(report(&w.store).is_ok());
        check(&w.store)?;
    }
}

// ---- breaking the code, briefly: these checks must be able to fail ----

#[test]
fn the_helpers_notice_a_write() {
    // The "nothing written" checks only mean something if they can fail.
    let w = world();
    let before = marks(&w.store);
    w.store
        .set_oidc_issuer_enabled_as(&c(), &issuer("github"), false)
        .unwrap();
    assert_ne!(marks(&w.store), before);
}

// ---- the review of a reinstatement: issuer, protection, held-back policies ----

#[test]
fn a_wider_issuer_or_a_changed_protection_refuses_the_review() {
    type Change = Box<dyn Fn(&Store)>;
    let up = |change: OidcIssuerChange| -> Change {
        Box::new(move |s| {
            s.update_oidc_issuer_as(&c(), &issuer("github"), &change)
                .unwrap();
        })
    };
    let changes: Vec<(&str, Change)> = vec![
        (
            "audience",
            up(OidcIssuerChange {
                audience: Some("https://wider.example".to_owned()),
                ..OidcIssuerChange::default()
            }),
        ),
        (
            "algorithms",
            up(OidcIssuerChange {
                algorithms: Some(vec![Algorithm::Rs256, Algorithm::Ps256]),
                ..OidcIssuerChange::default()
            }),
        ),
        (
            "skew",
            up(OidcIssuerChange {
                skew: Some(200),
                ..OidcIssuerChange::default()
            }),
        ),
        (
            "token age",
            up(OidcIssuerChange {
                max_token_age: Some(86_400),
                ..OidcIssuerChange::default()
            }),
        ),
        (
            "lifetime",
            up(OidcIssuerChange {
                max_lifetime: Some(3600),
                ..OidcIssuerChange::default()
            }),
        ),
        (
            "keys",
            up(OidcIssuerChange {
                keys: Some(IssuerKeys::Pinned(PinnedKeys::new(&jwks()))),
                ..OidcIssuerChange::default()
            }),
        ),
        (
            "protection",
            Box::new(|s| {
                s.protect_environment_as(&c(), &slug("web"), &envname("production"), true)
                    .unwrap();
            }),
        ),
    ];
    for (what, change) in changes {
        let (w, _, _) = revoked_job_with_two_policies_and_two_rules();
        let s = &w.store;
        let plan = s
            .plan_job_identity_reinstatement(&ident("web-deploy"))
            .unwrap();
        change(s);
        let e = oidc_error(&w, |s| {
            s.reinstate_job_identity_as(&c(), &ident("web-deploy"), &plan)
        });
        assert_eq!(e, OidcError::ReviewChanged(ident("web-deploy")), "{what}");
    }
    // A protection that was lifted after the review.
    let (w, _, _) = revoked_job_with_two_policies_and_two_rules();
    let s = &w.store;
    s.protect_environment_as(&c(), &slug("web"), &envname("production"), true)
        .unwrap();
    let plan = s
        .plan_job_identity_reinstatement(&ident("web-deploy"))
        .unwrap();
    assert_eq!(plan.protected, vec![(slug("web"), envname("production"))]);
    s.protect_environment_as(&c(), &slug("web"), &envname("production"), false)
        .unwrap();
    assert_eq!(
        oidc_error(&w, |s| s.reinstate_job_identity_as(
            &c(),
            &ident("web-deploy"),
            &plan
        )),
        OidcError::ReviewChanged(ident("web-deploy"))
    );
}

#[test]
fn the_plan_says_which_policies_protection_holds_back() {
    let w = world();
    let s = &w.store;
    let prod = |git_ref: RefCondition, environment: EnvironmentCondition| TrustConditions {
        git_ref,
        environment,
        step: None,
        extra_triggers: BTreeSet::new(),
    };
    let exact_main = RefCondition::Exact("refs/heads/main".to_owned());
    let fine = add_policy(
        &w,
        "web-deploy",
        prod(exact_main.clone(), t::exact_env("Production", "production")),
    );
    let wide = add_policy(
        &w,
        "web-deploy",
        prod(
            RefCondition::Prefix("refs/heads/feat/".to_owned()),
            t::exact_env("Production", "production"),
        ),
    );
    let any_env = add_policy(
        &w,
        "web-deploy",
        prod(
            RefCondition::Exact("refs/heads/nightly".to_owned()),
            EnvironmentCondition::Any,
        ),
    );
    let none = add_policy(
        &w,
        "web-deploy",
        prod(
            RefCondition::Exact("refs/heads/none".to_owned()),
            EnvironmentCondition::Absent,
        ),
    );
    s.protect_environment_as(&c(), &slug("web"), &envname("production"), true)
        .unwrap();
    // A pinned key set must not show in the plan's Debug output.
    s.update_oidc_issuer_as(
        &c(),
        &issuer("github"),
        &OidcIssuerChange {
            keys: Some(IssuerKeys::Pinned(PinnedKeys::new(&jwks()))),
            ..OidcIssuerChange::default()
        },
    )
    .unwrap();
    s.revoke_identity_as(&c(), &ident("web-deploy")).unwrap();
    let plan = s
        .plan_job_identity_reinstatement(&ident("web-deploy"))
        .unwrap();
    let held = |id: OidcTrustId| {
        plan.policies
            .iter()
            .find(|p| OidcTrustId::new(p.policy.id) == id)
            .unwrap()
            .held_back_by
            .clone()
    };
    assert_eq!(held(fine), Vec::<EnvironmentName>::new());
    assert_eq!(held(wide), vec![envname("production")]);
    assert_eq!(held(any_env), vec![envname("production")]);
    assert_eq!(held(none), Vec::<EnvironmentName>::new());
    let shown = format!("{plan:?}");
    assert!(!shown.contains(KID) && !shown.contains(X), "{shown}");
    assert!(shown.contains(&PinnedKeys::new(&jwks()).fingerprint()));
}

#[test]
fn reinstating_an_expired_identity_leaves_it_unusable() {
    // No operation changes an expiry, so an expired identity stays expired: allowing it again
    // makes it active, and it is still expired.
    let w = world();
    let s = &w.store;
    add_policy(&w, "web-deploy", exact("refs/heads/main"));
    let past = now() - 100;
    set_expiry(&w, "web-deploy", Some(past));
    s.revoke_identity_as(&c(), &ident("web-deploy")).unwrap();
    let plan = s
        .plan_job_identity_reinstatement(&ident("web-deploy"))
        .unwrap();
    assert_eq!(plan.expires_at, Some(past));
    s.reinstate_job_identity_as(&c(), &ident("web-deploy"), &plan)
        .unwrap();
    let info = s.list_identities().unwrap().remove(0);
    assert_eq!(info.status, IdentityStatus::Active);
    assert!(info.expires_at.is_some_and(|at| at <= now()));
    assert!(last_audit(s).detail.contains("expires"));
}

// ---- names in the lists ----

#[test]
fn a_tampered_name_is_not_shown_and_nothing_that_joins_it_is_verified() {
    for restart in [false, true] {
        for tamper in ["identity", "issuer", "mapping"] {
            let w = world();
            add_policy(&w, "web-deploy", exact("refs/heads/main"));
            w.store
                .add_rule_as(&c(), &ident("web-deploy"), &Rule::Global)
                .unwrap();
            let sql = match tamper {
                "identity" => "UPDATE identities SET name = 'forged' WHERE name = 'web-deploy'",
                "issuer" => "UPDATE oidc_issuers SET name = 'forged'",
                _ => "UPDATE oidc_repositories SET repository = 'forged'",
            };
            let w = if restart {
                at_rest(
                    w,
                    &format!("{sql}; UPDATE access_integrity SET generation = generation + 5"),
                )
            } else {
                super::tests::live(&w, sql);
                super::tests::fail(&w);
                w
            };
            let what = format!("{tamper}, restart {restart}");
            let policy = w.store.list_oidc_trust(None).unwrap().remove(0);
            let repository = w.store.list_oidc_repositories().unwrap().remove(0);
            assert!(!policy.verified, "{what}");
            let names = [
                policy.issuer.as_ref().map(OidcIssuerName::as_str),
                policy.repository.as_ref().map(RepositorySlug::as_str),
                policy.identity.as_ref().map(IdentityName::as_str),
                repository.issuer.as_ref().map(OidcIssuerName::as_str),
            ];
            // The set MAC does not match, so no identity row is verified; the name of a row
            // nothing proves is never shown.
            assert!(names.iter().flatten().all(|n| *n != "forged"), "{what}");
            assert!(policy.identity.is_none(), "{what}");
            match (restart, tamper) {
                (false, "issuer") => {
                    assert!(
                        policy.issuer.is_none() && policy.repository.is_some(),
                        "{what}"
                    );
                    assert!(
                        repository.issuer.is_none() && !repository.verified,
                        "{what}"
                    );
                }
                (false, "mapping") => {
                    assert!(
                        policy.repository.is_none() && policy.issuer.is_some(),
                        "{what}"
                    );
                }
                (false, _) => assert!(policy.issuer.is_some(), "{what}"),
                (true, _) => assert!(
                    policy.issuer.is_none() && policy.repository.is_none() && !repository.verified,
                    "{what}"
                ),
            }
            if tamper == "identity" {
                assert!(!w.store.list_rules(None).unwrap()[0].verified, "{what}");
            }
        }
    }
}

// ---- how text is shown ----

#[test]
fn a_quote_in_a_name_cannot_end_its_quotes() {
    let w = world();
    let s = &w.store;
    let mut conditions = exact("refs/heads/a\"b");
    conditions.step = Some(StepCondition::Exact("w\"x".to_owned()));
    add_policy(&w, "web-deploy", conditions);
    let entry = last_audit(s).detail;
    assert!(entry.contains("refs/heads/a\\u{22}b"), "{entry}");
    assert!(
        !entry.contains("a\"b") && !entry.contains("w\"x"),
        "{entry}"
    );
    // The description of `access verify` is built the same way.
    let rows = report(s).oidc_rows;
    let policy = rows
        .iter()
        .find(|r| r.table == crate::access::Table::OidcTrust)
        .unwrap();
    assert!(policy.detail.contains("a\\u{22}b"), "{}", policy.detail);
    assert!(!policy.detail.contains("a\"b"), "{}", policy.detail);
    // The quote and the backslash are each one unambiguous escape.
    assert_eq!(super::rows::show("a\"b\\c"), "\"a\\u{22}b\\u{5c}c\"");
}

#[test]
fn a_validated_text_is_never_cut_but_an_unchecked_one_says_how_long_it_was() {
    let w = fresh();
    let s = &w.store;
    let long_url = format!("https://{}.example", "u".repeat(1900));
    let long_audience = format!("https://{}", "a".repeat(2000));
    let map = rules("https://x.example").claim_map().clone();
    let rules = IssuerRules::new(&long_url, &long_audience, &[Algorithm::Rs256], map).unwrap();
    let mut spec_issuer = issuer_spec("github", GITHUB);
    spec_issuer.rules = rules;
    s.add_oidc_issuer_as(&c(), &spec_issuer).unwrap();
    s.add_oidc_repository_as(&c(), &repo_spec("github", "74", "web"))
        .unwrap();
    s.create_job_identity_as(&c(), &ident("web-deploy"), None)
        .unwrap();
    let git_ref = format!("refs/heads/{}END-OF-REF", "r".repeat(480));
    let step = format!("{}END-OF-STEP/", "s".repeat(480));
    let mut conditions = exact(&git_ref);
    conditions.step = Some(StepCondition::Prefix(step));
    s.add_oidc_trust_as(&c(), &spec("web-deploy", conditions))
        .unwrap();
    let issuer_entry = s
        .audit_events(100)
        .unwrap()
        .into_iter()
        .find(|e| e.action == "oidc.issuer.add")
        .unwrap()
        .detail;
    assert!(issuer_entry.contains(".example\""), "{issuer_entry}");
    assert!(
        issuer_entry.contains(&format!("{}\"", "a".repeat(40))),
        "{issuer_entry}"
    );
    assert!(last_audit(s).detail.contains("END-OF-REF"));
    assert!(last_audit(s).detail.contains("END-OF-STEP/"));
    let rows = report(s).oidc_rows;
    let all: String = rows.iter().map(|r| r.detail.to_string()).collect();
    for end in ["END-OF-REF", "END-OF-STEP/", ".example\""] {
        assert!(all.contains(end), "{end}");
    }
    assert!(!all.contains("[cut]"));
    // A text that nobody checked is cut, with its length and a digest, so that two long texts
    // are not taken for one.
    let long = "x".repeat(300);
    let shown = super::rows::show_untrusted(&long);
    assert!(shown.contains("(300 bytes, sha256 "), "{shown}");
    assert!(shown.starts_with(&"x".repeat(256)));
    let other = super::rows::show_untrusted(&format!("{}y", "x".repeat(299)));
    assert_ne!(shown, other);
    let digest = shown
        .rsplit("sha256 ")
        .next()
        .unwrap()
        .trim_end_matches(')');
    assert_eq!(digest.len(), 16);
    assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(super::rows::show_untrusted("short\"x"), "short\\u{22}x");
}

// ---- triggers and the trigger claim ----

#[test]
fn triggers_and_the_trigger_claim_go_together() {
    let w = fresh();
    let mut no_triggers = issuer_spec("a", "https://a.example");
    no_triggers.triggers = BTreeSet::new();
    let mut no_claim = narrow_spec("b", "https://b.example", true);
    no_claim.triggers = t::triggers(&["push"]);
    for spec_issuer in [no_triggers, no_claim] {
        let e = oidc_error(&w, |s| s.add_oidc_issuer_as(&c(), &spec_issuer));
        assert_eq!(
            e,
            OidcError::InvalidIssuer {
                field: "list of triggers",
                reason: "does not fit the trigger claim"
            }
        );
    }
    w.store
        .add_oidc_issuer_as(&c(), &issuer_spec("ok", "https://ok.example"))
        .unwrap();
    w.store
        .add_oidc_issuer_as(&c(), &narrow_spec("plain", "https://plain.example", true))
        .unwrap();
}

// ---- the review, the protection and the texts: the second round ----

/// A second job identity with a policy for `refs/heads/main` in `environment` of repository
/// mapping `external` (the issuer of `world()`), and the given rules.
fn env_policy(
    w: &World,
    identity: &str,
    external: &str,
    environment: EnvironmentCondition,
    rules: &[Rule],
) -> OidcTrustId {
    w.store
        .create_job_identity_as(&c(), &ident(identity), None)
        .unwrap();
    for rule in rules {
        w.store.add_rule_as(&c(), &ident(identity), rule).unwrap();
    }
    let mut conditions = exact(&format!("refs/heads/{identity}"));
    conditions.environment = environment;
    let mut s = spec(identity, conditions);
    s.external_id = external.to_owned();
    w.store.add_oidc_trust_as(&c(), &s).unwrap().0
}

fn env_rule(repository: &str, environment: &str, allow_protected: bool) -> Rule {
    Rule::Environment {
        repository: crate::access::Pattern::Exact(slug(repository)),
        environment: crate::access::Pattern::Exact(envname(environment)),
        allow_protected,
    }
}

/// A rule for every environment of a repository, without `allow-protected`.
fn wide_rule(repository: &str) -> Rule {
    Rule::Environment {
        repository: crate::access::Pattern::Exact(slug(repository)),
        environment: crate::access::Pattern::Any,
        allow_protected: false,
    }
}

#[test]
fn a_policy_whose_rules_stop_at_protection_is_affected_and_held_back() {
    let w = world();
    let s = &w.store;
    let prod = || t::exact_env("Production", "production");
    // A `*` in the rule stops at a protected environment without allow-protected.
    let strict = env_policy(&w, "strict", "74", prod(), &[wide_rule("web")]);
    // A rule that names the repository and the environment exactly reaches it, as a runner's
    // does (ADR 0027): the policy adds its own check.
    let exact_rule = env_policy(
        &w,
        "exact-rule",
        "74",
        prod(),
        &[env_rule("web", "production", false)],
    );
    let allowed = env_policy(
        &w,
        "allowed",
        "74",
        prod(),
        &[env_rule("web", "production", true)],
    );
    // Rules that never match the environment make no difference either way.
    let other = env_policy(
        &w,
        "other",
        "74",
        prod(),
        &[env_rule("web", "staging", false)],
    );
    let ids = |p: &super::EnvironmentProtection| {
        let mut v: Vec<OidcTrustId> = p.affected.iter().map(|i| i.id).collect();
        v.sort();
        v
    };
    let on = s
        .protect_environment_as(&c(), &slug("web"), &envname("production"), true)
        .unwrap();
    assert_eq!(ids(&on), vec![strict]);
    for unaffected in [exact_rule, allowed, other] {
        assert!(!ids(&on).contains(&unaffected));
    }
    let off = s
        .protect_environment_as(&c(), &slug("web"), &envname("production"), false)
        .unwrap();
    assert_eq!(ids(&off), vec![strict]);
    // The plan of a revoked identity says the same.
    s.protect_environment_as(&c(), &slug("web"), &envname("production"), true)
        .unwrap();
    for (name, held) in [
        ("strict", vec![envname("production")]),
        ("exact-rule", vec![]),
        ("allowed", vec![]),
        ("other", vec![]),
    ] {
        s.revoke_identity_as(&c(), &ident(name)).unwrap();
        let plan = s.plan_job_identity_reinstatement(&ident(name)).unwrap();
        assert_eq!(plan.policies[0].held_back_by, held, "{name}");
        assert_eq!(plan.protected, vec![(slug("web"), envname("production"))]);
    }
}

#[test]
fn the_affected_policies_belong_to_the_repository_asked_about() {
    let w = world();
    let s = &w.store;
    s.add_oidc_repository_as(&c(), &repo_spec("github", "75", "api"))
        .unwrap();
    let web = env_policy(&w, "web-any", "74", EnvironmentCondition::Any, &[]);
    let api = env_policy(&w, "api-any", "75", EnvironmentCondition::Any, &[]);
    let of = |repo: &str| -> Vec<OidcTrustId> {
        s.protect_environment_as(&c(), &slug(repo), &envname("production"), true)
            .unwrap()
            .affected
            .iter()
            .map(|i| i.id)
            .collect()
    };
    assert_eq!(of("web"), vec![web]);
    assert_eq!(of("api"), vec![api]);
}

#[test]
fn the_review_loads_the_access_data_once() {
    let w = world();
    add_policy(&w, "web-deploy", exact("refs/heads/main"));
    fail(&w);
    crate::probe::reset();
    w.store.list_oidc_trust(None).unwrap();
    assert_eq!(crate::probe::read().access_loads, 1);
    crate::probe::reset();
    w.store.list_oidc_repositories().unwrap();
    assert_eq!(crate::probe::read().access_loads, 1);
}

/// Puts back the complete genuine state from before `change`, with the set MAC that goes with
/// it, while the store keeps the verified copy that includes the change: only the rows `change`
/// touched differ from that copy.
fn put_back_older_state(w: &World, change: impl FnOnce(&mut crate::access::snapshot::AccessData)) {
    let older = state_sql(&w.store);
    w.store.plant(change);
    super::tests::live(w, &older);
    let probe = ident("probe");
    assert!(matches!(
        w.store.create_identity(&probe, IdentityKind::Runner),
        Err(AccessError::AccessIntegrity)
    ));
}

#[test]
fn each_row_of_a_policy_is_checked_alone_in_the_lists() {
    // (what changed, policy verified, issuer name, repository name, identity name,
    //  issuer verified, mapping verified)
    type Edit = Box<dyn Fn(&mut crate::access::snapshot::AccessData)>;
    let cases: Vec<(&str, Edit, [bool; 5])> = vec![
        (
            "policy",
            Box::new(|d| {
                for r in d.trust.values_mut() {
                    r.created_at += 1;
                }
            }),
            [false, true, true, true, true],
        ),
        (
            "issuer",
            Box::new(|d| {
                for r in d.issuers.values_mut() {
                    r.skew += 1;
                }
            }),
            [false, false, true, true, false],
        ),
        (
            "mapping",
            Box::new(|d| {
                for r in d.repositories.values_mut() {
                    r.created_at += 1;
                }
            }),
            [false, true, false, true, true],
        ),
    ];
    for (what, edit, want) in cases {
        let w = world();
        add_policy(&w, "web-deploy", exact("refs/heads/main"));
        put_back_older_state(&w, edit);
        let p = w.store.list_oidc_trust(None).unwrap().remove(0);
        let r = w.store.list_oidc_repositories().unwrap().remove(0);
        let i = w.store.list_oidc_issuers().unwrap().remove(0);
        let got = [
            p.verified,
            p.issuer.is_some(),
            p.repository.is_some(),
            p.identity.is_some(),
            r.issuer.is_some(),
        ];
        assert_eq!(
            got,
            [want[0], want[1], want[2], want[3], want[1]],
            "{what}: {p:?}"
        );
        assert_eq!(i.verified, what != "issuer", "{what}");
        assert_eq!(r.verified, what != "issuer" && what != "mapping", "{what}");
        let _ = want[4];
    }
}

#[test]
fn a_rule_is_not_verified_when_only_its_identity_row_differs() {
    let w = world();
    add_policy(&w, "web-deploy", exact("refs/heads/main"));
    w.store
        .add_rule_as(&c(), &ident("web-deploy"), &Rule::Global)
        .unwrap();
    put_back_older_state(&w, |d| {
        for r in d.identities.values_mut() {
            r.expires_at = Some(now() + 99);
        }
    });
    let rules = w.store.list_rules(None).unwrap();
    assert_eq!(rules.len(), 1);
    assert!(!rules[0].verified);
    // The policy needs its identity too, and shows no name for it.
    let p = w.store.list_oidc_trust(None).unwrap().remove(0);
    assert!(!p.verified && p.identity.is_none());
    assert!(p.issuer.is_some() && p.repository.is_some());
}

#[test]
fn texts_from_outside_are_escaped_in_every_error_and_key() {
    let hostile = format!("a\"b\\c\n{}", "z".repeat(300));
    let texts = [
        OidcError::RepositoryMapped {
            issuer: issuer("github"),
            external_id: hostile.clone(),
            repository: slug("web"),
        }
        .to_string(),
        OidcError::NoSuchRepository {
            issuer: issuer("github"),
            external_id: hostile.clone(),
        }
        .to_string(),
        OidcError::RepositoryNotMapped {
            issuer: issuer("github"),
            external_id: hostile.clone(),
        }
        .to_string(),
        OidcError::EnvironmentAlias {
            claim: hostile.clone(),
            environment: envname("production"),
        }
        .to_string(),
    ];
    for text in texts {
        assert!(text.contains("a\\u{22}b\\u{5c}c\\u{a}"), "{text}");
        assert!(!text.contains('"') && !text.contains('\n'), "{text}");
        assert!(text.contains("(306 bytes, sha256 "), "{text}");
        assert!(!text.contains(&"z".repeat(300)), "{text}");
    }
    // The key of a repository row, and of a row read from the database, the same way.
    let key = super::repository_key(IdentityId::generate().unwrap(), &hostile);
    assert!(
        key.contains("a\\u{22}b\\u{5c}c") && key.contains("(306 bytes, sha256 "),
        "{key}"
    );
    assert!(!key.contains('"'));
    let w = world();
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE x (v TEXT)").unwrap();
    db.execute("INSERT INTO x VALUES (?1)", [&hostile]).unwrap();
    let shown: String = db
        .query_row("SELECT v FROM x", [], |r| Ok(super::rows::key_text(r, 0)))
        .unwrap();
    assert!(
        shown.contains("a\\u{22}b\\u{5c}c") && shown.contains("(306 bytes, sha256 "),
        "{shown}"
    );
    drop(w);
}

#[test]
fn the_review_changed_text_is_exact() {
    assert_eq!(
        OidcError::ReviewChanged(ident("web-deploy")).to_string(),
        "what web-deploy would get back changed since it was shown, so it is still revoked: run `serafd identity reinstate web-deploy` again and review it"
    );
}
