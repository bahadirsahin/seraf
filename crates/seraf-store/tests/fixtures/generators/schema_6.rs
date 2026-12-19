//! Generator for the upgrade database of v0.3.0 (schema 6).
//!
//! Copied into a throwaway worktree of the tag as `crates/seraf-store/tests/gen_release_db.rs`
//! (with `dump.rs` beside it in `gen_release_db/`). See README.md for the steps. This release
//! has the variable lifecycle (switch and expiry) but no value formats.

#![allow(clippy::unwrap_used)]

#[path = "gen_release_db/dump.rs"]
mod dump;

use seraf_auth::audit::Actor;
use seraf_core::{EnvironmentName, RepositorySlug, SecretValue, VariableName};
use seraf_store::{
    ExpirySpec, KdfParams, LifecycleChange, Passphrase, RecoveryKey, Store, Target, TargetName,
};

const PASSPHRASE: &str = "seraf upgrade fixture passphrase"; // gitleaks:allow
/// 2033-05-18, within ten years of when the databases are made.
const EXPIRES_AT: i64 = 2_000_000_000;

#[test]
#[ignore = "generator: set FIXTURE_TAG and FIXTURE_OUT, then run with --ignored"]
fn generate() {
    let tag = std::env::var("FIXTURE_TAG").unwrap();
    let out = std::env::var("FIXTURE_OUT").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    {
        let store = Store::open(&path).unwrap();
        store
            .initialize(
                &Passphrase::from_bytes(PASSPHRASE.as_bytes()).unwrap(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let slug = RepositorySlug::new("web-app").unwrap();
        let production = EnvironmentName::new("production").unwrap();
        let repo = store.ensure_repository(&slug).unwrap();
        let env = store.ensure_environment(&repo, &production).unwrap();
        let set = |target: &Target, name: &str, value: &str, secured: bool| {
            store
                .set_variable(
                    target,
                    &VariableName::new(name).unwrap(),
                    &SecretValue::new(value.to_owned()).unwrap(),
                    secured,
                )
                .unwrap();
        };
        let repository = Target::Repository(repo);
        let environment = Target::Environment(env);
        set(&Target::Global, "GLOBAL_PLAIN", "made-up global plain", false);
        set(&Target::Global, "GLOBAL_SECURED", "made-up global secured", true);
        set(&repository, "REPO_PLAIN", "made-up repository plain", false);
        set(&repository, "REPO_SECURED", "made-up repository secured", true);
        set(&environment, "ENV_PLAIN", "made-up environment plain", false);
        set(&environment, "ENV_SECURED", "made-up environment secured one", true);
        set(&environment, "ENV_SECURED", "made-up environment secured two", true);

        // REPO_SECURED is switched off; ENV_PLAIN expires.
        store
            .set_variable_lifecycle_as(
                &Actor::Container,
                &TargetName::Repository(slug.clone()),
                &VariableName::new("REPO_SECURED").unwrap(),
                &LifecycleChange {
                    enabled: Some(false),
                    ..LifecycleChange::default()
                },
            )
            .unwrap();
        store
            .set_variable_lifecycle_as(
                &Actor::Container,
                &TargetName::Environment(slug, production),
                &VariableName::new("ENV_PLAIN").unwrap(),
                &LifecycleChange {
                    expiry: ExpirySpec::At(EXPIRES_AT),
                    ..LifecycleChange::default()
                },
            )
            .unwrap();
    }
    let header = format!(
        "-- Seraf upgrade database written by the code of {tag}, with the test KDF parameters.\n\
         -- Passphrase: \"{PASSPHRASE}\". Every value is made up. See fixtures/generators/README.md.\n\n"
    );
    std::fs::write(out, dump::script(&path, &header)).unwrap();
}
