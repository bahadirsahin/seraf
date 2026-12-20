//! Generator for the upgrade databases of v0.1.0 (schema 4) and v0.2.0 (schema 5).
//!
//! Copied into a throwaway worktree of the tag as `crates/seraf-store/tests/gen_release_db.rs`
//! (with `dump.rs` beside it in `gen_release_db/`). See README.md for the steps. It only uses
//! what these releases had: plain and secured variables in three scopes, no lifecycle, no
//! formats.

#![allow(clippy::unwrap_used)]

#[path = "gen_release_db/dump.rs"]
mod dump;

use seraf_core::{EnvironmentName, RepositorySlug, SecretValue, VariableName};
use seraf_store::{KdfParams, Passphrase, RecoveryKey, Store, Target};

const PASSPHRASE: &str = "seraf upgrade fixture passphrase"; // gitleaks:allow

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
        let repo = store
            .ensure_repository(&RepositorySlug::new("web-app").unwrap())
            .unwrap();
        let env = store
            .ensure_environment(&repo, &EnvironmentName::new("production").unwrap())
            .unwrap();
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
    }
    let header = format!(
        "-- Seraf upgrade database written by the code of {tag}, with the test KDF parameters.\n\
         -- Passphrase: \"{PASSPHRASE}\". Every value is made up. See fixtures/generators/README.md.\n\n"
    );
    std::fs::write(out, dump::script(&path, &header)).unwrap();
}
