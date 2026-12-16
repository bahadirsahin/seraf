//! Helpers shared by the integration tests.

#![allow(dead_code, clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use seraf_core::{EnvironmentName, RepositorySlug, SecretValue, VariableName};
use seraf_store::{KdfParams, Passphrase, RecoveryKey, Store};
use tempfile::TempDir;

pub const PASS: &str = "correct horse battery staple";

pub fn pass() -> Passphrase {
    Passphrase::from_bytes(PASS.as_bytes()).unwrap()
}

/// A fresh random recovery key.
pub fn recovery() -> RecoveryKey {
    RecoveryKey::generate().unwrap()
}

pub fn params() -> KdfParams {
    KdfParams::insecure_for_tests()
}

pub fn name(s: &str) -> VariableName {
    VariableName::new(s).unwrap()
}

pub fn slug(s: &str) -> RepositorySlug {
    RepositorySlug::new(s).unwrap()
}

pub fn env(s: &str) -> EnvironmentName {
    EnvironmentName::new(s).unwrap()
}

pub fn val(s: &str) -> SecretValue {
    SecretValue::new(s.to_owned()).unwrap()
}

/// An initialized, unsealed in-memory store.
pub fn unsealed() -> Store {
    let store = Store::open_in_memory().unwrap();
    store.initialize(&pass(), &recovery(), params()).unwrap();
    store
}

/// A new database path inside a temporary directory.
pub fn new_db() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    (dir, path)
}

/// Opens `path` and unseals it.
pub fn reopen(path: &Path) -> Store {
    let store = Store::open(path).unwrap();
    store.unseal(&pass()).unwrap();
    store
}

/// Edits the database file with a separate connection, like an offline attacker.
pub fn edit(path: &Path, sql: &str) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(sql).unwrap();
}

pub fn query_i64(path: &Path, sql: &str) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}
