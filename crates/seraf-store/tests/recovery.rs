//! The recovery key and the audit log (ADR 0016): lifecycle, tampering and compatibility.
//!
//! Tests that tamper with the database drop the store first, edit the file with a
//! separate connection, and open it again.

#![allow(clippy::unwrap_used)]

mod common;

use std::path::Path;

use common::{PASS, name, new_db, params, pass, query_i64, recovery, slug};
use rusqlite::Connection;
use seraf_store::{
    AuditOutcome, Passphrase, PassphraseError, RecoveryKey, RecoveryOutcome, RecoveryRotation,
    RecoveryStatus, SealState, Store, StoreError, Target,
};

const NEW_PASS: &str = "a different passphrase entirely";

fn new_pass() -> Passphrase {
    Passphrase::from_bytes(NEW_PASS.as_bytes()).unwrap()
}

/// A file database, initialized with `key`, holding one variable. The store is dropped.
fn setup(key: &RecoveryKey) -> (tempfile::TempDir, std::path::PathBuf) {
    let (dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store.initialize(&pass(), key, params()).unwrap();
    store
        .set_variable(
            &Target::Global,
            &name("LOG_LEVEL"),
            &common::val("info"),
            false,
        )
        .unwrap();
    drop(store);
    (dir, path)
}

fn sealed(path: &Path) -> Store {
    let store = Store::open(path).unwrap();
    assert_eq!(store.state(), SealState::Sealed);
    store
}

fn level(store: &Store) -> String {
    store
        .get_variable(&Target::Global, &name("LOG_LEVEL"), None)
        .unwrap()
        .unwrap()
        .value
        .expose_secret()
        .to_owned()
}

/// Every byte of the keystore row that a passphrase change touches, as one text value.
fn keystore_row(path: &Path) -> String {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT hex(wrapped_master_key) || hex(kdf_salt) || hex(kek_check) || updated_at \
             FROM keystore",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

fn recovery_row(path: &Path) -> String {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT hex(wrapped_master_key) || hex(check_value) || master_key_id || created_at \
             FROM recovery_key",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

fn set_recovery_blob(path: &Path, column: &str, blob: &[u8]) {
    Connection::open(path)
        .unwrap()
        .execute(&format!("UPDATE recovery_key SET {column} = ?1"), [blob])
        .unwrap();
}

fn blob(path: &Path, column: &str) -> Vec<u8> {
    Connection::open(path)
        .unwrap()
        .query_row(&format!("SELECT {column} FROM recovery_key"), [], |r| {
            r.get(0)
        })
        .unwrap()
}

fn actions(store: &Store) -> Vec<(String, AuditOutcome)> {
    store
        .audit_events(100)
        .unwrap()
        .into_iter()
        .map(|e| (e.action, e.outcome))
        .collect()
}

#[test]
fn init_writes_the_recovery_row_and_one_audit_entry() {
    // `setup` also sets one variable, which is audited as well.
    let key = recovery();
    let (_dir, path) = setup(&key);
    assert_eq!(
        query_i64(&path, "SELECT count(*) FROM recovery_key WHERE id = 1"),
        1
    );
    let store = sealed(&path);
    assert_eq!(
        store.recovery_status().unwrap(),
        RecoveryStatus::Present(key.id())
    );
    let events = store.audit_events(10).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].action, "variable.set");
    assert_eq!(events[1].action, "keystore.init");
    assert_eq!(events[1].outcome, AuditOutcome::Success);
    assert_eq!(events[1].actor, "container");
    assert_eq!(events[1].detail, format!("recovery key {}", key.id()));
}

#[test]
fn an_uninitialized_store_reports_no_recovery_key() {
    let store = Store::open_in_memory().unwrap();
    assert_eq!(store.recovery_status().unwrap(), RecoveryStatus::Missing);
    assert_eq!(store.audit_events(10).unwrap().len(), 0);
}

#[test]
fn recover_unseals_a_sealed_store_and_replaces_the_passphrase() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let store = sealed(&path);
    assert_eq!(
        store.recover(&key, &new_pass(), params()).unwrap(),
        RecoveryOutcome::Unsealed
    );
    assert_eq!(store.state(), SealState::Unsealed);
    // The same master key: data written before still decrypts.
    assert_eq!(level(&store), "info");
    store.seal();
    assert!(matches!(
        store.unseal(&pass()),
        Err(StoreError::WrongPassphrase)
    ));
    store.unseal(&new_pass()).unwrap();
    assert_eq!(level(&store), "info");
    let events = store.audit_events(10).unwrap();
    assert_eq!(events[0].action, "recovery.unseal");
    assert_eq!(events[0].outcome, AuditOutcome::Success);
    assert_eq!(
        events[0].detail,
        format!("recovery key {}; passphrase replaced", key.id())
    );
}

#[test]
fn a_wrong_recovery_key_is_rejected_and_changes_nothing() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let keystore_before = keystore_row(&path);
    let recovery_before = recovery_row(&path);

    let store = sealed(&path);
    let wrong = recovery();
    assert!(matches!(
        store.recover(&wrong, &new_pass(), params()),
        Err(StoreError::WrongRecoveryKey)
    ));
    assert_eq!(store.state(), SealState::Sealed);
    let events = store.audit_events(10).unwrap();
    assert_eq!(events[0].action, "recovery.unseal");
    assert_eq!(events[0].outcome, AuditOutcome::Denied);
    assert_eq!(events[0].detail, "wrong recovery key");
    drop(store);

    assert_eq!(keystore_row(&path), keystore_before);
    assert_eq!(recovery_row(&path), recovery_before);
    // The old passphrase still unseals.
    let store = sealed(&path);
    store.unseal(&pass()).unwrap();
}

#[test]
fn a_short_new_passphrase_is_refused_and_changes_nothing() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let before = keystore_row(&path);
    let store = sealed(&path);
    let short = Passphrase::from_bytes(b"too short").unwrap();
    assert!(matches!(
        store.recover(&key, &short, params()),
        Err(StoreError::Passphrase(PassphraseError::TooShort { .. }))
    ));
    assert_eq!(store.state(), SealState::Sealed);
    drop(store);
    assert_eq!(keystore_row(&path), before);
}

#[test]
fn recover_on_an_unsealed_store_only_replaces_the_passphrase() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let store = Store::open(&path).unwrap();
    store.unseal(&pass()).unwrap();
    assert_eq!(
        store.recover(&key, &new_pass(), params()).unwrap(),
        RecoveryOutcome::PassphraseReplaced
    );
    assert_eq!(store.state(), SealState::Unsealed);
    assert_eq!(level(&store), "info");
    let events = store.audit_events(10).unwrap();
    assert_eq!(events[0].action, "passphrase.reset");
    assert_eq!(events[0].outcome, AuditOutcome::Success);
    store.seal();
    store.unseal(&new_pass()).unwrap();
}

#[test]
fn rotation_invalidates_the_old_key() {
    let old = recovery();
    let (_dir, path) = setup(&old);
    let new = recovery();
    let store = Store::open(&path).unwrap();
    store.unseal(&pass()).unwrap();
    let rotation = store.rotate_recovery_key(&pass(), &new).unwrap();
    assert_eq!(
        rotation,
        RecoveryRotation {
            previous: Some(old.id()),
            current: new.id()
        }
    );
    assert_eq!(
        store.recovery_status().unwrap(),
        RecoveryStatus::Present(new.id())
    );
    let events = store.audit_events(10).unwrap();
    assert_eq!(events[0].action, "recovery.rotate");
    assert_eq!(
        events[0].detail,
        format!("recovery key {} replaced by {}", old.id(), new.id())
    );
    drop(store);

    let store = sealed(&path);
    assert!(matches!(
        store.recover(&old, &new_pass(), params()),
        Err(StoreError::WrongRecoveryKey)
    ));
    assert_eq!(store.state(), SealState::Sealed);
    assert_eq!(
        store.recover(&new, &new_pass(), params()).unwrap(),
        RecoveryOutcome::Unsealed
    );
    assert_eq!(level(&store), "info");
}

#[test]
fn rotation_needs_the_passphrase_and_an_unsealed_store() {
    let old = recovery();
    let (_dir, path) = setup(&old);
    let new = recovery();

    // Sealed store.
    let store = sealed(&path);
    assert!(matches!(
        store.rotate_recovery_key(&pass(), &new),
        Err(StoreError::Sealed)
    ));
    store.unseal(&pass()).unwrap();

    // Wrong passphrase.
    assert!(matches!(
        store.rotate_recovery_key(&new_pass(), &new),
        Err(StoreError::WrongPassphrase)
    ));
    let events = store.audit_events(10).unwrap();
    assert_eq!(events[0].action, "recovery.rotate");
    assert_eq!(events[0].outcome, AuditOutcome::Denied);
    assert_eq!(events[0].detail, "wrong passphrase");
    store.seal();
    drop(store);

    // The recovery row is unchanged: the old key still works.
    let store = sealed(&path);
    assert_eq!(
        store.recovery_status().unwrap(),
        RecoveryStatus::Present(old.id())
    );
    store.recover(&old, &new_pass(), params()).unwrap();

    // Uninitialized store.
    let empty = Store::open_in_memory().unwrap();
    assert!(matches!(
        empty.rotate_recovery_key(&pass(), &new),
        Err(StoreError::NotInitialized)
    ));
}

#[test]
fn changing_the_passphrase_leaves_the_recovery_row_alone() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let before = recovery_row(&path);
    let store = Store::open(&path).unwrap();
    store.unseal(&pass()).unwrap();
    store
        .change_passphrase(&pass(), &new_pass(), params())
        .unwrap();
    let events = store.audit_events(10).unwrap();
    assert_eq!(events[0].action, "passphrase.change");
    assert_eq!(events[0].outcome, AuditOutcome::Success);
    drop(store);
    assert_eq!(recovery_row(&path), before);

    let store = sealed(&path);
    assert_eq!(
        store.recover(&key, &pass(), params()).unwrap(),
        RecoveryOutcome::Unsealed
    );
    assert_eq!(level(&store), "info");
}

#[test]
fn a_wrong_current_passphrase_is_audited_as_denied() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let store = Store::open(&path).unwrap();
    store.unseal(&pass()).unwrap();
    assert!(matches!(
        store.change_passphrase(&new_pass(), &new_pass(), params()),
        Err(StoreError::WrongPassphrase)
    ));
    let events = store.audit_events(10).unwrap();
    assert_eq!(events[0].action, "passphrase.change");
    assert_eq!(events[0].outcome, AuditOutcome::Denied);
}

#[test]
fn a_tampered_recovery_wrap_is_detected() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let wrapped = blob(&path, "wrapped_master_key");
    assert_eq!(wrapped.len(), 61);
    for i in 0..wrapped.len() {
        let mut bad = wrapped.clone();
        bad[i] ^= 0x01;
        set_recovery_blob(&path, "wrapped_master_key", &bad);
        let store = sealed(&path);
        assert!(
            matches!(
                store.recover(&key, &new_pass(), params()),
                Err(StoreError::KeystoreCorrupt)
            ),
            "byte {i}"
        );
        assert_eq!(store.state(), SealState::Sealed, "byte {i}");
    }
    // The passphrase path is independent of the damaged recovery wrap.
    sealed(&path).unseal(&pass()).unwrap();
}

#[test]
fn a_tampered_check_value_is_a_wrong_key() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let mut check = blob(&path, "check_value");
    check[10] ^= 0x80;
    set_recovery_blob(&path, "check_value", &check);
    let store = sealed(&path);
    assert!(matches!(
        store.recover(&key, &new_pass(), params()),
        Err(StoreError::WrongRecoveryKey)
    ));
    assert_eq!(store.state(), SealState::Sealed);
}

#[test]
fn recovery_blobs_of_the_wrong_length_are_corrupt() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let wrapped = blob(&path, "wrapped_master_key");
    let check = blob(&path, "check_value");
    let cases: [(&str, Vec<u8>); 3] = [
        ("wrapped_master_key", wrapped[..60].to_vec()),
        ("wrapped_master_key", [wrapped.as_slice(), &[0]].concat()),
        ("check_value", check[..31].to_vec()),
    ];
    for (column, bad) in cases {
        set_recovery_blob(&path, column, &bad);
        let store = sealed(&path);
        assert!(matches!(
            store.recover(&key, &new_pass(), params()),
            Err(StoreError::KeystoreCorrupt)
        ));
        assert!(matches!(
            store.recovery_status(),
            Err(StoreError::KeystoreCorrupt)
        ));
        drop(store);
        set_recovery_blob(&path, "wrapped_master_key", &wrapped);
        set_recovery_blob(&path, "check_value", &check);
    }
    // A damaged row can be replaced by rotating.
    set_recovery_blob(&path, "check_value", &check[..31]);
    let store = Store::open(&path).unwrap();
    store.unseal(&pass()).unwrap();
    let new = recovery();
    let rotation = store.rotate_recovery_key(&pass(), &new).unwrap();
    assert_eq!(rotation.previous, None);
    assert_eq!(
        store.recovery_status().unwrap(),
        RecoveryStatus::Present(new.id())
    );
}

#[test]
fn a_recovery_row_for_another_master_key_is_corrupt() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    // The foreign key only checks that a keystore row exists; the id is for another key.
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE recovery_key SET master_key_id = 2", [])
        .unwrap();
    let store = sealed(&path);
    assert!(matches!(
        store.recover(&key, &new_pass(), params()),
        Err(StoreError::KeystoreCorrupt)
    ));
    assert!(matches!(
        store.recovery_status(),
        Err(StoreError::KeystoreCorrupt)
    ));
    assert_eq!(store.state(), SealState::Sealed);
}

#[test]
fn a_deleted_recovery_row_means_no_recovery_key_and_never_locks_the_store() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    Connection::open(&path)
        .unwrap()
        .execute("DELETE FROM recovery_key", [])
        .unwrap();
    let store = sealed(&path);
    assert_eq!(store.recovery_status().unwrap(), RecoveryStatus::Missing);
    assert!(matches!(
        store.recover(&key, &new_pass(), params()),
        Err(StoreError::NoRecoveryKey)
    ));
    assert_eq!(store.state(), SealState::Sealed);
    store.unseal(&pass()).unwrap();

    let new = recovery();
    let rotation = store.rotate_recovery_key(&pass(), &new).unwrap();
    assert_eq!(rotation.previous, None);
    let events = store.audit_events(10).unwrap();
    assert_eq!(
        events[0].detail,
        format!("recovery key {} created", new.id())
    );
    store.seal();
    assert_eq!(
        store.recover(&new, &new_pass(), params()).unwrap(),
        RecoveryOutcome::Unsealed
    );
    assert_eq!(level(&store), "info");
}

#[test]
fn a_recovery_row_copied_from_another_store_does_not_match_this_stores_key() {
    let key_a = recovery();
    let key_b = recovery();
    let (_dir_a, path_a) = setup(&key_a);
    let (_dir_b, path_b) = setup(&key_b);
    let wrapped = blob(&path_b, "wrapped_master_key");
    let check = blob(&path_b, "check_value");
    set_recovery_blob(&path_a, "wrapped_master_key", &wrapped);
    set_recovery_blob(&path_a, "check_value", &check);
    let store = sealed(&path_a);
    assert!(matches!(
        store.recover(&key_a, &new_pass(), params()),
        Err(StoreError::WrongRecoveryKey)
    ));
    assert_eq!(store.state(), SealState::Sealed);
}

const V1_FIXTURE: &str = include_str!("fixtures/v1.sql");
const V1_PASSPHRASE: &str = "seraf fixture passphrase v1"; // gitleaks:allow

#[test]
fn an_m1_database_migrates_and_gets_its_first_recovery_key_by_rotation() {
    let (_dir, path) = new_db();
    Connection::open(&path)
        .unwrap()
        .execute_batch(V1_FIXTURE)
        .unwrap();
    drop(Store::open(&path).unwrap());
    assert_eq!(query_i64(&path, "PRAGMA user_version"), 5);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.recovery_status().unwrap(), RecoveryStatus::Missing);
    assert_eq!(store.audit_events(10).unwrap().len(), 0);
    let passphrase = Passphrase::from_bytes(V1_PASSPHRASE.as_bytes()).unwrap();
    store.unseal(&passphrase).unwrap();

    let key = recovery();
    let rotation = store.rotate_recovery_key(&passphrase, &key).unwrap();
    assert_eq!(rotation.previous, None);
    assert_eq!(rotation.current, key.id());
    store.seal();
    assert_eq!(
        store.recover(&key, &new_pass(), params()).unwrap(),
        RecoveryOutcome::Unsealed
    );
    let value = store
        .get_variable(&Target::Global, &name("LOG_LEVEL"), None)
        .unwrap()
        .unwrap();
    assert_eq!(value.value.expose_secret(), "info");
    let web = store.find_repository(&slug("web-app")).unwrap();
    assert!(web.is_some());
}

#[test]
fn audit_entries_never_contain_secrets() {
    let key = recovery();
    let wrong = recovery();
    let (_dir, path) = setup(&key);
    let store = sealed(&path);
    // A denied attempt with a wrong key, then a real recovery, a rotation and a change.
    assert!(store.recover(&wrong, &new_pass(), params()).is_err());
    store.recover(&key, &new_pass(), params()).unwrap();
    let rotated = recovery();
    assert!(store.rotate_recovery_key(&pass(), &rotated).is_err());
    store.rotate_recovery_key(&new_pass(), &rotated).unwrap();
    let third = Passphrase::from_bytes(b"yet another passphrase here").unwrap();
    store
        .change_passphrase(&new_pass(), &third, params())
        .unwrap();

    let events = store.audit_events(100).unwrap();
    assert!(events.iter().any(|e| e.outcome == AuditOutcome::Denied));
    let all: String = events
        .iter()
        .map(|e| format!("{} {} {} {}", e.actor, e.action, e.detail, e.id))
        .collect::<Vec<_>>()
        .join("\n");
    let compact = |k: &RecoveryKey| k.to_text().expose_secret().replace('-', "");
    for secret in [
        PASS.to_owned(),
        NEW_PASS.to_owned(),
        "yet another passphrase here".to_owned(),
        key.to_text().expose_secret().to_owned(),
        compact(&key),
        compact(&wrong),
        compact(&rotated),
        // The id of a key that was only typed, never installed.
        wrong.id().to_string(),
    ] {
        assert!(!all.contains(&secret), "audit log leaked a secret");
    }
    let order: Vec<_> = actions(&store).into_iter().map(|(a, _)| a).collect();
    assert_eq!(
        order,
        [
            "passphrase.change",
            "recovery.rotate",
            "recovery.rotate",
            "recovery.unseal",
            "recovery.unseal",
            "variable.set",
            "keystore.init"
        ]
    );
}

#[test]
fn the_database_is_checkpointed_after_a_change() {
    let key = recovery();
    let (_dir, path) = setup(&key);
    let store = Store::open(&path).unwrap();
    store.unseal(&pass()).unwrap();
    store.rotate_recovery_key(&pass(), &recovery()).unwrap();
    let wal = path.with_extension("db-wal");
    let len = std::fs::metadata(&wal).map_or(0, |m| m.len());
    assert_eq!(len, 0, "the WAL still holds the replaced wrap");
}
