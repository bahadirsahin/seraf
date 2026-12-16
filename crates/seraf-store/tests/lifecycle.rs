//! Seal-state lifecycle, passphrase changes and keystore tampering.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::Barrier;

use rusqlite::Connection;
use seraf_store::{
    KdfParams, Passphrase, PassphraseError, RecoveryKey, SealState, Store, StoreError,
};
use tempfile::TempDir;

const PASS: &str = "correct horse battery staple";

fn pass(s: &str) -> Passphrase {
    Passphrase::from_bytes(s.as_bytes()).unwrap()
}

fn recovery() -> RecoveryKey {
    RecoveryKey::generate().unwrap()
}

fn params() -> KdfParams {
    KdfParams::insecure_for_tests()
}

fn new_db() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    (dir, path)
}

fn initialized() -> (TempDir, PathBuf) {
    let (dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store
        .initialize(&pass(PASS), &recovery(), params())
        .unwrap();
    drop(store);
    (dir, path)
}

fn edit(path: &Path, sql: &str) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(sql).unwrap();
}

#[test]
fn store_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Store>();
}

#[test]
fn full_lifecycle() {
    let (_dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    assert_eq!(store.state(), SealState::Uninitialized);
    store
        .initialize(&pass(PASS), &recovery(), params())
        .unwrap();
    assert_eq!(store.state(), SealState::Unsealed);
    drop(store);

    let store = Store::open(&path).unwrap();
    assert_eq!(store.state(), SealState::Sealed);
    store.unseal(&pass(PASS)).unwrap();
    assert_eq!(store.state(), SealState::Unsealed);
    assert_eq!(store.seal(), SealState::Sealed);
    assert_eq!(store.state(), SealState::Sealed);
    store.unseal(&pass(PASS)).unwrap();
}

#[test]
fn state_names_are_lowercase_words() {
    assert_eq!(SealState::Uninitialized.to_string(), "uninitialized");
    assert_eq!(SealState::Sealed.to_string(), "sealed");
    assert_eq!(SealState::Unsealed.to_string(), "unsealed");
}

#[test]
fn wrong_passphrase_keeps_the_store_sealed() {
    let (_dir, path) = initialized();
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.unseal(&pass("not the right passphrase")),
        Err(StoreError::WrongPassphrase)
    ));
    assert_eq!(store.state(), SealState::Sealed);
}

#[test]
fn unseal_accepts_nfd_and_nfc_forms_alike() {
    let (_dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store
        .initialize(&pass("s\u{327}ifre parola uzun"), &recovery(), params())
        .unwrap();
    store.seal();
    store.unseal(&pass("\u{15f}ifre parola uzun")).unwrap();
}

#[test]
fn errors_for_wrong_states() {
    let (_dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.unseal(&pass(PASS)),
        Err(StoreError::NotInitialized)
    ));
    assert_eq!(store.seal(), SealState::Uninitialized);
    assert!(matches!(
        store.change_passphrase(&pass(PASS), &pass("another long passphrase"), params()),
        Err(StoreError::NotInitialized)
    ));
    store
        .initialize(&pass(PASS), &recovery(), params())
        .unwrap();
    assert!(matches!(
        store.initialize(&pass(PASS), &recovery(), params()),
        Err(StoreError::AlreadyInitialized)
    ));
    // Unsealed: no Argon2 run, so even a wrong passphrase reports "already unsealed".
    assert!(matches!(
        store.unseal(&pass("wrong")),
        Err(StoreError::AlreadyUnsealed)
    ));
    store.seal();
    assert!(matches!(
        store.initialize(&pass(PASS), &recovery(), params()),
        Err(StoreError::AlreadyInitialized)
    ));
}

#[test]
fn weak_passphrase_is_refused_at_init() {
    let (_dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.initialize(&pass("too short"), &recovery(), params()),
        Err(StoreError::Passphrase(PassphraseError::TooShort {
            min: 16
        }))
    ));
    assert_eq!(store.state(), SealState::Uninitialized);
}

#[test]
fn in_memory_store_works() {
    let store = Store::open_in_memory().unwrap();
    assert_eq!(store.state(), SealState::Uninitialized);
    store
        .initialize(&pass(PASS), &recovery(), params())
        .unwrap();
    assert_eq!(store.seal(), SealState::Sealed);
    store.unseal(&pass(PASS)).unwrap();
}

fn keystore_row(path: &Path) -> (Vec<u8>, i64, i64, i64, Vec<u8>, Vec<u8>) {
    let conn = Connection::open(path).unwrap();
    conn.query_row(
        "SELECT wrapped_master_key, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt, kek_check FROM keystore",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
    )
    .unwrap()
}

#[test]
fn change_passphrase_rewraps_the_master_key() {
    let (_dir, path) = initialized();
    let before = keystore_row(&path);
    let store = Store::open(&path).unwrap();
    let new = pass("a brand new passphrase!");

    // A wrong current passphrase changes nothing.
    assert!(matches!(
        store.change_passphrase(&pass("wrong wrong wrong wrong"), &new, params()),
        Err(StoreError::WrongPassphrase)
    ));
    // So does a weak new passphrase.
    assert!(matches!(
        store.change_passphrase(&pass(PASS), &pass("short"), params()),
        Err(StoreError::Passphrase(PassphraseError::TooShort { .. }))
    ));
    drop(store);
    assert_eq!(keystore_row(&path), before);

    let store = Store::open(&path).unwrap();
    store
        .change_passphrase(&pass(PASS), &new, params())
        .unwrap();
    // The seal state did not change.
    assert_eq!(store.state(), SealState::Sealed);
    drop(store);

    let after = keystore_row(&path);
    assert_ne!(after.0, before.0, "wrapped key");
    assert_ne!(after.4, before.4, "salt");
    assert_ne!(after.5, before.5, "check value");
    assert_eq!((after.1, after.2, after.3), (64, 1, 1));

    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.unseal(&pass(PASS)),
        Err(StoreError::WrongPassphrase)
    ));
    store.unseal(&new).unwrap();
    // While unsealed, a change keeps it unsealed.
    store
        .change_passphrase(&new, &pass(PASS), params())
        .unwrap();
    assert_eq!(store.state(), SealState::Unsealed);
}

#[test]
fn tampered_wrapped_key_is_corrupt() {
    // First byte (version), nonce, ciphertext and tag.
    for idx in [0_usize, 1, 12, 13, 44, 45, 60] {
        let (_dir, path) = initialized();
        let conn = Connection::open(&path).unwrap();
        let mut blob: Vec<u8> = conn
            .query_row("SELECT wrapped_master_key FROM keystore", [], |r| r.get(0))
            .unwrap();
        blob[idx] ^= 0x01;
        conn.execute("UPDATE keystore SET wrapped_master_key = ?1", [blob])
            .unwrap();
        drop(conn);
        let store = Store::open(&path).unwrap();
        assert!(
            matches!(store.unseal(&pass(PASS)), Err(StoreError::KeystoreCorrupt)),
            "byte {idx}"
        );
        assert_eq!(store.state(), SealState::Sealed);
    }
}

#[test]
fn wrong_length_wrapped_key_is_corrupt() {
    let (_dir, path) = initialized();
    edit(
        &path,
        "UPDATE keystore SET wrapped_master_key = zeroblob(60)",
    );
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.unseal(&pass(PASS)),
        Err(StoreError::KeystoreCorrupt)
    ));
}

#[test]
fn tampered_salt_or_check_value_reads_as_wrong_passphrase() {
    let (_dir, path) = initialized();
    edit(&path, "UPDATE keystore SET kek_check = zeroblob(32)");
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.unseal(&pass(PASS)),
        Err(StoreError::WrongPassphrase)
    ));
    drop(store);

    let (_dir, path) = initialized();
    edit(
        &path,
        "UPDATE keystore SET kdf_salt = x'00112233445566778899aabbccddeeff'",
    );
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.unseal(&pass(PASS)),
        Err(StoreError::WrongPassphrase)
    ));
}

#[test]
fn tampered_kdf_parameters_are_refused_or_fail() {
    let (_dir, path) = initialized();
    edit(&path, "UPDATE keystore SET kdf_memory_kib = 1099511627776");
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.unseal(&pass(PASS)),
        Err(StoreError::KeystoreCorrupt)
    ));
    drop(store);

    for sql in [
        "UPDATE keystore SET kdf_algorithm = 2",
        "UPDATE keystore SET kdf_iterations = 1000",
        "UPDATE keystore SET kdf_parallelism = 99",
        "UPDATE keystore SET kdf_salt = x'0011'",
        "UPDATE keystore SET kek_check = x'00'",
    ] {
        let (_d, p) = initialized();
        edit(&p, sql);
        let store = Store::open(&p).unwrap();
        assert!(
            matches!(store.unseal(&pass(PASS)), Err(StoreError::KeystoreCorrupt)),
            "{sql}"
        );
    }

    // Parameters that are valid but changed no longer match the stored check value.
    let (_d, p) = initialized();
    edit(&p, "UPDATE keystore SET kdf_iterations = 2");
    let store = Store::open(&p).unwrap();
    assert!(matches!(
        store.unseal(&pass(PASS)),
        Err(StoreError::WrongPassphrase)
    ));
}

#[test]
fn a_master_key_id_change_fails_authentication() {
    let (_dir, path) = initialized();
    edit(&path, "UPDATE keystore SET master_key_id = 2");
    let store = Store::open(&path).unwrap();
    assert!(matches!(
        store.unseal(&pass(PASS)),
        Err(StoreError::KeystoreCorrupt)
    ));
}

#[test]
fn concurrent_unseal_has_exactly_one_winner() {
    let (_dir, path) = initialized();
    let store = Store::open(&path).unwrap();
    let barrier = Barrier::new(2);
    let results: Vec<Result<(), StoreError>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    store.unseal(&pass(PASS))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let already = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::AlreadyUnsealed)))
        .count();
    assert_eq!((ok, already), (1, 1), "{results:?}");
    assert_eq!(store.state(), SealState::Unsealed);
}
