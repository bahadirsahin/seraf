//! Online backup and offline restore (ADR 0022): consistency, protection of the
//! files, validation of the input, the forced access review and the round trip.

#![allow(clippy::unwrap_used, clippy::assert_is_empty)]

mod common;

use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use common::{env, name, params, pass, recovery, slug, val};
use rusqlite::Connection;
use seraf_core::{IdentityKind, IdentityName};
use seraf_store::{
    AccessStatus, Passphrase, RecoveryKey, RecoveryStatus, SealState, Store, StoreError, Target,
    restore,
};
use tempfile::TempDir;

const FIXTURE_V1: &str = include_str!("fixtures/v1.sql");
const FIXTURE_V2: &str = include_str!("fixtures/v2.sql");
const FIXTURE_V3: &str = include_str!("fixtures/v3.sql");
const FIXTURE_PASSPHRASE_V1: &str = "seraf fixture passphrase v1"; // gitleaks:allow
const FIXTURE_PASSPHRASE_V2: &str = "seraf fixture passphrase v2"; // gitleaks:allow
const FIXTURE_V4: &str = include_str!("fixtures/v4.sql");
const FIXTURE_PASSPHRASE_V3: &str = "seraf fixture passphrase v3"; // gitleaks:allow

/// A live, initialized, unsealed store on disk with some data and access data.
struct Live {
    _dir: TempDir,
    path: PathBuf,
    store: Store,
    recovery: RecoveryKey,
}

fn private_dir() -> TempDir {
    // Canonical, as the backup directory check refuses symlinks (macOS `/var` is one).
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let dir = tempfile::tempdir_in(base).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn iname(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

fn live() -> Live {
    let dir = private_dir();
    let path = dir.path().join("seraf.db");
    let store = Store::open(&path).unwrap();
    let recovery = recovery();
    store.initialize(&pass(), &recovery, params()).unwrap();
    store
        .set_variable(&Target::Global, &name("LOG_LEVEL"), &val("info"), false)
        .unwrap();
    let repo = store.ensure_repository(&slug("web-app")).unwrap();
    let production = store.ensure_environment(&repo, &env("production")).unwrap();
    store
        .set_variable(
            &Target::Environment(production),
            &name("DB_PASSWORD"),
            &val("s3cr3t-value"),
            true,
        )
        .unwrap();
    store
        .create_identity(&iname("runner-one"), IdentityKind::Runner)
        .unwrap();
    store
        .create_identity(&iname("runner-two"), IdentityKind::Runner)
        .unwrap();
    Live {
        _dir: dir,
        path,
        store,
        recovery,
    }
}

fn new_pass() -> Passphrase {
    Passphrase::from_bytes(b"a brand new passphrase").unwrap()
}

fn generation(store: &Store) -> u64 {
    match store.access_status() {
        AccessStatus::Verified { generation } => generation,
        other => panic!("access data is not verified: {other:?}"),
    }
}

fn read_value(store: &Store, target: &Target, n: &str) -> String {
    store
        .get_variable(target, &name(n), None)
        .unwrap()
        .unwrap()
        .value
        .expose_secret()
        .to_owned()
}

fn check_live_data(store: &Store) {
    assert_eq!(read_value(store, &Target::Global, "LOG_LEVEL"), "info");
    let repo = store.find_repository(&slug("web-app")).unwrap().unwrap();
    let production = store
        .find_environment(&repo, &env("production"))
        .unwrap()
        .unwrap();
    let v = store
        .get_variable(&Target::Environment(production), &name("DB_PASSWORD"), None)
        .unwrap()
        .unwrap();
    assert_eq!(v.value.expose_secret(), "s3cr3t-value");
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

/// Restores `bytes` into `db`.
fn restore_bytes(bytes: &[u8], db: &Path) -> Result<seraf_store::RestoreSummary, StoreError> {
    let mut input = bytes;
    restore(&mut input, db)
}

/// Opens a copy as a store and unseals it with the live passphrase.
fn open_copy(path: &Path) -> Store {
    let store = Store::open(path).unwrap();
    store.unseal(&pass()).unwrap();
    store
}

// ---- backup ----

#[test]
fn vacuum_into_works_under_the_stores_pragmas() {
    // The spike: the live connection is DEFENSIVE, EXCLUSIVE, WAL, secure_delete and
    // trusted_schema=OFF, with recent writes still in the WAL.
    let live = live();
    let out = private_dir();
    let (path, summary) = live.store.backup_into(out.path(), true).unwrap();
    let conn = Connection::open(&path).unwrap();
    let ok: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ok, "ok");
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(usize::try_from(version).unwrap(), summary.schema_version);
    let variables: i64 = conn
        .query_row("SELECT count(*) FROM variables", [], |r| r.get(0))
        .unwrap();
    assert_eq!(variables, 2);
    drop(conn);
    // It opens with the same passphrase.
    check_live_data(&open_copy(&path));
}

#[test]
fn an_unsealed_backup_is_verified_and_opens_with_the_passphrase_and_the_recovery_key() {
    let live = live();
    let out = private_dir();
    let (path, summary) = live.store.backup_into(out.path(), false).unwrap();

    let live_generation = generation(&live.store);
    assert_eq!(summary.generation, Some(live_generation));
    assert_eq!(summary.generation_verified, Some(true));
    assert_eq!(summary.counts.variables, 2);
    assert_eq!(summary.counts.identities, 2);
    assert_eq!(summary.master_key_id, 1);
    assert_eq!(summary.bytes, std::fs::metadata(&path).unwrap().len());
    assert_eq!(
        live.store.recovery_status().unwrap(),
        RecoveryStatus::Present(live.recovery.id())
    );
    assert_eq!(summary.recovery_key, Some(live.recovery.id()));

    let copy = open_copy(&path);
    check_live_data(&copy);
    assert_eq!(generation(&copy), live_generation);
    drop(copy);

    // The recovery key unseals the copy too, with a new passphrase.
    let copy = Store::open(&path).unwrap();
    let new = Passphrase::from_bytes(b"another passphrase entirely").unwrap();
    copy.recover(&live.recovery, &new, params()).unwrap();
    assert_eq!(copy.state(), SealState::Unsealed);
    check_live_data(&copy);
}

#[test]
fn a_sealed_store_can_be_backed_up_and_the_generation_is_as_stored() {
    let live = live();
    let live_generation = generation(&live.store);
    live.store.seal();
    let out = private_dir();
    let (path, summary) = live.store.backup_into(out.path(), false).unwrap();
    assert_eq!(summary.generation, Some(live_generation));
    assert_eq!(summary.generation_verified, None);
    assert!(summary.access_changed_at.is_some());
    check_live_data(&open_copy(&path));
}

#[test]
fn an_uninitialized_store_cannot_be_backed_up() {
    let dir = private_dir();
    let store = Store::open(&dir.path().join("seraf.db")).unwrap();
    let out = private_dir();
    assert!(matches!(
        store.backup_into(out.path(), false),
        Err(StoreError::NotInitialized)
    ));
    assert!(names_in(out.path()).is_empty());
}

#[test]
fn a_backup_taken_while_writes_run_is_consistent() {
    let live = live();
    let out = private_dir();
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut i = 0_u32;
            while !stop.load(Ordering::Relaxed) {
                live.store
                    .set_variable(
                        &Target::Global,
                        &name(&format!("WRITER_{}", i % 40)),
                        &val(&format!("value-{i}")),
                        i.is_multiple_of(2),
                    )
                    .unwrap();
                i += 1;
            }
            i
        });
        let mut paths = Vec::new();
        for _ in 0..4 {
            let (path, summary) = live.store.backup_into(out.path(), false).unwrap();
            assert_eq!(summary.generation_verified, Some(true));
            paths.push(path);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        stop.store(true, Ordering::Relaxed);
        assert!(writer.join().unwrap() > 0);
        for path in &paths {
            let copy = open_copy(path);
            // Every listed variable's current version exists and authenticates.
            let listed = copy.list_all_variables().unwrap();
            assert!(listed.len() >= 2);
            check_live_data(&copy);
            assert!(copy.verify_access().unwrap().is_ok());
            drop(copy);
            let conn = Connection::open(path).unwrap();
            let missing: i64 = conn
                .query_row(
                    "SELECT count(*) FROM variables v WHERE NOT EXISTS \
                     (SELECT 1 FROM variable_versions vv \
                      WHERE vv.variable_id = v.id AND vv.version = v.current_version)",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(missing, 0);
        }
    });
}

#[test]
fn the_backup_file_is_private_named_and_audited_and_stale_staging_files_go() {
    let live = live();
    let out = private_dir();
    let stale = out.path().join(".seraf-backup-0011223344556677.tmp");
    std::fs::write(&stale, b"leftover").unwrap();
    let stale_journal = out
        .path()
        .join(".seraf-backup-0011223344556677.tmp-journal");
    std::fs::write(&stale_journal, b"leftover").unwrap();
    // A file a client may still be streaming (young) is not touched by a backup.
    let young = out.path().join(".seraf-backup-8899aabbccddeeff.tmp");
    std::fs::write(&young, b"in flight").unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600);
    for p in [&stale, &stale_journal] {
        std::fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
    let other = out.path().join("keep.txt");
    std::fs::write(&other, b"keep").unwrap();

    let (path, summary) = live.store.backup_into(out.path(), false).unwrap();
    assert!(!stale.exists());
    assert!(!stale_journal.exists());
    assert!(young.exists());
    assert!(other.exists());
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    let file_name = path.file_name().unwrap().to_str().unwrap().to_owned();
    let expected_tail = format!("-g{}.db", summary.generation.unwrap());
    assert!(
        file_name.starts_with("seraf-") && file_name.ends_with(&expected_tail),
        "{file_name}"
    );
    // The stamp is `YYYYMMDDTHHMMZ`.
    let stamp = &file_name["seraf-".len()..file_name.len() - expected_tail.len()];
    assert_eq!(stamp.len(), 14, "{stamp}");
    assert!(stamp.ends_with('Z') && stamp.as_bytes()[8] == b'T');
    assert_eq!(names_in(out.path()), {
        let mut v = vec![
            file_name,
            "keep.txt".to_owned(),
            ".seraf-backup-8899aabbccddeeff.tmp".to_owned(),
        ];
        v.sort();
        v
    });

    let events = live.store.audit_events(5).unwrap();
    assert_eq!(events[0].action, "store.backup");
    assert!(
        events[0].detail.contains("verified"),
        "{}",
        events[0].detail
    );

    // A second backup in the same minute never replaces the first.
    let (second, _) = live.store.backup_into(out.path(), false).unwrap();
    assert_ne!(second, path);
    assert!(path.exists());
}

#[test]
fn a_staging_backup_has_the_staging_name_and_mode() {
    let live = live();
    let out = private_dir();
    let (path, _) = live.store.backup_into(out.path(), true).unwrap();
    let file_name = path.file_name().unwrap().to_str().unwrap();
    assert!(file_name.starts_with(".seraf-backup-"));
    assert!(file_name.rsplit('.').next().is_some_and(|e| e == "tmp"));
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
}

#[test]
fn the_ciphertext_of_a_deleted_variable_is_absent_from_the_copy() {
    let live = live();
    let out = private_dir();
    live.store
        .set_variable(
            &Target::Global,
            &name("SHORT_LIVED"),
            &val("gone-soon"),
            true,
        )
        .unwrap();
    let (before, _) = live.store.backup_into(out.path(), false).unwrap();
    let conn = Connection::open(&before).unwrap();
    let blob: Vec<u8> = conn
        .query_row(
            "SELECT vv.value_blob FROM variable_versions vv \
             JOIN variables v ON v.id = vv.variable_id WHERE v.name = 'SHORT_LIVED'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    drop(conn);
    assert!(blob.len() > 16);
    let contains = |bytes: &[u8]| bytes.windows(blob.len()).any(|w| w == blob.as_slice());
    assert!(contains(&std::fs::read(&before).unwrap()));

    assert!(
        live.store
            .delete_variable(&Target::Global, &name("SHORT_LIVED"))
            .unwrap()
    );
    let (after, _) = live.store.backup_into(out.path(), false).unwrap();
    assert!(!contains(&std::fs::read(&after).unwrap()));
}

#[test]
fn an_unsafe_backup_directory_is_refused_and_nothing_is_written() {
    let live = live();
    let base = private_dir();

    let missing = base.path().join("missing");
    for staging in [false, true] {
        assert!(matches!(
            live.store.backup_into(&missing, staging),
            Err(StoreError::BackupDirMissing(_))
        ));
    }

    let real = base.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = base.path().join("link");
    symlink(&real, &link).unwrap();

    let group_writable = base.path().join("group");
    std::fs::create_dir(&group_writable).unwrap();
    std::fs::set_permissions(&group_writable, std::fs::Permissions::from_mode(0o770)).unwrap();

    let other_readable = base.path().join("other");
    std::fs::create_dir(&other_readable).unwrap();
    std::fs::set_permissions(&other_readable, std::fs::Permissions::from_mode(0o705)).unwrap();

    let file = base.path().join("file");
    std::fs::write(&file, b"x").unwrap();

    for bad in [&link, &group_writable, &other_readable, &file] {
        for staging in [false, true] {
            assert!(
                matches!(
                    live.store.backup_into(bad, staging),
                    Err(StoreError::BackupDirUnsafe(_))
                ),
                "{}",
                bad.display()
            );
        }
    }
    // Owned by someone else: the root directory (not when the tests run as root).
    if !nix::unistd::geteuid().is_root() {
        assert!(matches!(
            live.store.backup_into(Path::new("/"), false),
            Err(StoreError::BackupDirUnsafe(_))
        ));
    }
    assert!(names_in(&real).is_empty());
    assert!(names_in(&group_writable).is_empty());
    assert!(names_in(&other_readable).is_empty());
}

// ---- restore ----

/// A valid backup of `live`, as bytes, with its summary.
fn backup_bytes(live: &Live) -> Vec<u8> {
    let out = private_dir();
    let (path, _) = live.store.backup_into(out.path(), false).unwrap();
    std::fs::read(path).unwrap()
}

#[test]
fn restore_into_an_empty_directory_round_trips() {
    let live = live();
    let bytes = backup_bytes(&live);
    let live_generation = generation(&live.store);

    let target = private_dir();
    let db = target.path().join("seraf.db");
    let summary = restore_bytes(&bytes, &db).unwrap();
    assert_eq!(summary.schema_version, 7);
    assert_eq!(summary.generation, Some(live_generation));
    assert_eq!(summary.counts.variables, 2);
    assert_eq!(summary.recovery_key, Some(live.recovery.id()));
    assert!(summary.access_review_required);
    assert_eq!(std::fs::metadata(&db).unwrap().mode() & 0o777, 0o600);
    // Only the database: staging files are gone and no write-ahead log was left behind.
    assert_eq!(names_in(target.path()), ["seraf.db"]);

    let restored = open_copy(&db);
    check_live_data(&restored);
    assert_eq!(
        restored.recovery_status().unwrap(),
        RecoveryStatus::Present(live.recovery.id())
    );
    let events = restored.audit_events(3).unwrap();
    assert_eq!(events[0].action, "store.restore");
}

#[test]
fn a_backup_round_trip_keeps_the_lifecycle_rows() {
    use seraf_store::{ExpirySpec, LifecycleChange};
    let live = live();
    let change = LifecycleChange {
        enabled: Some(false),
        expiry: ExpirySpec::Days(30),
        ..LifecycleChange::default()
    };
    let target = seraf_store::TargetName::Global;
    live.store
        .set_variable_lifecycle_as(
            &seraf_auth::audit::Actor::Container,
            &target,
            &name("LOG_LEVEL"),
            &change,
        )
        .unwrap();
    let before = live.store.list_variable_lifecycles().unwrap();
    assert_eq!(before.len(), 1);
    let bytes = backup_bytes(&live);
    let live_generation = generation(&live.store);

    let dir = private_dir();
    let db = dir.path().join("seraf.db");
    let summary = restore_bytes(&bytes, &db).unwrap();
    assert!(summary.access_review_required);
    let restored = open_copy(&db);
    // The rows came across, but the review is forced before anything is served.
    let AccessStatus::Failed(report) = restored.access_status() else {
        panic!("the access data must be failed after a restore");
    };
    assert!(report.restored);
    let verified = restored.verify_access().unwrap();
    restored
        .accept_access(live_generation, &verified.fingerprint())
        .unwrap();
    assert_eq!(restored.list_variable_lifecycles().unwrap(), before);
    assert!(restored.verify_access().unwrap().is_ok());
}

#[test]
fn a_restored_store_stays_closed_until_the_access_data_is_accepted() {
    let live = live();
    let bytes = backup_bytes(&live);
    let live_generation = generation(&live.store);
    let target = private_dir();
    let db = target.path().join("seraf.db");
    restore_bytes(&bytes, &db).unwrap();

    // The set MAC on disk is all zeros.
    let mac: Vec<u8> = Connection::open(&db)
        .unwrap()
        .query_row("SELECT set_mac FROM access_integrity", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mac, vec![0_u8; 32]);

    let restored = open_copy(&db);
    // The data unseals, but the runner API's access data is failed.
    check_live_data(&restored);
    let AccessStatus::Failed(report) = restored.access_status() else {
        panic!("the access data must be failed after a restore");
    };
    assert!(report.restored);
    assert!(!report.set_mac_ok);
    assert!(report.failed_rows.is_empty());
    let advice = report.advice();
    assert!(advice.contains("restored from a backup"), "{advice}");
    assert!(advice.contains("serafd access accept"), "{advice}");
    assert!(advice.contains("serafd access reset"), "{advice}");
    assert!(
        advice.contains(
            "first block the runners' access to the port, because accepting opens the runner API"
        ),
        "{advice}"
    );
    assert!(
        advice.contains("and revoke and remove again what was revoked or removed after the backup"),
        "{advice}"
    );
    // Changes to the access data are refused while it is failed.
    assert!(
        restored
            .create_identity(&iname("runner-three"), IdentityKind::Runner)
            .is_err()
    );

    let verified = restored.verify_access().unwrap();
    assert!(verified.restored);
    let new = restored
        .accept_access(live_generation, &verified.fingerprint())
        .unwrap();
    assert!(new > live_generation);
    assert_eq!(generation(&restored), new);
    restored
        .create_identity(&iname("runner-three"), IdentityKind::Runner)
        .unwrap();
    // After accepting, the next unseal is clean.
    restored.seal();
    restored.unseal(&pass()).unwrap();
    assert_eq!(generation(&restored), new + 1);
}

#[test]
fn restore_refuses_an_initialized_target_and_leaves_it_untouched() {
    let live = live();
    let bytes = backup_bytes(&live);

    let target = private_dir();
    let db = target.path().join("seraf.db");
    {
        let other = Store::open(&db).unwrap();
        other.initialize(&pass(), &recovery(), params()).unwrap();
    }
    let before = std::fs::read(&db).unwrap();
    assert!(matches!(
        restore_bytes(&bytes, &db),
        Err(StoreError::RestoreTargetNotEmpty(_))
    ));
    assert_eq!(std::fs::read(&db).unwrap(), before);
    assert_eq!(names_in(target.path()), ["seraf.db"]);

    // A database that a running serafd holds is refused too, whatever its state.
    let result = restore_bytes(&bytes, &live.path);
    assert!(
        matches!(
            result,
            Err(StoreError::DatabaseLocked | StoreError::RestoreTargetNotEmpty(_))
        ),
        "{result:?}"
    );
    check_live_data(&live.store);
}

#[test]
fn restore_over_an_uninitialized_database_is_allowed() {
    let live = live();
    let bytes = backup_bytes(&live);
    let target = private_dir();
    let db = target.path().join("seraf.db");
    drop(Store::open(&db).unwrap());
    assert!(db.exists());
    restore_bytes(&bytes, &db).unwrap();
    check_live_data(&open_copy(&db));

    // An empty file is fine too.
    let other = private_dir();
    let db = other.path().join("seraf.db");
    std::fs::write(&db, b"").unwrap();
    restore_bytes(&bytes, &db).unwrap();
    check_live_data(&open_copy(&db));
}

#[test]
fn restore_refuses_leftover_siblings_a_symlink_and_a_missing_directory() {
    let live = live();
    let bytes = backup_bytes(&live);

    let target = private_dir();
    let db = target.path().join("seraf.db");
    std::fs::write(target.path().join("seraf.db-wal"), b"x").unwrap();
    assert!(matches!(
        restore_bytes(&bytes, &db),
        Err(StoreError::RestoreTargetNotEmpty(_))
    ));
    assert!(!db.exists());

    let target = private_dir();
    let victim = target.path().join("victim");
    std::fs::write(&victim, b"precious").unwrap();
    let db = target.path().join("seraf.db");
    symlink(&victim, &db).unwrap();
    assert!(matches!(
        restore_bytes(&bytes, &db),
        Err(StoreError::RestoreTargetNotEmpty(_))
    ));
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious");

    assert!(matches!(
        restore_bytes(&bytes, &target.path().join("nope").join("seraf.db")),
        Err(StoreError::DataDirUnusable(_))
    ));
}

/// Applies `sql` to a copy of `bytes` and returns the changed file.
fn tamper(bytes: &[u8], sql: &str) -> Vec<u8> {
    let dir = private_dir();
    let path = dir.path().join("x.db");
    std::fs::write(&path, bytes).unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
    conn.execute_batch(sql).unwrap();
    drop(conn);
    std::fs::read(&path).unwrap()
}

fn assert_refused_cleanly(bytes: &[u8]) -> StoreError {
    let target = private_dir();
    let db = target.path().join("seraf.db");
    let err = restore_bytes(bytes, &db).unwrap_err();
    assert!(!db.exists(), "a refused restore left a database behind");
    assert!(
        names_in(target.path()).is_empty(),
        "leftovers: {:?}",
        names_in(target.path())
    );
    err
}

#[test]
fn restore_refuses_bad_inputs_without_leaving_files() {
    let live = live();
    let bytes = backup_bytes(&live);

    // A newer schema.
    let newer = tamper(&bytes, "PRAGMA user_version = 99;");
    assert!(matches!(
        assert_refused_cleanly(&newer),
        StoreError::BackupTooNew {
            found: 99,
            supported: 7
        }
    ));
    // Another application id.
    let other_app = tamper(&bytes, "PRAGMA application_id = 1234;");
    assert!(matches!(
        assert_refused_cleanly(&other_app),
        StoreError::BackupInvalid(_)
    ));
    // A planted trigger changes the schema.
    let trigger = tamper(
        &bytes,
        "CREATE TRIGGER evil AFTER INSERT ON repositories BEGIN SELECT 1; END;",
    );
    assert!(matches!(
        assert_refused_cleanly(&trigger),
        StoreError::BackupInvalid(why) if why.contains("schema")
    ));
    // A dropped index changes it too.
    let dropped = tamper(&bytes, "DROP INDEX variables_identity;");
    assert!(matches!(
        assert_refused_cleanly(&dropped),
        StoreError::BackupInvalid(_)
    ));
    // Truncated: cut in the middle, and cut inside the header.
    for len in [bytes.len() / 2, bytes.len() - 4096, 10, 0] {
        assert!(
            matches!(
                assert_refused_cleanly(&bytes[..len]),
                StoreError::BackupInvalid(_)
            ),
            "length {len}"
        );
    }
    // Not a database at all.
    assert!(matches!(
        assert_refused_cleanly(b"just some text, not a database at all......"),
        StoreError::BackupInvalid(_)
    ));
    // Key-derivation settings larger than serafd writes (4 GiB of Argon2 memory): refused
    // by reading the row, without running Argon2.
    let huge = tamper(&bytes, "UPDATE keystore SET kdf_memory_kib = 4194304;");
    assert!(matches!(
        assert_refused_cleanly(&huge),
        StoreError::BackupInvalid(why) if why.contains("key-derivation")
    ));
    let many = tamper(&bytes, "UPDATE keystore SET kdf_iterations = 64;");
    assert!(matches!(
        assert_refused_cleanly(&many),
        StoreError::BackupInvalid(_)
    ));
    // A SQLite file without a keystore row.
    let empty_store = {
        let dir = private_dir();
        let path = dir.path().join("e.db");
        drop(Store::open(&path).unwrap());
        std::fs::read(&path).unwrap()
    };
    assert!(matches!(
        assert_refused_cleanly(&empty_store),
        StoreError::BackupInvalid(why) if why.contains("keystore")
    ));
    // Damaged rows: a foreign key that points nowhere.
    let orphan = tamper(
        &bytes,
        "PRAGMA foreign_keys = OFF; \
         UPDATE variable_versions SET variable_id = 9999 \
         WHERE variable_id = (SELECT min(variable_id) FROM variable_versions);",
    );
    assert!(matches!(
        assert_refused_cleanly(&orphan),
        StoreError::BackupInvalid(_)
    ));
}

#[test]
fn a_failing_input_never_leaves_a_partial_database() {
    struct Failing<'a> {
        data: &'a [u8],
        sent: bool,
    }
    impl Read for Failing<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Err(std::io::Error::other("the pipe broke"));
            }
            self.sent = true;
            let n = self.data.len().min(buf.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            Ok(n)
        }
    }
    let live = live();
    let bytes = backup_bytes(&live);
    let target = private_dir();
    let db = target.path().join("seraf.db");
    let mut input = Failing {
        data: &bytes[..bytes.len() / 2],
        sent: false,
    };
    assert!(matches!(restore(&mut input, &db), Err(StoreError::Io(_))));
    assert!(names_in(target.path()).is_empty());
}

fn dump_fixture(sql: &str) -> Vec<u8> {
    let dir = private_dir();
    let path = dir.path().join("f.db");
    Connection::open(&path).unwrap().execute_batch(sql).unwrap();
    std::fs::read(&path).unwrap()
}

#[test]
fn old_schema_versions_restore_without_migration_and_migrate_on_open() {
    for (version, sql, passphrase, audited, has_mac) in [
        (1_i64, FIXTURE_V1, FIXTURE_PASSPHRASE_V1, false, false),
        (2, FIXTURE_V2, FIXTURE_PASSPHRASE_V2, true, false),
        (3, FIXTURE_V3, FIXTURE_PASSPHRASE_V3, true, true),
    ] {
        let bytes = dump_fixture(sql);
        let target = private_dir();
        let db = target.path().join("seraf.db");
        let summary = restore_bytes(&bytes, &db).unwrap();
        assert_eq!(summary.schema_version, usize::try_from(version).unwrap());
        assert_eq!(summary.access_review_required, has_mac);

        // Still at its own version: nothing was migrated.
        {
            let conn = Connection::open(&db).unwrap();
            let v: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(v, version);
            if audited {
                let n: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM audit_log WHERE action = 'store.restore'",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(n, 1, "v{version}");
            }
            if has_mac {
                let mac: Vec<u8> = conn
                    .query_row("SELECT set_mac FROM access_integrity", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(mac, vec![0_u8; 32]);
            }
        }

        // `serve` (here: open) migrates it, and it unseals with its passphrase.
        let store = Store::open(&db).unwrap();
        store
            .unseal(&Passphrase::from_bytes(passphrase.as_bytes()).unwrap())
            .unwrap();
        assert_eq!(
            read_value(&store, &Target::Global, "LOG_LEVEL"),
            "info",
            "v{version}"
        );
        if has_mac {
            let AccessStatus::Failed(report) = store.access_status() else {
                panic!("v{version}: the access data must need review");
            };
            assert!(report.restored);
        }
        drop(store);
        let migrated: i64 = Connection::open(&db)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(migrated, 7, "v{version}");
    }
}

/// A backup of version 4 holds editors and viewers: restore keeps it as it is, `serve` migrates
/// it, and its first unseal converts the accounts, whatever the access check said. The access
/// data of this fixture is empty, so the restore zeroes nothing here; the conversion does not
/// depend on it either way.
#[test]
fn a_version_4_backup_restores_then_migrates_then_converts_at_unseal() {
    let bytes = dump_fixture(FIXTURE_V4);
    let target = private_dir();
    let db = target.path().join("seraf.db");
    let summary = restore_bytes(&bytes, &db).unwrap();
    assert_eq!(summary.schema_version, 4);
    // Restore never migrates: the roles are the old ones.
    let roles = |path: &Path| -> Vec<String> {
        Connection::open(path)
            .unwrap()
            .prepare("SELECT role FROM operator_users ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(roles(&db), ["admin", "editor", "viewer", "editor"]);

    let store = Store::open(&db).unwrap();
    store
        .unseal(&Passphrase::from_bytes(b"correct horse battery staple").unwrap())
        .unwrap();
    let report = store.take_role_merge_report().unwrap();
    assert_eq!(report.converted.len(), 3);
    assert!(report.failed.is_empty());
    drop(store);
    assert_eq!(roles(&db), ["admin", "user", "user", "user"]);
    // Rolled back to the same backup again, it is converted again: editor does not come back.
    let again = private_dir();
    let db2 = again.path().join("seraf.db");
    restore_bytes(&bytes, &db2).unwrap();
    let store = Store::open(&db2).unwrap();
    store
        .unseal(&Passphrase::from_bytes(b"correct horse battery staple").unwrap())
        .unwrap();
    assert_eq!(store.take_role_merge_report().unwrap().converted.len(), 3);
    drop(store);
    assert_eq!(roles(&db2), ["admin", "user", "user", "user"]);
}

#[test]
fn a_backup_from_before_a_passphrase_change_opens_only_with_the_old_passphrase() {
    // A later re-wrap does not reach older copies.
    let live = live();
    let before = backup_bytes(&live);
    let new = new_pass();
    live.store
        .change_passphrase(&pass(), &new, params())
        .unwrap();
    let after = backup_bytes(&live);

    for (bytes, opens, refuses) in [(&before, pass(), new_pass()), (&after, new_pass(), pass())] {
        let dir = private_dir();
        let db = dir.path().join("seraf.db");
        restore_bytes(bytes, &db).unwrap();
        let store = Store::open(&db).unwrap();
        assert!(matches!(
            store.unseal(&refuses),
            Err(StoreError::WrongPassphrase)
        ));
        store.unseal(&opens).unwrap();
        check_live_data(&store);
    }
}

#[test]
fn backups_from_before_and_after_a_rekey_each_restore_with_their_own_keys() {
    let live = live();
    let before = backup_bytes(&live);
    let new_recovery = recovery();
    let outcome = live
        .store
        .rekey(&pass(), &new_pass(), &new_recovery, params())
        .unwrap();
    assert_eq!(outcome.master_key_id, 2);
    let after = backup_bytes(&live);

    for (bytes, opens, refuses, master_key_id, key) in [
        (&before, pass(), new_pass(), 1, live.recovery.id()),
        (&after, new_pass(), pass(), 2, new_recovery.id()),
    ] {
        let dir = private_dir();
        let db = dir.path().join("seraf.db");
        let summary = restore_bytes(bytes, &db).unwrap();
        assert_eq!(summary.master_key_id, master_key_id);
        assert_eq!(summary.recovery_key, Some(key));
        let store = Store::open(&db).unwrap();
        assert!(matches!(
            store.unseal(&refuses),
            Err(StoreError::WrongPassphrase)
        ));
        store.unseal(&opens).unwrap();
        check_live_data(&store);
        assert_eq!(
            store.recovery_status().unwrap(),
            RecoveryStatus::Present(key)
        );
    }
}

#[test]
fn restore_never_touches_another_applications_database_or_a_hot_journal() {
    let live = live();
    let bytes = backup_bytes(&live);

    // Another application's SQLite file, with a sibling that must survive.
    let target = private_dir();
    let db = target.path().join("seraf.db");
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);")
            .unwrap();
    }
    let before = std::fs::read(&db).unwrap();
    assert!(matches!(
        restore_bytes(&bytes, &db),
        Err(StoreError::RestoreTargetNotEmpty(_))
    ));
    assert_eq!(std::fs::read(&db).unwrap(), before);

    // The same with a -wal and a -journal next to it: all stay.
    for suffix in ["-wal", "-journal", "-shm"] {
        let sibling = target.path().join(format!("seraf.db{suffix}"));
        std::fs::write(&sibling, b"hot").unwrap();
        assert!(matches!(
            restore_bytes(&bytes, &db),
            Err(StoreError::RestoreTargetNotEmpty(_))
        ));
        assert_eq!(std::fs::read(&sibling).unwrap(), b"hot");
        assert_eq!(std::fs::read(&db).unwrap(), before);
        std::fs::remove_file(&sibling).unwrap();
    }

    // A Seraf database with a hot journal is refused and left alone too.
    let target = private_dir();
    let db = target.path().join("seraf.db");
    drop(Store::open(&db).unwrap());
    let journal = target.path().join("seraf.db-journal");
    std::fs::write(&journal, vec![0xd9_u8; 512]).unwrap();
    let before = std::fs::read(&db).unwrap();
    assert!(matches!(
        restore_bytes(&bytes, &db),
        Err(StoreError::RestoreTargetNotEmpty(_))
    ));
    assert_eq!(std::fs::read(&db).unwrap(), before);
    assert_eq!(std::fs::read(&journal).unwrap(), vec![0xd9_u8; 512]);

    // A file of garbage is not an empty target either.
    let target = private_dir();
    let db = target.path().join("seraf.db");
    std::fs::write(&db, b"this is not a database, but it is not empty").unwrap();
    assert!(matches!(
        restore_bytes(&bytes, &db),
        Err(StoreError::RestoreTargetNotEmpty(_))
    ));
}

#[test]
fn restore_removes_leftovers_of_earlier_restores() {
    let live = live();
    let bytes = backup_bytes(&live);
    let target = private_dir();
    let names = [
        ".seraf-restore-0011223344556677.tmp",
        ".seraf-restore-0011223344556677.restore",
        ".seraf-restore-0011223344556677.restore-journal",
        ".seraf-restore-0011223344556677.tmp-journal",
    ];
    for n in names {
        std::fs::write(target.path().join(n), b"old database copy").unwrap();
    }
    let keep = target.path().join("unrelated.txt");
    std::fs::write(&keep, b"keep").unwrap();
    // The start-up cleanup does it on its own, and so does a restore.
    seraf_store::clean_stale_restores(target.path());
    assert_eq!(names_in(target.path()), ["unrelated.txt"]);
    for n in names {
        std::fs::write(target.path().join(n), b"old database copy").unwrap();
    }
    restore_bytes(&bytes, &target.path().join("seraf.db")).unwrap();
    assert_eq!(names_in(target.path()), ["seraf.db", "unrelated.txt"]);
}

#[test]
fn restore_refuses_crafted_internal_tables() {
    let live = live();
    let bytes = backup_bytes(&live);

    // Planner statistics.
    let stats = tamper(&bytes, "ANALYZE;");
    assert!(matches!(
        assert_refused_cleanly(&stats),
        StoreError::BackupInvalid(why) if why.contains("statistics")
    ));
    // Migration 0005 leaves an `operator_users` entry (seq 0) in every database.
    // A sequence at the top of the range, one for a table without AUTOINCREMENT, one
    // below the highest id, and a duplicate.
    for sql in [
        "UPDATE sqlite_sequence SET seq = 9223372036854775807 WHERE name = 'operator_users';",
        "INSERT INTO sqlite_sequence (name, seq) VALUES ('variables', 3);",
        "INSERT INTO operator_users (username, role, state, disabled, auth_epoch, created_at, \
         password_blob, totp_blob) VALUES ('ann', 'admin', 'active', 0, 0, 1, x'00', x'00'); \
         UPDATE sqlite_sequence SET seq = 0;",
    ] {
        let crafted = tamper(&bytes, sql);
        assert!(
            matches!(
                assert_refused_cleanly(&crafted),
                StoreError::BackupInvalid(_)
            ),
            "{sql}"
        );
    }
    let crafted = tamper(
        &bytes,
        "INSERT INTO sqlite_sequence (name, seq) VALUES ('operator_users', 5);",
    );
    assert!(matches!(
        assert_refused_cleanly(&crafted),
        StoreError::BackupInvalid(_)
    ));
    // A legitimate high-water mark above the highest id (after deletes) is fine.
    let ok = tamper(
        &bytes,
        "UPDATE sqlite_sequence SET seq = 5 WHERE name = 'operator_users';",
    );
    let target = private_dir();
    restore_bytes(&ok, &target.path().join("seraf.db")).unwrap();
}
