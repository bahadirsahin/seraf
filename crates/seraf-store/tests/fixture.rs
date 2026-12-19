//! The permanent regression test for the on-disk format.
//!
//! `fixtures/v1.sql` is a database written by the format-version-1 code. It
//! must keep opening, unsealing and decrypting forever. Never regenerate it to
//! make a failing test pass: a failure here means the format changed, and the
//! change needs a new format version instead.

#![allow(clippy::unwrap_used)]

mod common;

use std::fmt::Write as _;

use common::{env, name, new_db, slug};
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use seraf_core::{Context, IdentityKind, IdentityName, Scope};
use seraf_store::{
    AccessError, AccessStatus, AuditOutcome, AuthFailure, CaKey, CaRecord, CaState, KdfParams,
    NewCertificate, Passphrase, Pattern, PresentedCertificate, RecoveryKey, RecoveryOutcome,
    RecoveryStatus, Rule, SealState, Store, Target,
};

const FIXTURE: &str = include_str!("fixtures/v1.sql");
const FIXTURE_V2: &str = include_str!("fixtures/v2.sql");
const FIXTURE_V3: &str = include_str!("fixtures/v3.sql");
const FIXTURE_V4: &str = include_str!("fixtures/v4.sql");
const FIXTURE_V7: &str = include_str!("fixtures/v7.sql");
const MIGRATION_0001: &str = include_str!("../migrations/0001_initial.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_recovery_key_and_audit_log.sql");
const FIXTURE_PASSPHRASE: &str = "seraf fixture passphrase v1"; // gitleaks:allow
const FIXTURE_PASSPHRASE_V2: &str = "seraf fixture passphrase v2"; // gitleaks:allow
const FIXTURE_PASSPHRASE_V7: &str = "seraf fixture passphrase v7"; // gitleaks:allow
const FIXTURE_PASSPHRASE_V3: &str = "seraf fixture passphrase v3"; // gitleaks:allow
const MIGRATION_0003: &str = include_str!("../migrations/0003_identities_and_access.sql");
const MIGRATION_0004: &str = include_str!("../migrations/0004_operator_accounts.sql");
const MIGRATION_0005: &str = include_str!("../migrations/0005_user_role.sql");
const MIGRATION_0006: &str = include_str!("../migrations/0006_variable_lifecycle_and_webhook.sql");
const MIGRATION_0007: &str = include_str!("../migrations/0007_value_formats.sql");
/// The generation of the access data in `fixtures/v7.sql`.
const FIXTURE_GENERATION_V7: u64 = 20;
/// The expiry of the lifecycle row in `fixtures/v7.sql`, Unix seconds (July 2036).
const FIXTURE_EXPIRY_V7: i64 = 2_100_000_000;
/// The generation of the access data in `fixtures/v3.sql`.
const FIXTURE_GENERATION_V3: u64 = 11;
/// The time the v3 fixture's certificates were issued, Unix seconds.
const T0: i64 = 1_800_000_000;
/// Generated once at random, then frozen: the recovery key of `fixtures/v2.sql`.
const FIXTURE_RECOVERY_KEY: &str =
    "HEMZ-XSDB-H40Z-KKRT-ZHSM-C1M3-YYYB-13N2-4YNB-EF3N-G2CP-YQQC-HJHW-WX8M"; // gitleaks:allow
const APPLICATION_ID: i64 = 0x5345_5241;
const TABLES_V2: [(&str, &str); 7] = [
    ("keystore", "id"),
    ("recovery_key", "id"),
    ("audit_log", "id"),
    ("repositories", "id"),
    ("environments", "id"),
    ("variables", "id"),
    ("variable_versions", "variable_id, version"),
];
const TABLES_V3: [(&str, &str); 14] = [
    ("keystore", "id"),
    ("recovery_key", "id"),
    ("audit_log", "id"),
    ("repositories", "id"),
    ("environments", "id"),
    ("variables", "id"),
    ("variable_versions", "variable_id, version"),
    ("certificate_authorities", "ca_id"),
    ("identities", "id"),
    ("access_rules", "identity_id, kind, repository, environment"),
    ("protected_environments", "repository, environment"),
    ("certificates", "serial"),
    ("enrollment_tokens", "id"),
    ("access_integrity", "id"),
];
const TABLES_V7: [(&str, &str); 15] = [
    ("keystore", "id"),
    ("recovery_key", "id"),
    ("audit_log", "id"),
    ("repositories", "id"),
    ("environments", "id"),
    ("variables", "id"),
    ("variable_versions", "variable_id, version"),
    ("certificate_authorities", "ca_id"),
    ("identities", "id"),
    ("access_rules", "identity_id, kind, repository, environment"),
    ("protected_environments", "repository, environment"),
    ("certificates", "serial"),
    ("enrollment_tokens", "id"),
    ("variable_lifecycle", "scope, repository, environment, name"),
    ("access_integrity", "id"),
];
const TABLES: [(&str, &str); 5] = [
    ("keystore", "id"),
    ("repositories", "id"),
    ("environments", "id"),
    ("variables", "id"),
    ("variable_versions", "variable_id, version"),
];

fn sql_literal(value: ValueRef<'_>) -> String {
    match value {
        ValueRef::Null => "NULL".to_owned(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Text(t) => format!("'{}'", String::from_utf8_lossy(t).replace('\'', "''")),
        ValueRef::Blob(b) => {
            let mut out = String::from("X'");
            for byte in b {
                write!(out, "{byte:02x}").unwrap();
            }
            out.push('\'');
            out
        }
        ValueRef::Real(_) => unreachable!("the schema has no real columns"),
    }
}

/// Appends an `INSERT` per row of each table.
fn dump_rows(conn: &Connection, tables: &[(&str, &str)], out: &mut String) {
    for (table, order) in tables {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))
            .unwrap();
        let columns: Vec<String> = stmt.column_names().map(str::to_owned).collect();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values: Vec<String> = (0..columns.len())
                .map(|i| sql_literal(row.get_ref(i).unwrap()))
                .collect();
            writeln!(
                out,
                "INSERT INTO {table} ({}) VALUES ({});",
                columns.join(", "),
                values.join(", ")
            )
            .unwrap();
        }
    }
}

/// Writes the same sample data into every fixture.
fn populate(store: &Store) {
    let web = store.ensure_repository(&slug("web-app")).unwrap();
    let production = store.ensure_environment(&web, &env("production")).unwrap();
    let set = |target: &Target, n: &str, v: &str, secured| {
        store
            .set_variable(
                target,
                &name(n),
                &seraf_core::SecretValue::new(v.to_owned()).unwrap(),
                secured,
            )
            .unwrap();
    };
    set(&Target::Global, "LOG_LEVEL", "info", false);
    set(&Target::Repository(web.clone()), "DB_USER", "app", false);
    let dep = Target::Environment(production.clone());
    set(&dep, "DB_PASSWORD", "old-secret", true);
    set(&dep, "DB_PASSWORD", "s3cr3t-ş", true);
}

/// Prints `fixtures/v1.sql`. Run only when the format version changes:
///
/// ```text
/// cargo test -p seraf-store --all-features --test fixture -- --ignored --nocapture
/// ```
#[test]
#[ignore = "generator: prints tests/fixtures/v1.sql"]
fn generate_fixture() {
    let (_dir, path) = new_db();
    {
        let store = Store::open(&path).unwrap();
        let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE.as_bytes()).unwrap();
        // The v1 format has no recovery row, so the key is not dumped.
        store
            .initialize(
                &passphrase,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        populate(&store);
    }
    let conn = Connection::open(&path).unwrap();
    let mut out = String::new();
    out.push_str("-----BEGIN FIXTURE-----\n");
    out.push_str("-- Seraf store format version 1 (ADR 0015). Generated by `generate_fixture`.\n");
    out.push_str(
        "-- Passphrase: \"seraf fixture passphrase v1\" with the test KDF parameters.\n\n",
    );
    out.push_str(MIGRATION_0001);
    out.push('\n');
    dump_rows(&conn, &TABLES, &mut out);
    writeln!(out, "\nPRAGMA application_id = {APPLICATION_ID};").unwrap();
    out.push_str("PRAGMA user_version = 1;\n");
    out.push_str("-----END FIXTURE-----\n");
    println!("{out}");
}

/// Prints `fixtures/v2.sql` (ADR 0016: recovery row and audit log). Uses the frozen
/// recovery key, so the output is only reproducible up to the random salts and nonces.
///
/// ```text
/// cargo test -p seraf-store --all-features --test fixture -- --ignored --nocapture generate_fixture_v2
/// ```
#[test]
#[ignore = "generator: prints tests/fixtures/v2.sql"]
fn generate_fixture_v2() {
    let (_dir, path) = new_db();
    {
        let store = Store::open(&path).unwrap();
        let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE_V2.as_bytes()).unwrap();
        let key = RecoveryKey::parse(FIXTURE_RECOVERY_KEY.as_bytes()).unwrap();
        store
            .initialize(&passphrase, &key, KdfParams::insecure_for_tests())
            .unwrap();
        populate(&store);
    }
    let conn = Connection::open(&path).unwrap();
    let mut out = String::new();
    out.push_str("-----BEGIN FIXTURE-----\n");
    out.push_str(
        "-- Seraf store format version 2 (ADR 0016). Generated by `generate_fixture_v2`.\n",
    );
    out.push_str("-- Passphrase: \"seraf fixture passphrase v2\" with the test KDF parameters.\n");
    out.push_str("-- The recovery key is FIXTURE_RECOVERY_KEY in tests/fixture.rs.\n\n");
    out.push_str(MIGRATION_0001);
    out.push('\n');
    out.push_str(MIGRATION_0002);
    out.push('\n');
    dump_rows(&conn, &TABLES_V2, &mut out);
    writeln!(out, "\nPRAGMA application_id = {APPLICATION_ID};").unwrap();
    out.push_str("PRAGMA user_version = 2;\n");
    out.push_str("-----END FIXTURE-----\n");
    println!("{out}");
}

fn peer() -> std::net::SocketAddr {
    "127.0.0.1:4000".parse().unwrap()
}

fn iname(s: &str) -> IdentityName {
    IdentityName::new(s).unwrap()
}

/// The sample data of `populate`, plus a CA, identities, rules, a protected environment,
/// an enrolled runner and a pending one with an unused token.
fn populate_access(store: &Store) {
    store
        .put_ca(
            &CaRecord {
                ca_id: 1,
                state: CaState::Active,
                cert_der: vec![0x30, 0x03, 0x01],
                created_at: T0,
            },
            &CaKey::new(vec![0xc1; 64]),
        )
        .unwrap();
    store
        .create_identity(&iname("fixture-runner"), IdentityKind::Runner)
        .unwrap();
    store
        .create_identity(&iname("fixture-person"), IdentityKind::Personal)
        .unwrap();
    store
        .create_identity(&iname("fixture-pending"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &iname("fixture-runner"),
            [0x11; 10],
            &[0x22; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    store
        .complete_enrollment(
            [0x11; 10],
            &NewCertificate {
                serial: [0x33; 16],
                ca_id: 1,
                issued_at: T0,
                not_after: T0 + 30 * 86_400,
            },
            T0 + 1,
            peer(),
        )
        .unwrap();
    store
        .put_enrollment_token(
            &iname("fixture-pending"),
            [0x44; 10],
            &[0x55; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    let web = Pattern::Exact(slug("web-app"));
    store
        .add_rule(&iname("fixture-runner"), &Rule::Global)
        .unwrap();
    store
        .add_rule(
            &iname("fixture-runner"),
            &Rule::Environment {
                repository: web.clone(),
                environment: Pattern::Exact(env("production")),
                allow_protected: false,
            },
        )
        .unwrap();
    store
        .add_rule(&iname("fixture-person"), &Rule::Repository(web))
        .unwrap();
    store
        .set_environment_protected(&slug("web-app"), &env("production"), true)
        .unwrap();
}

/// Prints `fixtures/v3.sql` (ADR 0019: the CA, identities and the access data). Uses the
/// frozen recovery key, so the output is only reproducible up to the random salts and nonces.
///
/// ```text
/// cargo test -p seraf-store --all-features --test fixture -- --ignored --nocapture generate_fixture_v3
/// ```
#[test]
#[ignore = "generator: prints tests/fixtures/v3.sql"]
fn generate_fixture_v3() {
    let (_dir, path) = new_db();
    {
        let store = Store::open(&path).unwrap();
        let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE_V3.as_bytes()).unwrap();
        let key = RecoveryKey::parse(FIXTURE_RECOVERY_KEY.as_bytes()).unwrap();
        store
            .initialize(&passphrase, &key, KdfParams::insecure_for_tests())
            .unwrap();
        populate(&store);
        populate_access(&store);
        match store.access_status() {
            AccessStatus::Verified { generation } => {
                assert_eq!(
                    generation, FIXTURE_GENERATION_V3,
                    "update FIXTURE_GENERATION_V3"
                );
            }
            other => panic!("unexpected access status {other:?}"),
        }
    }
    let conn = Connection::open(&path).unwrap();
    let mut out = String::new();
    out.push_str("-----BEGIN FIXTURE-----\n");
    out.push_str(
        "-- Seraf store format version 3 (ADR 0019). Generated by `generate_fixture_v3`.\n",
    );
    out.push_str("-- Passphrase: \"seraf fixture passphrase v3\" with the test KDF parameters.\n");
    out.push_str("-- The recovery key is FIXTURE_RECOVERY_KEY in tests/fixture.rs.\n\n");
    out.push_str(MIGRATION_0001);
    out.push('\n');
    out.push_str(MIGRATION_0002);
    out.push('\n');
    out.push_str(MIGRATION_0003);
    out.push('\n');
    dump_rows(&conn, &TABLES_V3, &mut out);
    writeln!(out, "\nPRAGMA application_id = {APPLICATION_ID};").unwrap();
    out.push_str("PRAGMA user_version = 3;\n");
    out.push_str("-----END FIXTURE-----\n");
    println!("{out}");
}

/// Enrolls `who` with the token `token` and a certificate with the serial `serial`.
fn enroll_fixture_identity(
    store: &Store,
    who: &str,
    kind: IdentityKind,
    token: [u8; 10],
    serial: u8,
) {
    store.create_identity(&iname(who), kind).unwrap();
    store
        .put_enrollment_token(&iname(who), token, &[serial; 32], kind, T0, T0 + 900)
        .unwrap();
    store
        .complete_enrollment(
            token,
            &NewCertificate {
                serial: [serial; 16],
                ca_id: 1,
                issued_at: T0,
                not_after: T0 + 30 * 86_400,
            },
            T0 + 1,
            peer(),
        )
        .unwrap();
}

/// The access data of `fixtures/v7.sql`: a CA, an active runner (seen once), an active
/// personal identity, a pending runner with an unused token, a revoked runner, rules, a
/// protected environment and a variable lifecycle row.
fn populate_access_v7(store: &Store) {
    use seraf_store::{ExpirySpec, LifecycleChange};
    store
        .put_ca(
            &CaRecord {
                ca_id: 1,
                state: CaState::Active,
                cert_der: vec![0x30, 0x03, 0x01],
                created_at: T0,
            },
            &CaKey::new(vec![0xc1; 64]),
        )
        .unwrap();
    enroll_fixture_identity(
        store,
        "fixture-runner",
        IdentityKind::Runner,
        [0x11; 10],
        0x33,
    );
    enroll_fixture_identity(
        store,
        "fixture-person",
        IdentityKind::Personal,
        [0x12; 10],
        0x34,
    );
    enroll_fixture_identity(
        store,
        "fixture-revoked",
        IdentityKind::Runner,
        [0x13; 10],
        0x35,
    );
    store
        .create_identity(&iname("fixture-pending"), IdentityKind::Runner)
        .unwrap();
    store
        .put_enrollment_token(
            &iname("fixture-pending"),
            [0x44; 10],
            &[0x55; 32],
            IdentityKind::Runner,
            T0,
            T0 + 900,
        )
        .unwrap();
    let web = Pattern::Exact(slug("web-app"));
    store
        .add_rule(&iname("fixture-runner"), &Rule::Global)
        .unwrap();
    store
        .add_rule(
            &iname("fixture-runner"),
            &Rule::Environment {
                repository: web.clone(),
                environment: Pattern::Exact(env("production")),
                allow_protected: false,
            },
        )
        .unwrap();
    store
        .add_rule(&iname("fixture-person"), &Rule::Repository(web.clone()))
        .unwrap();
    store
        .add_rule(&iname("fixture-revoked"), &Rule::Repository(web))
        .unwrap();
    store
        .set_environment_protected(&slug("web-app"), &env("production"), true)
        .unwrap();
    store
        .set_variable_lifecycle_as(
            &seraf_auth::audit::Actor::Container,
            &seraf_store::TargetName::Global,
            &name("LOG_LEVEL"),
            &LifecycleChange {
                enabled: Some(true),
                expiry: ExpirySpec::At(FIXTURE_EXPIRY_V7),
                reminders: None,
            },
        )
        .unwrap();
    store.revoke_identity(&iname("fixture-revoked")).unwrap();
    see_fixture_runner(store);
}

/// The runner is seen once: `last_seen_at` is set, outside the MAC.
fn see_fixture_runner(store: &Store) {
    let runner = store
        .list_identities()
        .unwrap()
        .into_iter()
        .find(|i| i.name.as_str() == "fixture-runner")
        .unwrap();
    store
        .authenticate(
            &PresentedCertificate {
                identity: runner.id,
                kind: IdentityKind::Runner,
                serial: [0x33; 16],
                not_after: T0 + 30 * 86_400,
                issuer_fingerprint: seraf_store::ca_certificate_fingerprint(&[0x30, 0x03, 0x01]),
            },
            T0 + 100,
            peer(),
        )
        .unwrap();
}

/// Prints `fixtures/v7.sql`: a database as version 0.4.0 wrote it (schema version 7), made by
/// the schema and code of that version, before any migration of OIDC job identities exists.
/// Uses the frozen recovery key, so the output is only reproducible up to the random salts and
/// nonces. Never regenerate it with a newer schema: it is the input of the upgrade tests.
///
/// ```text
/// cargo test -p seraf-store --all-features --test fixture -- --ignored --nocapture generate_fixture_v7
/// ```
#[test]
#[ignore = "generator: prints tests/fixtures/v7.sql"]
fn generate_fixture_v7() {
    let (_dir, path) = new_db();
    {
        let store = Store::open(&path).unwrap();
        let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE_V7.as_bytes()).unwrap();
        let key = RecoveryKey::parse(FIXTURE_RECOVERY_KEY.as_bytes()).unwrap();
        store
            .initialize(&passphrase, &key, KdfParams::insecure_for_tests())
            .unwrap();
        populate(&store);
        populate_access_v7(&store);
        match store.access_status() {
            AccessStatus::Verified { generation } => {
                assert_eq!(
                    generation, FIXTURE_GENERATION_V7,
                    "update FIXTURE_GENERATION_V7"
                );
            }
            other => panic!("unexpected access status {other:?}"),
        }
    }
    let conn = Connection::open(&path).unwrap();
    assert_eq!(common::query_i64(&path, "PRAGMA user_version"), 7);
    let mut out = String::new();
    out.push_str("-----BEGIN FIXTURE-----\n");
    out.push_str(
        "-- Seraf store format as version 0.4.0 wrote it (schema version 7, ADRs 0015 to 0026).\n",
    );
    out.push_str("-- Generated by `generate_fixture_v7`.\n");
    out.push_str("-- Passphrase: \"seraf fixture passphrase v7\" with the test KDF parameters.\n");
    out.push_str("-- The recovery key is FIXTURE_RECOVERY_KEY in tests/fixture.rs.\n");
    out.push_str(
        "-- Identities: fixture-runner (active, seen once), fixture-person (active, personal),\n",
    );
    out.push_str("-- fixture-pending (pending, unused token) and fixture-revoked (revoked).\n\n");
    for migration in [
        MIGRATION_0001,
        MIGRATION_0002,
        MIGRATION_0003,
        MIGRATION_0004,
        MIGRATION_0005,
        MIGRATION_0006,
        MIGRATION_0007,
    ] {
        out.push_str(migration);
        out.push('\n');
    }
    dump_rows(&conn, &TABLES_V7, &mut out);
    writeln!(out, "\nPRAGMA application_id = {APPLICATION_ID};").unwrap();
    out.push_str("PRAGMA user_version = 7;\n");
    out.push_str("-----END FIXTURE-----\n");
    println!("{out}");
}

fn integrity_row(path: &std::path::Path) -> (i64, Vec<u8>) {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT generation, set_mac FROM access_integrity",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

/// The database of version 0.4.0 keeps opening, unsealing and verifying. Later migrations may
/// change the schema version and add tables, so this does not compare the version after
/// opening.
#[test]
fn the_v7_fixture_opens_unseals_and_verifies() {
    let (_dir, path) = new_db();
    Connection::open(&path)
        .unwrap()
        .execute_batch(FIXTURE_V7)
        .unwrap();
    assert_eq!(common::query_i64(&path, "PRAGMA user_version"), 7);
    let before = integrity_row(&path);
    assert_eq!(before.0, i64::try_from(FIXTURE_GENERATION_V7).unwrap());

    drop(Store::open(&path).unwrap());
    assert!(common::query_i64(&path, "PRAGMA user_version") >= 7);
    // Opening and migrating leaves the access data as it was written.
    assert_eq!(integrity_row(&path), before);

    let store = Store::open(&path).unwrap();
    assert_eq!(store.access_status(), AccessStatus::Sealed);
    let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE_V7.as_bytes()).unwrap();
    store.unseal(&passphrase).unwrap();
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified {
            generation: FIXTURE_GENERATION_V7
        }
    );
    assert!(store.verify_access().unwrap().is_ok());
    check_sample_data(&store);

    let listed = store.list_identities().unwrap();
    let who: Vec<_> = listed
        .iter()
        .map(|i| (i.name.as_str(), i.kind, i.status, i.last_seen_at.is_some()))
        .collect();
    assert_eq!(
        who,
        [
            (
                "fixture-pending",
                IdentityKind::Runner,
                seraf_store::IdentityStatus::Pending,
                false
            ),
            (
                "fixture-person",
                IdentityKind::Personal,
                seraf_store::IdentityStatus::Active,
                false
            ),
            (
                "fixture-revoked",
                IdentityKind::Runner,
                seraf_store::IdentityStatus::Revoked,
                false
            ),
            (
                "fixture-runner",
                IdentityKind::Runner,
                seraf_store::IdentityStatus::Active,
                true
            ),
        ]
    );
    assert!(listed.iter().all(|i| i.verified));
    assert_eq!(store.list_rules(None).unwrap().len(), 4);
    assert_eq!(store.list_protected_environments().unwrap().len(), 1);
    assert!(store.enrollment_token([0x44; 10]).unwrap().is_some());
    let lifecycles = store.list_variable_lifecycles().unwrap();
    assert_eq!(lifecycles.len(), 1);

    // The active runner still authenticates and reads; the revoked one does not.
    let find = |n: &str| listed.iter().find(|i| i.name.as_str() == n).unwrap();
    let presented = |n: &str, serial: u8| PresentedCertificate {
        identity: find(n).id,
        kind: IdentityKind::Runner,
        serial: [serial; 16],
        not_after: T0 + 30 * 86_400,
        issuer_fingerprint: seraf_store::ca_certificate_fingerprint(&[0x30, 0x03, 0x01]),
    };
    let principal = store
        .authenticate(&presented("fixture-runner", 0x33), T0 + 200, peer())
        .unwrap();
    let ctx = Context {
        repository: slug("web-app"),
        environment: Some(env("production")),
    };
    let got = store
        .read_variable(&principal, &ctx, &name("DB_PASSWORD"), None, peer())
        .unwrap()
        .unwrap();
    assert_eq!(got.value.expose_secret(), "s3cr3t-ş");
    assert!(matches!(
        store.authenticate(&presented("fixture-revoked", 0x35), T0 + 200, peer()),
        Err(AccessError::Unauthenticated(AuthFailure::Revoked))
    ));
    // The next change works.
    store
        .create_identity(&iname("after"), IdentityKind::Runner)
        .unwrap();
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified {
            generation: FIXTURE_GENERATION_V7 + 1
        }
    );
}

#[test]
fn the_v3_fixture_unseals_with_verified_access_data() {
    let (_dir, path) = new_db();
    Connection::open(&path)
        .unwrap()
        .execute_batch(FIXTURE_V3)
        .unwrap();
    let store = Store::open(&path).unwrap();
    assert_eq!(store.access_status(), AccessStatus::Sealed);
    let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE_V3.as_bytes()).unwrap();
    store.unseal(&passphrase).unwrap();
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified {
            generation: FIXTURE_GENERATION_V3
        }
    );
    assert!(store.verify_access().unwrap().is_ok());
    check_sample_data(&store);

    let cas = store.cas().unwrap();
    assert_eq!(
        (cas.len(), cas[0].0.ca_id, cas[0].0.state),
        (1, 1, CaState::Active)
    );
    assert!(cas[0].1.as_bytes() == [0xc1; 64].as_slice());
    let listed = store.list_identities().unwrap();
    let names: Vec<_> = listed.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        ["fixture-pending", "fixture-person", "fixture-runner"]
    );
    assert_eq!(
        store
            .list_protected_environments()
            .unwrap()
            .into_iter()
            .map(|p| (p.repository, p.environment, p.verified))
            .collect::<Vec<_>>(),
        [(slug("web-app"), env("production"), true)]
    );
    assert_eq!(store.list_rules(None).unwrap().len(), 3);
    assert!(store.enrollment_token([0x44; 10]).unwrap().is_some());

    // The enrolled runner reads the protected environment its exact rule names, and the
    // global variable its global rule allows.
    let runner = listed
        .iter()
        .find(|i| i.name.as_str() == "fixture-runner")
        .unwrap();
    let cert = PresentedCertificate {
        identity: runner.id,
        kind: IdentityKind::Runner,
        serial: [0x33; 16],
        not_after: T0 + 30 * 86_400,
        issuer_fingerprint: seraf_store::ca_certificate_fingerprint(&[0x30, 0x03, 0x01]),
    };
    let principal = store.authenticate(&cert, T0 + 100, peer()).unwrap();
    let ctx = Context {
        repository: slug("web-app"),
        environment: Some(env("production")),
    };
    let got = store
        .read_variable(&principal, &ctx, &name("DB_PASSWORD"), None, peer())
        .unwrap()
        .unwrap();
    assert_eq!(got.value.expose_secret(), "s3cr3t-ş");
    let level = store
        .read_variable(&principal, &ctx, &name("LOG_LEVEL"), None, peer())
        .unwrap();
    assert_eq!(level.unwrap().value.expose_secret(), "info");
    let audit = store.audit_events(100).unwrap();
    assert!(
        audit
            .iter()
            .any(|e| e.action == "variable.read" && e.actor == "identity:fixture-runner")
    );
}

#[test]
fn the_v3_fixture_migrates_to_the_lifecycle_schema_with_the_access_mac_unchanged() {
    let (_dir, path) = new_db();
    Connection::open(&path)
        .unwrap()
        .execute_batch(FIXTURE_V3)
        .unwrap();
    let mac_before: Vec<u8> = Connection::open(&path)
        .unwrap()
        .query_row("SELECT set_mac FROM access_integrity", [], |r| r.get(0))
        .unwrap();
    let store = Store::open(&path).unwrap();
    drop(store);
    assert_eq!(common::query_i64(&path, "PRAGMA user_version"), 8);
    for table in [
        "variable_lifecycle",
        "variable_notices",
        "webhook",
        "webhook_deliveries",
    ] {
        assert_eq!(
            common::query_i64(&path, &format!("SELECT count(*) FROM {table}")),
            0,
            "{table}"
        );
    }
    // Empty tables add nothing to the set MAC: the old one and its generation still hold.
    let mac_after: Vec<u8> = Connection::open(&path)
        .unwrap()
        .query_row("SELECT set_mac FROM access_integrity", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mac_before, mac_after);
    let store = Store::open(&path).unwrap();
    let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE_V3.as_bytes()).unwrap();
    store.unseal(&passphrase).unwrap();
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified {
            generation: FIXTURE_GENERATION_V3
        }
    );
    assert_eq!(store.list_variable_lifecycles().unwrap().len(), 0);
}

#[test]
fn the_v2_fixture_migrates_to_the_current_schema_with_empty_access_data() {
    let (_dir, path) = open_v2();
    let store = Store::open(&path).unwrap();
    drop(store);
    assert_eq!(common::query_i64(&path, "PRAGMA user_version"), 8);
    for table in [
        "identities",
        "access_rules",
        "certificates",
        "certificate_authorities",
        "access_integrity",
    ] {
        assert_eq!(
            common::query_i64(&path, &format!("SELECT count(*) FROM {table}")),
            0,
            "{table}"
        );
    }
    let store = Store::open(&path).unwrap();
    let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE_V2.as_bytes()).unwrap();
    store.unseal(&passphrase).unwrap();
    assert_eq!(store.access_status(), AccessStatus::Empty);
    check_sample_data(&store);
    // The first change from the empty state writes generation 1.
    store
        .create_identity(&iname("first"), IdentityKind::Runner)
        .unwrap();
    assert_eq!(
        store.access_status(),
        AccessStatus::Verified { generation: 1 }
    );
}

#[test]
fn the_v1_fixture_opens_unseals_and_decrypts() {
    let (_dir, path) = new_db();
    Connection::open(&path)
        .unwrap()
        .execute_batch(FIXTURE)
        .unwrap();

    let store = Store::open(&path).unwrap();
    assert_eq!(store.state(), SealState::Sealed);
    let wrong = Passphrase::from_bytes(b"not the fixture passphrase").unwrap();
    assert!(store.unseal(&wrong).is_err());
    let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE.as_bytes()).unwrap();
    store.unseal(&passphrase).unwrap();

    let web = store.find_repository(&slug("web-app")).unwrap().unwrap();
    let production = store
        .find_environment(&web, &env("production"))
        .unwrap()
        .unwrap();

    let level = store
        .get_variable(&Target::Global, &name("LOG_LEVEL"), None)
        .unwrap()
        .unwrap();
    assert_eq!(level.value.expose_secret(), "info");
    assert_eq!(
        (level.scope, level.secured, level.version),
        (Scope::Global, false, 1)
    );

    let user = store
        .get_variable(&Target::Repository(web.clone()), &name("DB_USER"), None)
        .unwrap()
        .unwrap();
    assert_eq!(user.value.expose_secret(), "app");
    assert_eq!(user.scope, Scope::Repository);

    let dep = Target::Environment(production.clone());
    for (version, expected) in [(1, "old-secret"), (2, "s3cr3t-ş")] {
        let got = store
            .get_variable(&dep, &name("DB_PASSWORD"), Some(version))
            .unwrap()
            .unwrap();
        assert_eq!(got.value.expose_secret(), expected);
        assert_eq!(
            (got.scope, got.secured, got.version),
            (Scope::Environment, true, version)
        );
    }
    let current = store
        .get_variable(&dep, &name("DB_PASSWORD"), None)
        .unwrap()
        .unwrap();
    assert_eq!(current.version, 2);

    let prod = env("production");
    let visible = store
        .resolve_all(&slug("web-app"), Some(&prod), false)
        .unwrap();
    let names: Vec<_> = visible.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, ["DB_USER", "LOG_LEVEL"]);
    let all = store
        .resolve_all(&slug("web-app"), Some(&prod), true)
        .unwrap();
    let got: Vec<_> = all
        .iter()
        .map(|v| (v.name.as_str(), v.value.expose_secret()))
        .collect();
    assert_eq!(
        got,
        [
            ("DB_PASSWORD", "s3cr3t-ş"),
            ("DB_USER", "app"),
            ("LOG_LEVEL", "info")
        ]
    );

    // The fixture is writable: a new version continues the history.
    let v3 = store
        .set_variable(
            &dep,
            &name("DB_PASSWORD"),
            &seraf_core::SecretValue::new("next".to_owned()).unwrap(),
            true,
        )
        .unwrap();
    assert_eq!(v3, 3);
}

/// The sample data of `populate`, read back.
fn check_sample_data(store: &Store) {
    let web = store.find_repository(&slug("web-app")).unwrap().unwrap();
    let production = store
        .find_environment(&web, &env("production"))
        .unwrap()
        .unwrap();
    let dep = Target::Environment(production);
    let level = store
        .get_variable(&Target::Global, &name("LOG_LEVEL"), None)
        .unwrap()
        .unwrap();
    assert_eq!(level.value.expose_secret(), "info");
    let user = store
        .get_variable(&Target::Repository(web), &name("DB_USER"), None)
        .unwrap()
        .unwrap();
    assert_eq!(user.value.expose_secret(), "app");
    for (version, expected) in [(1, "old-secret"), (2, "s3cr3t-ş")] {
        let got = store
            .get_variable(&dep, &name("DB_PASSWORD"), Some(version))
            .unwrap()
            .unwrap();
        assert_eq!(got.value.expose_secret(), expected);
    }
}

fn open_v2() -> (tempfile::TempDir, std::path::PathBuf) {
    let (dir, path) = new_db();
    Connection::open(&path)
        .unwrap()
        .execute_batch(FIXTURE_V2)
        .unwrap();
    (dir, path)
}

#[test]
fn the_v2_fixture_unseals_with_the_passphrase() {
    let (_dir, path) = open_v2();
    let store = Store::open(&path).unwrap();
    assert_eq!(store.state(), SealState::Sealed);
    let key = RecoveryKey::parse(FIXTURE_RECOVERY_KEY.as_bytes()).unwrap();
    assert_eq!(
        store.recovery_status().unwrap(),
        RecoveryStatus::Present(key.id())
    );
    let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE_V2.as_bytes()).unwrap();
    store.unseal(&passphrase).unwrap();
    check_sample_data(&store);

    let events = store.audit_events(10).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "keystore.init");
    assert_eq!(events[0].outcome, AuditOutcome::Success);
    assert_eq!(events[0].detail, format!("recovery key {}", key.id()));
}

#[test]
fn the_v2_fixture_recovers_with_the_recovery_key() {
    let (_dir, path) = open_v2();
    let store = Store::open(&path).unwrap();
    let key = RecoveryKey::parse(FIXTURE_RECOVERY_KEY.as_bytes()).unwrap();
    let new = Passphrase::from_bytes(b"a brand new fixture passphrase").unwrap();
    assert_eq!(
        store
            .recover(&key, &new, KdfParams::insecure_for_tests())
            .unwrap(),
        RecoveryOutcome::Unsealed
    );
    check_sample_data(&store);
    store.seal();
    store.unseal(&new).unwrap();
}

// ---- the version-4 fixture: operator accounts, still with the editor and viewer roles ----

const FIXTURE_PASSPHRASE_V4: &str = "correct horse battery staple"; // gitleaks:allow

/// What the code that wrote `fixtures/v4.sql` put in it, frozen: id, name, the role it had, the
/// password (the temporary one for `cy`), the TOTP key (none for `cy`) and the epoch.
type V4Account = (
    i64,
    &'static str,
    &'static str,
    &'static str,
    Option<[u8; 20]>,
    u32,
);
const V4_ACCOUNTS: [V4Account; 4] = [
    (
        1,
        "ann",
        "admin",
        "pw-NFRRRXWKJ0EGRPQ9PB56MG8S", // gitleaks:allow
        Some([
            0x30, 0x47, 0x23, 0xed, 0xfa, 0x0e, 0x4e, 0x03, 0x0e, 0xae, 0xe2, 0xe6, 0x3e, 0x99,
            0x3b, 0xe9, 0x52, 0x6a, 0xd4, 0xb7,
        ]),
        1,
    ),
    (
        2,
        "bob",
        "editor",
        "pw-7DZ8K5RC22V0PS34E2PH4R6B", // gitleaks:allow
        Some([
            0x15, 0xb4, 0x1e, 0x75, 0x1c, 0x17, 0xda, 0x35, 0xd4, 0xcd, 0x7e, 0xb7, 0x8e, 0x49,
            0x45, 0x24, 0xfd, 0x86, 0x7a, 0xb4,
        ]),
        1,
    ),
    (
        3,
        "cy",
        "viewer",
        "ZNGDV4DE71YV7FX0ASXP0BMM", // gitleaks:allow
        None,
        0,
    ),
    (
        4,
        "di",
        "editor",
        "pw-K9RT826F6GC0QV9Y4AB4S7SP", // gitleaks:allow
        Some([
            0x0f, 0x8c, 0x9f, 0x7b, 0x35, 0x30, 0x37, 0xff, 0x79, 0x02, 0x9d, 0x94, 0x8b, 0xa4,
            0x4b, 0xd6, 0xf2, 0xe9, 0x0f, 0x3a,
        ]),
        2,
    ),
];

fn open_v4() -> (tempfile::TempDir, std::path::PathBuf) {
    let (dir, path) = new_db();
    Connection::open(&path)
        .unwrap()
        .execute_batch(FIXTURE_V4)
        .unwrap();
    (dir, path)
}

fn v4_epochs(path: &std::path::Path) -> Vec<(i64, String, u32)> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT id, role, auth_epoch FROM operator_users ORDER BY id")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Opening the fixture migrates it (0005) and writes the markers, and nothing is converted
/// before an unseal.
#[test]
fn the_v4_fixture_migrates_and_waits_for_the_first_unseal() {
    let (_dir, path) = open_v4();
    drop(Store::open(&path).unwrap());
    assert_eq!(common::query_i64(&path, "PRAGMA user_version"), 8);
    assert_eq!(
        v4_epochs(&path),
        [
            (1, "admin".to_owned(), 1),
            (2, "user".to_owned(), 1),
            (3, "user".to_owned(), 0),
            (4, "user".to_owned(), 2),
        ]
    );
    let conn = Connection::open(&path).unwrap();
    let markers: Vec<(i64, String)> = conn
        .prepare("SELECT user_id, old_role FROM operator_role_merge ORDER BY user_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        markers,
        [
            (2, "editor".to_owned()),
            (3, "viewer".to_owned()),
            (4, "editor".to_owned())
        ]
    );
    // The recovery codes of every account are still there, and the id of the removed account
    // (5) is not handed out again.
    let codes: Vec<(i64, i64)> = conn
        .prepare(
            "SELECT user_id, count(*) FROM operator_recovery_codes GROUP BY user_id ORDER BY 1",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(codes, [(1, 10), (2, 10), (4, 10)]);
    conn.execute(
        "INSERT INTO operator_users (username, role, state, disabled, auth_epoch, created_at, \
         password_blob, totp_blob) VALUES ('new', 'user', 'active', 0, 0, 1, x'00', x'00')",
        [],
    )
    .unwrap();
    assert_eq!(conn.last_insert_rowid(), 6);
}

#[test]
fn the_v4_fixture_is_converted_at_unseal_and_everyone_still_signs_in() {
    use seraf_auth::password::{Hasher, PasswordParams};
    use seraf_auth::store::UserStore;
    use seraf_auth::types::UserId;
    use seraf_store::{AuthStore, FormerRole};

    let (_dir, path) = open_v4();
    let store = std::sync::Arc::new(Store::open(&path).unwrap());
    let passphrase = Passphrase::from_bytes(FIXTURE_PASSPHRASE_V4.as_bytes()).unwrap();
    store.unseal(&passphrase).unwrap();
    let report = store.take_role_merge_report().unwrap();
    assert_eq!(
        report.converted,
        [
            ("bob".to_owned(), FormerRole::Editor),
            ("cy".to_owned(), FormerRole::Viewer),
            ("di".to_owned(), FormerRole::Editor),
        ]
    );
    assert_eq!(report.former_editors(), ["bob", "di"]);
    assert!(report.failed.is_empty() && report.admin_left && !report.transaction_failed);

    // Passwords, TOTP keys and the pending account's temporary password all still open.
    let users = AuthStore::new(store.clone());
    let hasher = Hasher::new(PasswordParams::insecure_for_tests()).unwrap();
    for (id, name, _, password, totp, _) in V4_ACCOUNTS {
        let c = users.credentials(UserId(id)).unwrap().unwrap();
        assert!(hasher.verify(password, &c.password_hash).unwrap(), "{name}");
        assert_eq!(c.totp.map(|t| *t.expose()), totp, "{name}");
        let user = users.get(UserId(id)).unwrap().unwrap();
        assert_eq!(user.username.as_str(), name);
    }
    assert_eq!(
        users.get(UserId(1)).unwrap().unwrap().role.as_str(),
        "admin"
    );
    for id in [2, 3, 4] {
        assert_eq!(
            users.get(UserId(id)).unwrap().unwrap().role.as_str(),
            "user"
        );
    }
    assert!(users.get(UserId(4)).unwrap().unwrap().disabled);
    drop((users, store));

    // Epochs: one more for the converted accounts, the admin untouched.
    for ((id, role, epoch), (want_id, name, old, _, _, old_epoch)) in
        v4_epochs(&path).into_iter().zip(V4_ACCOUNTS)
    {
        assert_eq!(id, want_id);
        let converted = old != "admin";
        assert_eq!(role, if converted { "user" } else { "admin" }, "{name}");
        assert_eq!(epoch, old_epoch + u32::from(converted), "{name}");
    }
    let conn = Connection::open(&path).unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM operator_role_merge", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let rows: Vec<(String, String, String)> = conn
        .prepare("SELECT actor, outcome, detail FROM audit_log WHERE action = 'user.role.merge' ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        rows,
        [
            ("container", "success", "user=bob role=user from=editor"),
            ("container", "success", "user=cy role=user from=viewer"),
            ("container", "success", "user=di role=user from=editor"),
        ]
        .map(|(a, o, d)| (a.to_owned(), o.to_owned(), d.to_owned()))
    );
    drop(conn);

    // A second unseal finds nothing to do.
    let store = Store::open(&path).unwrap();
    store.unseal(&passphrase).unwrap();
    assert!(store.take_role_merge_report().is_none());
}
