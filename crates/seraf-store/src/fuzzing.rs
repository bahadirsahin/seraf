//! Entry points for the fuzz targets in `fuzz/`.
//!
//! Compiled only with `--cfg fuzzing`, which cargo-fuzz sets. A normal build, a test build and a
//! release build do not contain it. Everything here uses a fixed test key and the cheapest
//! KDF parameters, and never touches a real database or a real secret.

// A panic is how a target reports a problem, a failed setup included.
#![allow(clippy::expect_used, clippy::missing_panics_doc)]

use std::sync::OnceLock;

use rusqlite::Connection;
use rusqlite::types::Value;
use seraf_core::{Scope, ValueFormat, VariableName};

use crate::aad::{VariableContext, variable_context_for};
use crate::access::{refusal, summary_facts};
use crate::crypto::{
    MasterKey, open_value, seal_value, unwrap_master_key, unwrap_master_key_for_recovery,
};
use crate::kdf::{KdfParams, Kek, derive_kek, derive_recovery_kek};
use crate::keystore::{KeystoreRecord, RecoveryRecord};
use crate::passphrase::Passphrase;

const MASTER_KEY_ID: u32 = 1;
const SALT: [u8; 16] = [7; 16];

fn master_key() -> MasterKey {
    MasterKey::from_bytes_for_tests(MASTER_KEY_ID, [0x5a; 32])
}

fn params() -> KdfParams {
    KdfParams::from_stored(1, 64, 1, 1).expect("the cheapest parameters are valid")
}

fn passphrase_kek() -> &'static Kek {
    static KEK: OnceLock<Kek> = OnceLock::new();
    KEK.get_or_init(|| {
        let passphrase = Passphrase::from_bytes(b"fuzz test passphrase, not a secret")
            .expect("the fixed passphrase is valid");
        derive_kek(&passphrase, &SALT, params()).expect("the key derivation works")
    })
}

fn recovery_kek() -> &'static Kek {
    static KEK: OnceLock<Kek> = OnceLock::new();
    KEK.get_or_init(|| derive_recovery_kek(&[0x33; 32]).expect("the key derivation works"))
}

fn value_context() -> Option<Vec<u8>> {
    let name = VariableName::new("FUZZ_VALUE").ok()?;
    variable_context_for(
        &VariableContext {
            scope: Scope::Global,
            repository_id: 0,
            environment_id: 0,
            repository_slug: "",
            environment_name: "",
            secured: true,
            version: 1,
            name: &name,
        },
        ValueFormat::Text,
        None,
    )
    .ok()
}

/// Opens `blob` as a value blob under the fixed key, then seals `plaintext` and checks that it
/// opens to the same bytes and that one flipped bit anywhere makes it fail.
///
/// # Panics
///
/// When a property breaks: that is what the fuzzer looks for.
pub fn value_blob(blob: &[u8], plaintext: &[u8], flip: usize) {
    let context = value_context().expect("the fixed context is valid");
    let mk = master_key();
    let _ = open_value(&mk, &context, blob);
    if let Ok(mut sealed) = seal_value(&mk, &context, plaintext) {
        let opened = open_value(&mk, &context, &sealed);
        assert!(
            opened.is_ok_and(|p| p.as_slice() == plaintext),
            "a sealed value did not open to its plaintext"
        );
        let at = flip % sealed.len();
        sealed[at] ^= 1 << (flip % 8);
        assert!(
            open_value(&mk, &context, &sealed).is_err(),
            "a changed blob opened"
        );
    }
}

/// Unwraps `blob` as a wrapped master key, by passphrase and by recovery key.
pub fn wrapped_key(blob: &[u8], key_id: u32) {
    let _ = unwrap_master_key(passphrase_kek(), key_id, params(), &SALT, blob);
    let _ = unwrap_master_key_for_recovery(recovery_kek(), key_id, blob);
}

/// Reads `bytes` as the file of a saved refusal (ADR 0029) under the fixed key.
///
/// # Panics
///
/// When a property of the format breaks: that is what the fuzzer looks for.
pub fn refusal_file(bytes: &[u8]) {
    refusal::fuzz_file(bytes, &master_key());
}

/// The kind of value the table needs for the next column. `Blob` carries the length that a
/// valid row would have.
#[derive(Clone, Copy, Debug)]
pub enum Column {
    /// A whole number that may be anything, including values the schema forbids.
    Int,
    /// A whole number or NULL.
    OptInt,
    /// Text.
    Text,
    /// Bytes, with the expected length as a hint.
    Blob(usize),
    /// How many rows to write into the table that comes next.
    Count,
}

/// What the source hands back for a column.
#[derive(Clone, Debug)]
pub enum Cell {
    /// NULL.
    Null,
    /// A whole number.
    Int(i64),
    /// Text.
    Text(String),
    /// Bytes.
    Blob(Vec<u8>),
}

impl From<Cell> for Value {
    fn from(cell: Cell) -> Self {
        match cell {
            Cell::Null => Self::Null,
            Cell::Int(i) => Self::Integer(i),
            Cell::Text(s) => Self::Text(s),
            Cell::Blob(b) => Self::Blob(b),
        }
    }
}

/// A migrated in-memory database where the checks of the schema do not stop a row: what a
/// writer of the file could do with SQLite's own tools.
///
/// The setup steps of this module panic when they fail: a run that tests nothing must not look
/// clean.
fn lax_database() -> Connection {
    let mut conn = Connection::open_in_memory().expect("in-memory database");
    crate::db::migrate(&mut conn).expect("migrations");
    conn.pragma_update(None, "foreign_keys", "OFF")
        .expect("foreign_keys off");
    conn.pragma_update(None, "ignore_check_constraints", "ON")
        .expect("checks off");
    conn
}

fn insert(
    conn: &Connection,
    table: &str,
    columns: &[Column],
    source: &mut dyn FnMut(Column) -> Cell,
) {
    let names = columns_of(table);
    let marks = vec!["?"; columns.len()].join(", ");
    let sql = format!("INSERT OR REPLACE INTO {table} ({names}) VALUES ({marks})");
    let values: Vec<Value> = columns.iter().map(|c| Value::from(source(*c))).collect();
    // A table or column that no longer exists must be noticed; a refused row is fine.
    let mut insert = conn.prepare(&sql).expect("the columns match the schema");
    let _ = insert.execute(rusqlite::params_from_iter(values.iter()));
}

fn columns_of(table: &str) -> &'static str {
    match table {
        "keystore" => {
            "id, master_key_id, wrapped_master_key, kdf_algorithm, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt, kek_check, created_at, updated_at"
        }
        "recovery_key" => "id, master_key_id, wrapped_master_key, check_value, created_at",
        "certificate_authorities" => "ca_id, state, cert_der, key_blob, created_at, mac",
        "identities" => "id, kind, name, status, expires_at, created_at, enrolled_at, mac",
        "access_rules" => {
            "identity_id, kind, repository, environment, allow_protected, created_at, mac"
        }
        "protected_environments" => "repository, environment, created_at, mac",
        "certificates" => {
            "serial, identity_id, ca_id, state, issued_at, not_after, first_used_at, revoked_at, mac"
        }
        "enrollment_tokens" => {
            "id, identity_id, kind, verifier, created_at, expires_at, used_at, created_by, mac"
        }
        "variable_lifecycle" => {
            "scope, repository, environment, name, enabled, expires_at, remind_mask, updated_at, mac"
        }
        _ => "id, generation, set_mac, updated_at",
    }
}

/// Writes a keystore row and a recovery row from `source`, then loads both the way an unseal
/// does, and checks the KDF limits.
///
/// # Panics
///
/// When a loaded row holds KDF parameters outside the limits that loading is meant to enforce.
pub fn keystore_rows(source: &mut dyn FnMut(Column) -> Cell) {
    use Column::{Blob, Int};
    let conn = lax_database();
    insert(
        &conn,
        "keystore",
        &[
            Int,
            Int,
            Blob(61),
            Int,
            Int,
            Int,
            Int,
            Blob(16),
            Blob(32),
            Int,
            Int,
        ],
        source,
    );
    insert(
        &conn,
        "recovery_key",
        &[Int, Int, Blob(61), Blob(32), Int],
        source,
    );
    if let Ok(Some(record)) = KeystoreRecord::load(&conn) {
        assert!(record.params.memory_kib() <= 4 * 1024 * 1024);
    }
    let _ = KeystoreRecord::passphrase_set_at(&conn);
    let _ = RecoveryRecord::load(&conn);
}

/// Writes rows into every table of the access data from `source`, then loads and checks them
/// under the fixed key.
pub fn access_rows(source: &mut dyn FnMut(Column) -> Cell) {
    use Column::{Blob, Count, Int, OptInt, Text};
    let conn = lax_database();
    let tables: [(&str, &[Column]); 8] = [
        (
            "certificate_authorities",
            &[Int, Int, Blob(300), Blob(110), Int, Blob(32)],
        ),
        (
            "identities",
            &[Blob(16), Int, Text, Int, OptInt, Int, OptInt, Blob(32)],
        ),
        (
            "access_rules",
            &[Blob(16), Int, Text, Text, Int, Int, Blob(32)],
        ),
        ("protected_environments", &[Text, Text, Int, Blob(32)]),
        (
            "certificates",
            &[
                Blob(16),
                Blob(16),
                Int,
                Int,
                Int,
                Int,
                OptInt,
                OptInt,
                Blob(32),
            ],
        ),
        (
            "enrollment_tokens",
            &[
                Blob(10),
                Blob(16),
                Int,
                Blob(32),
                Int,
                Int,
                OptInt,
                Text,
                Blob(32),
            ],
        ),
        (
            "variable_lifecycle",
            &[Int, Text, Text, Text, Int, OptInt, Int, Int, Blob(32)],
        ),
        ("access_integrity", &[Int, Int, Blob(32), Int]),
    ];
    for (table, columns) in tables {
        let rows = match source(Count) {
            Cell::Int(n) => n.rem_euclid(4),
            _ => 0,
        };
        for _ in 0..rows {
            insert(&conn, table, columns, source);
        }
    }
    let _ = summary_facts(&conn, Some(&master_key()));
}
