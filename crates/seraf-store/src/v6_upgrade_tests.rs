//! A database as v0.3.0 writes it (schema version 6) is migrated to version 7 (ADR 0026) and
//! every value still decrypts and is served exactly as before.
//!
//! The database is built through the real migrations 0001 to 0006 and the context format of
//! ADR 0015 as it was, spelled out here byte by byte: not through the write path of this
//! version, so that a change to that path cannot make the test agree with itself.

use rusqlite::{Connection, params};
use seraf_core::{RepositorySlug, SecretValue, ValueFormat, VariableName};

use crate::crypto::seal_value;
use crate::db::{MIGRATIONS, migrate_with};
use crate::kdf::KdfParams;
use crate::passphrase::Passphrase;
use crate::recovery::RecoveryKey;
use crate::store::Store;
use crate::variables::{SecuredChoice, Target, ValueChange};

const T_CREATED: i64 = 1_700_000_000;
const T_UPDATED: i64 = 1_700_000_500;

/// ADR 0015's context, as 0.3.0 built it.
#[allow(clippy::too_many_arguments)] // one argument per field of the context
fn old_context(
    scope: u8,
    repository_id: u64,
    environment_id: u64,
    slug: &str,
    environment: &str,
    secured: bool,
    version: u32,
    name: &str,
) -> Vec<u8> {
    let mut out = vec![8];
    out.extend_from_slice(b"variable");
    out.push(scope);
    out.extend_from_slice(&repository_id.to_be_bytes());
    out.extend_from_slice(&environment_id.to_be_bytes());
    out.push(u8::try_from(slug.len()).unwrap());
    out.extend_from_slice(slug.as_bytes());
    out.push(u8::try_from(environment.len()).unwrap());
    out.extend_from_slice(environment.as_bytes());
    out.push(u8::from(secured));
    out.extend_from_slice(&version.to_be_bytes());
    out.push(u8::try_from(name.len()).unwrap());
    out.extend_from_slice(name.as_bytes());
    out
}

fn passphrase() -> Passphrase {
    Passphrase::from_bytes(b"a version six passphrase").unwrap()
}

const GLOBAL_PLAIN: [&str; 2] = ["alpha one", "alpha two"];
const GLOBAL_SECURED: [&str; 3] = ["bravo one", "bravo\nwith\nline breaks\n", "bravo three\r\n"];
const ENV_SECURED: [&str; 1] = ["charlie"];
const REPO_PLAIN: [&str; 1] = ["delta"];

/// Writes `/tmp/.../seraf.db` as a 0.3.0 database: schema 6, a keystore, and values sealed
/// under the old context.
fn v6_database(path: &std::path::Path) {
    let mut conn = Connection::open(path).unwrap();
    // Like every database that serafd opens.
    let _: String = conn
        .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
        .unwrap();
    migrate_with(&mut conn, &MIGRATIONS[..6]).unwrap();
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 6);
    let has_format: i64 = conn
        .query_row(
            "SELECT count(*) FROM pragma_table_info('variable_versions') WHERE name = 'format'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(has_format, 0, "the database must be at the old schema");

    let store = Store::from_connection(conn).unwrap();
    store
        .initialize(
            &passphrase(),
            &RecoveryKey::generate().unwrap(),
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
    store
        .with_unsealed(|mk, conn| {
            conn.execute(
                "INSERT INTO repositories (id, slug, created_at) VALUES (5, 'web', ?1)",
                [T_CREATED],
            )?;
            conn.execute(
                "INSERT INTO environments (id, repository_id, name, created_at) VALUES (7, 5, 'prod', ?1)",
                [T_CREATED],
            )?;
            // (scope, repository id, environment id, name, secured, versions)
            #[allow(clippy::type_complexity)]
            let rows: [(u8, Option<i64>, Option<i64>, &str, bool, &[&str]); 4] = [
                (1, None, None, "ALPHA", false, &GLOBAL_PLAIN),
                (1, None, None, "BRAVO", true, &GLOBAL_SECURED),
                (3, Some(5), Some(7), "CHARLIE", true, &ENV_SECURED),
                (2, Some(5), None, "DELTA", false, &REPO_PLAIN),
            ];
            for (scope, repo, env, name, secured, versions) in rows {
                conn.execute(
                    "INSERT INTO variables (scope, repository_id, environment_id, name, secured, \
                     current_version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        scope,
                        repo,
                        env,
                        name,
                        i64::from(secured),
                        i64::try_from(versions.len()).unwrap(),
                        T_CREATED,
                        T_UPDATED
                    ],
                )?;
                let id = conn.last_insert_rowid();
                for (i, plain) in versions.iter().enumerate() {
                    let version = u32::try_from(i + 1).unwrap();
                    let (slug, envname) = match scope {
                        1 => ("", ""),
                        2 => ("web", ""),
                        _ => ("web", "prod"),
                    };
                    let ctx = old_context(
                        scope,
                        u64::try_from(repo.unwrap_or(0)).unwrap(),
                        u64::try_from(env.unwrap_or(0)).unwrap(),
                        slug,
                        envname,
                        secured,
                        version,
                        name,
                    );
                    let blob = seal_value(mk, &ctx, plain.as_bytes())?;
                    conn.execute(
                        "INSERT INTO variable_versions (variable_id, version, value_blob, created_at) \
                         VALUES (?1, ?2, ?3, ?4)",
                        params![id, version, blob, T_CREATED],
                    )?;
                }
            }
            Ok(())
        })
        .unwrap();
}

fn name(s: &str) -> VariableName {
    VariableName::new(s).unwrap()
}

fn text(store: &Store, target: &Target, n: &str, version: Option<u32>) -> (ValueFormat, String) {
    let v = store
        .get_variable(target, &name(n), version)
        .unwrap()
        .unwrap();
    assert!(v.file_name.is_none());
    (v.format, v.value.expose_secret().to_owned())
}

#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, told in order")]
fn a_v0_3_0_database_is_migrated_and_every_value_serves_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seraf.db");
    v6_database(&path);

    // Opening migrates to 8 without touching a value.
    let store = Store::open(&path).unwrap();
    store.unseal(&passphrase()).unwrap();
    store
        .with_unsealed(|_, conn| {
            let v: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
            assert_eq!(v, 8);
            let (rows, text_rows, no_name, no_count): (i64, i64, i64, i64) = conn.query_row(
                "SELECT count(*), sum(format = 1), sum(file_name IS NULL), sum(line_count IS NULL) \
                 FROM variable_versions",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            assert_eq!((rows, text_rows, no_name, no_count), (7, 7, 7, 7));
            Ok(())
        })
        .unwrap();

    let web = store
        .find_repository(&RepositorySlug::new("web").unwrap())
        .unwrap()
        .unwrap();
    let prod = store
        .find_environment(&web, &seraf_core::EnvironmentName::new("prod").unwrap())
        .unwrap()
        .unwrap();
    let global = Target::Global;
    let repo = Target::Repository(web.clone());
    let env = Target::Environment(prod);
    for (target, n, versions) in [
        (&global, "ALPHA", &GLOBAL_PLAIN[..]),
        (&global, "BRAVO", &GLOBAL_SECURED[..]),
        (&env, "CHARLIE", &ENV_SECURED[..]),
        (&repo, "DELTA", &REPO_PLAIN[..]),
    ] {
        for (i, plain) in versions.iter().enumerate() {
            let v = u32::try_from(i + 1).unwrap();
            // Text, with the value exactly as it was written: line breaks and CRLF included.
            assert_eq!(
                text(&store, target, n, Some(v)),
                (ValueFormat::Text, (*plain).to_owned()),
                "{n} v{v}"
            );
        }
        assert_eq!(text(&store, target, n, None).1, *versions.last().unwrap());
    }

    // The lookup of a runner serves the same.
    let slug = RepositorySlug::new("web").unwrap();
    let prod_name = seraf_core::EnvironmentName::new("prod").unwrap();
    let all = store.resolve_all(&slug, Some(&prod_name), true).unwrap();
    let served: Vec<(String, String)> = all
        .iter()
        .map(|v| (v.name.to_string(), v.value.expose_secret().to_owned()))
        .collect();
    assert_eq!(
        served,
        [
            ("ALPHA".to_owned(), "alpha two".to_owned()),
            ("BRAVO".to_owned(), "bravo three\r\n".to_owned()),
            ("CHARLIE".to_owned(), "charlie".to_owned()),
            ("DELTA".to_owned(), "delta".to_owned()),
        ]
    );
    assert!(all.iter().all(|v| v.format == ValueFormat::Text));

    // Listings: Text, sizes from the blobs, no line count, the real creation time.
    let list = store.list_all_variables().unwrap();
    assert_eq!(list.len(), 4);
    for l in &list {
        assert_eq!(l.info.format, ValueFormat::Text);
        assert_eq!(l.info.line_count, None);
        assert_eq!(
            (l.info.created_at, l.info.updated_at),
            (T_CREATED, T_UPDATED)
        );
        assert!(l.info.file_name.is_none());
    }
    let bravo = list
        .iter()
        .find(|l| l.info.name.as_str() == "BRAVO")
        .unwrap();
    assert_eq!(bravo.info.size_bytes, Some(13));

    // After the migration the old rows go through the write paths of this version.
    // The secured upgrade of a plain variable re-encrypts both old versions under their
    // (Text) contexts.
    let out = store
        .put_variable_change(
            &global,
            &name("ALPHA"),
            ValueChange::Keep,
            SecuredChoice::Secured,
        )
        .unwrap();
    assert!(out.newly_secured);
    assert_eq!(out.version, 3);
    for (v, plain) in [(1, "alpha one"), (2, "alpha two"), (3, "alpha two")] {
        let got = text(&store, &global, "ALPHA", Some(v));
        assert_eq!(got, (ValueFormat::Text, plain.to_owned()));
    }
    // A switch of an old secured value with line breaks: the content stays as it was.
    let out = store
        .put_variable_change(
            &global,
            &name("BRAVO"),
            ValueChange::Switch(ValueFormat::Multiline),
            SecuredChoice::Keep,
        )
        .unwrap();
    assert_eq!(out.switched_from, Some(ValueFormat::Text));
    assert_eq!(
        text(&store, &global, "BRAVO", None),
        (ValueFormat::Multiline, "bravo three\r\n".to_owned())
    );
    assert_eq!(
        text(&store, &global, "BRAVO", Some(2)),
        (ValueFormat::Text, GLOBAL_SECURED[1].to_owned())
    );
    // A new Multiline value for an old variable.
    let new = SecretValue::new("new\nvalue\n".to_owned()).unwrap();
    store
        .put_variable_change(
            &repo,
            &name("DELTA"),
            ValueChange::New {
                value: &new,
                format: ValueFormat::Multiline,
                file_name: None,
            },
            SecuredChoice::Keep,
        )
        .unwrap();
    assert_eq!(
        text(&store, &repo, "DELTA", None),
        (ValueFormat::Multiline, "new\nvalue\n".to_owned())
    );
    assert_eq!(
        text(&store, &repo, "DELTA", Some(1)),
        (ValueFormat::Text, "delta".to_owned())
    );
}
