//! Databases made by each past release open with the current code, migrate and keep every
//! value, flag, format, file name and lifetime, also after a new write and a rekey.
//!
//! `fixtures/releases/<tag>.sql` is a database written by the code of that tag with its own
//! store API (see `fixtures/generators/README.md`). Never regenerate one to make a failing test
//! pass: a failure means the upgrade lost or changed something. To cover a new release, make
//! its database the same way, then add one `Release` to [`RELEASES`] with what it holds.

#![allow(clippy::unwrap_used)]

mod common;

use common::{env, name, new_db, slug, val};
use rusqlite::Connection;
use seraf_auth::audit::Actor;
use seraf_core::{Note, ValueFormat};
use seraf_store::{
    KdfParams, NoteDone, NoteState, Passphrase, RecoveryKey, Reminders, SealState, SecuredChoice,
    Store, Target, TargetName, ValueChange,
};

const PASSPHRASE: &str = "seraf upgrade fixture passphrase"; // gitleaks:allow
const NEW_PASSPHRASE: &str = "seraf upgrade fixture passphrase, rekeyed"; // gitleaks:allow
/// The schema version of this code.
const CURRENT_SCHEMA: i64 = 9;
/// The expiry the fixtures give their expiring variable, Unix seconds.
const EXPIRES_AT: i64 = 2_000_000_000;

#[derive(Clone, Copy, Debug)]
enum Place {
    Global,
    Repository,
    Environment,
}

/// What a fixture holds for one variable.
#[derive(Clone, Copy)]
struct Var {
    place: Place,
    name: &'static str,
    secured: bool,
    /// The content of each version, oldest first. For a File, its base64 text.
    versions: &'static [&'static str],
    format: ValueFormat,
    file_name: Option<&'static str>,
    enabled: bool,
    expires_at: Option<i64>,
}

const fn var(
    place: Place,
    name: &'static str,
    secured: bool,
    versions: &'static [&'static str],
) -> Var {
    Var {
        place,
        name,
        secured,
        versions,
        format: ValueFormat::Text,
        file_name: None,
        enabled: true,
        expires_at: None,
    }
}

const GLOBAL_PLAIN: Var = var(
    Place::Global,
    "GLOBAL_PLAIN",
    false,
    &["made-up global plain"],
);
const GLOBAL_SECURED: Var = var(
    Place::Global,
    "GLOBAL_SECURED",
    true,
    &["made-up global secured"],
);
const REPO_PLAIN: Var = var(
    Place::Repository,
    "REPO_PLAIN",
    false,
    &["made-up repository plain"],
);
const REPO_SECURED: Var = var(
    Place::Repository,
    "REPO_SECURED",
    true,
    &["made-up repository secured"],
);
const ENV_PLAIN: Var = var(
    Place::Environment,
    "ENV_PLAIN",
    false,
    &["made-up environment plain"],
);
const ENV_SECURED: Var = var(
    Place::Environment,
    "ENV_SECURED",
    true,
    &[
        "made-up environment secured one",
        "made-up environment secured two",
    ],
);
// From 0.3.0: a switched-off variable and one with an expiry.
const REPO_SECURED_OFF: Var = Var {
    enabled: false,
    ..REPO_SECURED
};
const ENV_PLAIN_EXPIRING: Var = Var {
    expires_at: Some(EXPIRES_AT),
    ..ENV_PLAIN
};
// From 0.4.0: the other two formats.
const MULTI_NOTE: Var = Var {
    format: ValueFormat::Multiline,
    ..var(
        Place::Repository,
        "MULTI_NOTE",
        false,
        &["made-up line one\nmade-up line two\n"],
    )
};
const FILE_BLOB: Var = Var {
    format: ValueFormat::File,
    file_name: Some("made-up-file.txt"),
    ..var(
        Place::Environment,
        "FILE_BLOB",
        true,
        &["bWFkZS11cCBmaWxlIGJ5dGVzCg=="],
    )
};

/// One past release and what its database holds.
struct Release {
    /// The git tag the database was made from.
    tag: &'static str,
    /// The database as a SQL script.
    sql: &'static str,
    /// The schema version of that release.
    schema: i64,
    variables: &'static [Var],
}

/// Add the next release here, after making its database (see the README of the generators).
const RELEASES: &[Release] = &[
    Release {
        tag: "v0.1.0",
        sql: include_str!("fixtures/releases/0.1.0.sql"),
        schema: 4,
        variables: &[
            GLOBAL_PLAIN,
            GLOBAL_SECURED,
            REPO_PLAIN,
            REPO_SECURED,
            ENV_PLAIN,
            ENV_SECURED,
        ],
    },
    Release {
        tag: "v0.2.0",
        sql: include_str!("fixtures/releases/0.2.0.sql"),
        schema: 5,
        variables: &[
            GLOBAL_PLAIN,
            GLOBAL_SECURED,
            REPO_PLAIN,
            REPO_SECURED,
            ENV_PLAIN,
            ENV_SECURED,
        ],
    },
    Release {
        tag: "v0.3.0",
        sql: include_str!("fixtures/releases/0.3.0.sql"),
        schema: 6,
        variables: &[
            GLOBAL_PLAIN,
            GLOBAL_SECURED,
            REPO_PLAIN,
            REPO_SECURED_OFF,
            ENV_PLAIN_EXPIRING,
            ENV_SECURED,
        ],
    },
    // Stands in for 0.4.0 until it is released.
    Release {
        tag: "v0.4.0",
        sql: include_str!("fixtures/releases/0.4.0.sql"),
        schema: 7,
        variables: &[
            GLOBAL_PLAIN,
            GLOBAL_SECURED,
            REPO_PLAIN,
            REPO_SECURED_OFF,
            ENV_PLAIN_EXPIRING,
            ENV_SECURED,
            MULTI_NOTE,
            FILE_BLOB,
        ],
    },
];

fn passphrase(text: &str) -> Passphrase {
    Passphrase::from_bytes(text.as_bytes()).unwrap()
}

fn target(store: &Store, place: Place) -> Target {
    let web = store.find_repository(&slug("web-app")).unwrap().unwrap();
    match place {
        Place::Global => Target::Global,
        Place::Repository => Target::Repository(web),
        Place::Environment => {
            let production = store
                .find_environment(&web, &env("production"))
                .unwrap()
                .unwrap();
            Target::Environment(production)
        }
    }
}

fn target_name(place: Place) -> TargetName {
    match place {
        Place::Global => TargetName::Global,
        Place::Repository => TargetName::Repository(slug("web-app")),
        Place::Environment => TargetName::Environment(slug("web-app"), env("production")),
    }
}

fn note(text: &str) -> Note {
    Note::new(text).unwrap().unwrap()
}

/// The note of `v`: its revision and its text, `None` for no note.
fn note_of(store: &Store, v: &Var) -> (u32, Option<String>) {
    let found = store
        .variable_note(&target_name(v.place), &name(v.name))
        .unwrap()
        .unwrap_or_else(|| panic!("{} is gone", v.name));
    let text = match found.state {
        NoteState::None => None,
        NoteState::Text(t) => Some(t.as_str().to_owned()),
        NoteState::Damaged => panic!("{}: the note is damaged", v.name),
    };
    (found.revision, text)
}

/// A variable that has a note, whatever its release: the first one and the last one listed.
fn note_variables(expected: &[Var]) -> (Var, Var) {
    (*expected.first().unwrap(), *expected.last().unwrap())
}

/// Everything the store says about the variables and their lifecycles.
fn check(store: &Store, what: &str, expected: &[Var]) {
    // Every version: value, format, file name and the secured flag.
    for v in expected {
        let t = target(store, v.place);
        for (i, content) in v.versions.iter().enumerate() {
            let version = u32::try_from(i + 1).unwrap();
            let got = store
                .get_variable(&t, &name(v.name), Some(version))
                .unwrap()
                .unwrap_or_else(|| panic!("{what}: {} v{version} is gone", v.name));
            assert_eq!(got.value.expose_secret(), *content, "{what}: {}", v.name);
            assert_eq!(got.secured, v.secured, "{what}: {} secured", v.name);
            assert_eq!(got.format, v.format, "{what}: {} format", v.name);
            assert_eq!(
                got.file_name.as_ref().map(seraf_core::FileName::as_str),
                v.file_name,
                "{what}: {} file name",
                v.name
            );
            assert_eq!(got.version, version);
        }
        assert!(
            store
                .get_variable(
                    &t,
                    &name(v.name),
                    Some(u32::try_from(v.versions.len()).unwrap() + 1)
                )
                .unwrap()
                .is_none(),
            "{what}: {} has a version too many",
            v.name
        );
        // The newest one is the one served by default.
        let current = store
            .get_variable(&t, &name(v.name), None)
            .unwrap()
            .unwrap();
        assert_eq!(
            current.value.expose_secret(),
            *v.versions.last().unwrap(),
            "{what}: {} current",
            v.name
        );
    }

    // The listing agrees, and nothing else is there.
    let listed = store.list_all_variables().unwrap();
    assert_eq!(listed.len(), expected.len(), "{what}: the variables listed");
    for v in expected {
        let info = &listed
            .iter()
            .find(|l| l.info.name.as_str() == v.name)
            .unwrap_or_else(|| panic!("{what}: {} is not listed", v.name))
            .info;
        assert_eq!(info.secured, v.secured, "{what}: {} listed secured", v.name);
        assert_eq!(
            info.current_version,
            u32::try_from(v.versions.len()).unwrap(),
            "{what}: {} listed version",
            v.name
        );
        assert_eq!(info.format, v.format, "{what}: {} listed format", v.name);
        assert_eq!(
            info.file_name.as_ref().map(seraf_core::FileName::as_str),
            v.file_name,
            "{what}: {} listed file name",
            v.name
        );
    }

    // Lifetimes: a variable the list leaves out has the default (on, no expiry).
    let lifecycles = store.list_variable_lifecycles().unwrap();
    for v in expected {
        let entry = lifecycles.iter().find(|e| e.name.as_str() == v.name);
        let (enabled, expires_at) = entry.map_or((true, None), |e| {
            (e.lifecycle.enabled, e.lifecycle.expires_at)
        });
        assert_eq!(enabled, v.enabled, "{what}: {} enabled", v.name);
        assert_eq!(expires_at, v.expires_at, "{what}: {} expiry", v.name);
        if v.expires_at.is_some() {
            assert_eq!(
                entry.unwrap().lifecycle.reminders,
                Reminders::DEFAULT,
                "{what}: {} reminders",
                v.name
            );
        }
    }
    assert_eq!(
        lifecycles.len(),
        expected
            .iter()
            .filter(|v| !v.enabled || v.expires_at.is_some())
            .count(),
        "{what}: the lifecycle rows"
    );
}

fn created_at(store: &Store) -> Vec<(String, i64)> {
    let mut all: Vec<_> = store
        .list_all_variables()
        .unwrap()
        .into_iter()
        .map(|l| (l.info.name.as_str().to_owned(), l.info.created_at))
        .collect();
    all.sort();
    all
}

fn total_versions(expected: &[Var]) -> usize {
    expected.iter().map(|v| v.versions.len()).sum()
}

fn user_version(path: &std::path::Path) -> i64 {
    common::query_i64(path, "PRAGMA user_version")
}

#[test]
#[allow(clippy::too_many_lines)] // one story per release: open, migrate, write, note, rekey
fn every_release_database_opens_migrates_keeps_its_content_and_survives_a_rekey() {
    for release in RELEASES {
        let tag = release.tag;
        let (_dir, path) = new_db();
        Connection::open(&path)
            .unwrap()
            .execute_batch(release.sql)
            .unwrap();
        assert_eq!(
            user_version(&path),
            release.schema,
            "{tag}: the fixture's schema version"
        );

        // Open with the current code: migrates; then unseal.
        let store = Store::open(&path).unwrap();
        assert_eq!(store.state(), SealState::Sealed, "{tag}");
        drop(store);
        assert_eq!(user_version(&path), CURRENT_SCHEMA, "{tag}: migrated");
        let store = Store::open(&path).unwrap();
        store.unseal(&passphrase(PASSPHRASE)).unwrap();

        let mut expected: Vec<Var> = release.variables.to_vec();
        check(&store, &format!("{tag} after the upgrade"), &expected);
        let created = created_at(&store);

        // A new version of one variable: the others do not change.
        let target = target(&store, Place::Environment);
        let outcome = store
            .put_variable_change(
                &target,
                &name("ENV_SECURED"),
                ValueChange::New {
                    value: &val("made-up environment secured three"),
                    format: ValueFormat::Text,
                    file_name: None,
                },
                SecuredChoice::Keep,
            )
            .unwrap();
        assert_eq!(outcome.version, 3, "{tag}");
        let written = expected
            .iter_mut()
            .find(|v| v.name == "ENV_SECURED")
            .unwrap();
        written.versions = &[
            "made-up environment secured one",
            "made-up environment secured two",
            "made-up environment secured three",
        ];
        check(&store, &format!("{tag} after a write"), &expected);

        // Notes: a database from before them has none. Set, change and clear one, then set one
        // on another variable, which the rekey must re-seal.
        let (first, last) = note_variables(&expected);
        for v in &expected {
            assert_eq!(
                note_of(&store, v),
                (0, None),
                "{tag}: {} has no note",
                v.name
            );
        }
        let set = |v: &Var, text: &str| {
            store
                .set_variable_note_as(
                    &Actor::Container,
                    &target_name(v.place),
                    &name(v.name),
                    &note(text),
                    None,
                )
                .unwrap()
                .done
        };
        assert_eq!(set(&last, "made-up note one"), NoteDone::Added, "{tag}");
        assert_eq!(set(&last, "made-up note two"), NoteDone::Changed, "{tag}");
        assert_eq!(
            store
                .clear_variable_note_as(
                    &Actor::Container,
                    &target_name(last.place),
                    &name(last.name),
                    None
                )
                .unwrap()
                .done,
            NoteDone::Removed,
            "{tag}"
        );
        assert_eq!(note_of(&store, &last), (3, None), "{tag}: cleared");
        assert_eq!(set(&first, "made-up note three"), NoteDone::Added, "{tag}");
        let noted =
            |v: &Var| -> Option<&str> { (v.name == first.name).then_some("made-up note three") };
        // A note changes no value and no lifetime.
        check(&store, &format!("{tag} after the notes"), &expected);

        // Rekey to a new passphrase: everything is re-encrypted and reads the same.
        let rekeyed = store
            .rekey(
                &passphrase(PASSPHRASE),
                &passphrase(NEW_PASSPHRASE),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        assert_eq!(
            usize::try_from(rekeyed.values).unwrap(),
            total_versions(&expected),
            "{tag}: versions re-encrypted"
        );
        assert_eq!(rekeyed.notes, 1, "{tag}: notes re-encrypted");
        assert_eq!(rekeyed.master_key_id, rekeyed.previous_master_key_id + 1);
        check(&store, &format!("{tag} after the rekey"), &expected);
        for v in &expected {
            assert_eq!(
                note_of(&store, v).1.as_deref(),
                noted(v),
                "{tag}: {} after the rekey",
                v.name
            );
        }

        // And again from the file, with the new passphrase only.
        drop(store);
        let store = Store::open(&path).unwrap();
        assert!(store.unseal(&passphrase(PASSPHRASE)).is_err(), "{tag}");
        store.unseal(&passphrase(NEW_PASSPHRASE)).unwrap();
        check(&store, &format!("{tag} after reopening"), &expected);
        for v in &expected {
            assert_eq!(
                note_of(&store, v).1.as_deref(),
                noted(v),
                "{tag}: {} after reopening",
                v.name
            );
        }
        assert_eq!(note_of(&store, &last).0, 3, "{tag}: the revision stays");
        assert_eq!(created_at(&store), created, "{tag}: creation times");
    }
}

#[test]
fn the_releases_are_listed_oldest_first_one_per_schema() {
    let schemas: Vec<i64> = RELEASES.iter().map(|r| r.schema).collect();
    let mut sorted = schemas.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(schemas, sorted, "list the releases oldest first, once each");
    assert_eq!(schemas.first(), Some(&4));
    // 0.4.0 is the newest release; the schemas 8 (the notes) and 9 (the job tokens) are made by
    // this code and have no release yet. Once one is tagged, make its database and list it here.
    assert_eq!(schemas.last().copied(), Some(CURRENT_SCHEMA - 2));
    for pair in schemas.windows(2) {
        assert_eq!(pair[1], pair[0] + 1);
    }
}
