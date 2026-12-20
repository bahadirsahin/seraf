//! The note of a variable (ADR 0028): storage, revisions, saves, damage and backup.
//!
//! What a writer of the database file can and cannot do to a note, that a note change writes no
//! value version and leaves `updated_at` alone, every combination of an outdated form, and that
//! no runner-facing read or audit entry carries the text. Rekey is in `rekey.rs`.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{env, name, new_db, pass, recovery, reopen, slug, val};
use rusqlite::Connection;
use seraf_auth::audit::Actor;
use seraf_auth::types::Username;
use seraf_core::{Note, StoredNote, ValueFormat};
use seraf_store::{
    AccessError, Acting, AuditDetail, LifecycleChange, NoteChange, NoteDone, NoteOutcome,
    NoteState, SecuredChoice, Store, StoreError, Target, TargetName, ValueChange, VariableNote,
    WriteWhen, restore, variable_audit_subject,
};

/// A note that must show up nowhere but in the note.
const MARKER: &str = "NOTE-MARKER-8842";

fn note(text: &str) -> Note {
    Note::new(text).unwrap().unwrap()
}

fn alice() -> Actor {
    Actor::User(Username::parse("alice").unwrap())
}

fn acting(actor: &Actor) -> Acting<'_> {
    Acting::with_detail(
        actor,
        AuditDetail::new([("uid", "501"), ("session", "ab12-cd")]).unwrap(),
    )
}

/// A file-backed, initialized, unsealed store.
fn file_store() -> (tempfile::TempDir, PathBuf, Store) {
    let (dir, path) = new_db();
    let store = Store::open(&path).unwrap();
    store
        .initialize(&pass(), &recovery(), common::params())
        .unwrap();
    (dir, path, store)
}

fn global() -> TargetName {
    TargetName::Global
}

/// A variable at `target`, created by the test helper.
fn put(store: &Store, target: &TargetName, var: &str, value: &str) {
    let resolved = match target {
        TargetName::Global => Target::Global,
        TargetName::Repository(r) => Target::Repository(store.ensure_repository(r).unwrap()),
        TargetName::Environment(r, e) => {
            let r = store.ensure_repository(r).unwrap();
            Target::Environment(store.ensure_environment(&r, e).unwrap())
        }
    };
    store
        .set_variable(&resolved, &name(var), &val(value), false)
        .unwrap();
}

fn set(store: &Store, target: &TargetName, var: &str, text: &str) -> NoteOutcome {
    store
        .set_variable_note_as(&Actor::Container, target, &name(var), &note(text), None)
        .unwrap()
}

fn clear(store: &Store, target: &TargetName, var: &str) -> NoteOutcome {
    store
        .clear_variable_note_as(&Actor::Container, target, &name(var), None)
        .unwrap()
}

fn read(store: &Store, target: &TargetName, var: &str) -> VariableNote {
    store.variable_note(target, &name(var)).unwrap().unwrap()
}

fn text(t: &str) -> NoteState {
    NoteState::Text(StoredNote::new(note(t).as_str().to_owned()))
}

fn done(d: NoteDone) -> NoteOutcome {
    NoteOutcome {
        done: d,
        was_damaged: false,
    }
}

/// `(actor, action, detail)` of every audit entry, oldest first.
fn audit_rows(store: &Store) -> Vec<(String, String, String)> {
    let mut events = store.audit_events(1000).unwrap();
    events.reverse();
    events
        .into_iter()
        .map(|e| (e.actor, e.action, e.detail))
        .collect()
}

fn note_rows(store: &Store) -> Vec<(String, String, String)> {
    audit_rows(store)
        .into_iter()
        .filter(|(_, a, _)| a == "variable.note")
        .collect()
}

/// Runs `f` on the database file with the store closed, as a writer of the file does: the
/// store holds the file exclusively while it is open. The store is open again afterwards.
fn raw<R>(path: &Path, store: &mut Store, f: impl FnOnce(&Connection) -> R) -> R {
    drop(std::mem::replace(store, Store::open_in_memory().unwrap()));
    let result = f(&Connection::open(path).unwrap());
    *store = reopen(path);
    result
}

fn sql(path: &Path, store: &mut Store, statement: &str) {
    raw(path, store, |c| c.execute_batch(statement).unwrap());
}

fn count(path: &Path, store: &mut Store, query: &str) -> i64 {
    raw(path, store, |c| {
        c.query_row(query, [], |r| r.get(0)).unwrap()
    })
}

/// The id of the variable `var` at a scope.
fn vid(path: &Path, store: &mut Store, scope: i64, repo: Option<&str>, var: &str) -> i64 {
    let repo = repo.map_or_else(
        || "repository_id IS NULL".to_owned(),
        |r| format!("repository_id = (SELECT id FROM repositories WHERE slug = '{r}')"),
    );
    count(
        path,
        store,
        &format!("SELECT id FROM variables WHERE scope = {scope} AND {repo} AND name = '{var}'"),
    )
}

fn note_blob(path: &Path, store: &mut Store, id: i64) -> Vec<u8> {
    raw(path, store, |c| {
        c.query_row(
            "SELECT note_blob FROM variable_notes WHERE variable_id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
    })
}

fn value_blob(path: &Path, store: &mut Store, id: i64) -> Vec<u8> {
    raw(path, store, |c| {
        c.query_row(
            "SELECT value_blob FROM variable_versions WHERE variable_id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
    })
}

fn put_note_blob(path: &Path, store: &mut Store, id: i64, blob: &[u8]) {
    raw(path, store, |c| {
        c.execute(
            "UPDATE variable_notes SET note_blob = ?1 WHERE variable_id = ?2",
            rusqlite::params![blob, id],
        )
        .unwrap();
    });
}

// ---- reading and writing ---------------------------------------------------------------------

#[test]
fn a_note_is_stored_and_read_in_every_scope() {
    let (_dir, _path, store) = file_store();
    let targets = [
        (global(), "G"),
        (TargetName::Repository(slug("web")), "R"),
        (TargetName::Environment(slug("web"), env("prod")), "E"),
    ];
    for (target, var) in &targets {
        put(&store, target, var, "value");
        put(&store, target, "PLAIN", "value");
        // No note yet: revision 0, nothing.
        assert_eq!(
            read(&store, target, var),
            VariableNote {
                revision: 0,
                state: NoteState::None
            }
        );
        assert_eq!(
            set(&store, target, var, "where it comes from").done,
            NoteDone::Added
        );
        let got = read(&store, target, var);
        assert_eq!((got.revision, got.state), (1, text("where it comes from")));
        // Another variable at the same place is untouched.
        assert_eq!(read(&store, target, "PLAIN").revision, 0);
    }
    // No such variable, repository or environment.
    assert!(
        store
            .variable_note(&global(), &name("NOPE"))
            .unwrap()
            .is_none()
    );
    let web = TargetName::Repository(slug("nope"));
    assert!(store.variable_note(&web, &name("G")).unwrap().is_none());
    let stage = TargetName::Environment(slug("web"), env("stage"));
    assert!(store.variable_note(&stage, &name("E")).unwrap().is_none());
    for result in [
        store.set_variable_note_as(&Actor::Container, &web, &name("G"), &note("x"), None),
        store.clear_variable_note_as(&Actor::Container, &stage, &name("E"), None),
        store.set_variable_note_as(
            &Actor::Container,
            &global(),
            &name("NOPE"),
            &note("x"),
            None,
        ),
    ] {
        assert!(
            matches!(
                result,
                Err(AccessError::Store(StoreError::VariableNotFound))
            ),
            "{result:?}"
        );
    }
    // The text is kept exactly as stored: several lines, an emoji sequence, composed and
    // decomposed letters.
    let long = "line one\n\u{15f} s\u{327} \u{1F9D1}\u{200D}\u{1F4BB} \u{26A0}\u{FE0F}";
    set(&store, &global(), "G", long);
    assert_eq!(read(&store, &global(), "G").state, text(long));
}

#[test]
fn the_revision_counts_every_change_and_a_clear_keeps_the_row() {
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "v");
    let revision = |s: &Store| read(s, &global(), "K").revision;

    assert_eq!(set(&store, &global(), "K", "one"), done(NoteDone::Added));
    assert_eq!(revision(&store), 1);
    assert_eq!(set(&store, &global(), "K", "two"), done(NoteDone::Changed));
    assert_eq!(revision(&store), 2);
    assert_eq!(clear(&store, &global(), "K"), done(NoteDone::Removed));
    let cleared = read(&store, &global(), "K");
    assert_eq!((cleared.revision, cleared.state), (3, NoteState::None));
    // The row stays, without a blob, so that the count never goes back.
    assert_eq!(
        count(&path, &mut store, "SELECT count(*) FROM variable_notes"),
        1
    );
    assert_eq!(
        count(
            &path,
            &mut store,
            "SELECT count(*) FROM variable_notes WHERE note_blob IS NULL"
        ),
        1
    );
    // Set, clear, set: the old revisions are never used again.
    assert_eq!(set(&store, &global(), "K", "one"), done(NoteDone::Added));
    assert_eq!(revision(&store), 4);
    assert_eq!(clear(&store, &global(), "K"), done(NoteDone::Removed));
    assert_eq!(revision(&store), 5);
}

#[test]
fn the_same_text_and_a_clear_of_nothing_write_nothing() {
    let (_dir, _path, store) = file_store();
    put(&store, &global(), "K", "v");
    assert_eq!(clear(&store, &global(), "K"), done(NoteDone::Unchanged));
    assert_eq!(read(&store, &global(), "K").revision, 0);
    set(&store, &global(), "K", "same");
    let before = audit_rows(&store);
    assert_eq!(
        set(&store, &global(), "K", "same"),
        done(NoteDone::Unchanged)
    );
    // The same text after normalization is the same text.
    assert_eq!(
        set(&store, &global(), "K", "  same \r\n"),
        done(NoteDone::Unchanged)
    );
    assert_eq!(audit_rows(&store), before, "no audit entry");
    assert_eq!(read(&store, &global(), "K").revision, 1);
    clear(&store, &global(), "K");
    let before = audit_rows(&store);
    assert_eq!(clear(&store, &global(), "K"), done(NoteDone::Unchanged));
    assert_eq!(audit_rows(&store), before);
    assert_eq!(read(&store, &global(), "K").revision, 2);
}

#[test]
fn a_note_change_writes_no_value_version_and_leaves_updated_at() {
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "v");
    // An old time that a write of the variable would move.
    sql(&path, &mut store, "UPDATE variables SET updated_at = 1000");
    for step in 0..3 {
        match step {
            0 => _ = set(&store, &global(), "K", "a note"),
            1 => _ = set(&store, &global(), "K", "another"),
            _ => _ = clear(&store, &global(), "K"),
        }
        assert_eq!(
            count(&path, &mut store, "SELECT updated_at FROM variables"),
            1000
        );
        assert_eq!(
            count(&path, &mut store, "SELECT current_version FROM variables"),
            1
        );
        assert_eq!(
            count(&path, &mut store, "SELECT count(*) FROM variable_versions"),
            1
        );
    }
    // The same through the save of the details.
    let seen = store.variable_seen(&global(), &name("K")).unwrap().unwrap();
    store
        .set_variable_lifecycle_seen_as(
            &Actor::Container,
            &global(),
            &name("K"),
            &LifecycleChange::default(),
            NoteChange::Set(&note("from the details")),
            Some(seen),
        )
        .unwrap();
    assert_eq!(
        count(&path, &mut store, "SELECT updated_at FROM variables"),
        1000
    );
    assert_eq!(
        count(&path, &mut store, "SELECT count(*) FROM variable_versions"),
        1
    );
    assert_eq!(read(&store, &global(), "K").state, text("from the details"));
    // The value is untouched.
    let value = store
        .get_variable(&Target::Global, &name("K"), None)
        .unwrap()
        .unwrap();
    assert_eq!((value.value.expose_secret(), value.version), ("v", 1));
}

#[test]
fn the_audit_entry_says_what_was_done_and_never_the_text() {
    let (_dir, _path, store) = file_store();
    let web = TargetName::Repository(slug("web"));
    put(&store, &global(), "K", "v");
    put(&store, &web, "R", "v");
    let who = alice();
    let long = format!("{MARKER} {}", "x".repeat(300));
    let k = name("K");
    let steps = [
        store.set_variable_note_as(acting(&who), &global(), &k, &note(&long), None),
        store.set_variable_note_as(acting(&who), &global(), &k, &note("second text"), None),
        store.clear_variable_note_as(acting(&who), &global(), &k, None),
        store.set_variable_note_as(acting(&who), &web, &name("R"), &note("repo"), None),
    ];
    for step in steps {
        step.unwrap();
    }
    // The container is audited as such, and a no-op leaves no entry.
    store
        .set_variable_note_as(&Actor::Container, &web, &name("R"), &note("repo"), None)
        .unwrap();
    let rows = note_rows(&store);
    let details: Vec<_> = rows.iter().map(|r| (r.0.as_str(), r.2.as_str())).collect();
    assert_eq!(
        details,
        [
            ("user:alice", "global K; note=added uid=501 session=ab12-cd"),
            (
                "user:alice",
                "global K; note=changed uid=501 session=ab12-cd"
            ),
            (
                "user:alice",
                "global K; note=removed uid=501 session=ab12-cd"
            ),
            (
                "user:alice",
                "repository web R; note=added uid=501 session=ab12-cd"
            ),
        ]
    );
    // The entry is about the variable, and no entry carries the text or its length.
    let subject = variable_audit_subject(seraf_core::Scope::Global, &slug("x"), None, &k);
    let events = store.audit_events_for_subject(&subject, &[], 50).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.action == "variable.note")
            .count(),
        3
    );
    let length = long.chars().count().to_string();
    for e in store.audit_events(1000).unwrap() {
        let line = format!("{} {} {}", e.actor, e.action, e.detail);
        assert!(
            !line.contains(MARKER) && !line.contains("second text"),
            "{line}"
        );
        // Only the note's own entries: another entry can hold a random id with these digits.
        if e.action == "variable.note" {
            assert!(!line.contains("300") && !line.contains(&length), "{line}");
        }
    }
    // Only the note entries were written by these changes; no value version, no `variable.set`
    // after the two creations.
    let sets = audit_rows(&store)
        .iter()
        .filter(|(_, a, _)| a == "variable.set")
        .count();
    assert_eq!(sets, 2);
}

#[test]
fn a_note_of_500_characters_fits_whatever_they_are() {
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "v");
    let emoji = "\u{1F600}".repeat(500);
    set(&store, &global(), "K", &emoji);
    assert_eq!(read(&store, &global(), "K").state, text(&emoji));
    let id = vid(&path, &mut store, 1, None, "K");
    assert!(note_blob(&path, &mut store, id).len() <= 4096);
    let lines = format!("{}\r\n{}", "a".repeat(249), "b".repeat(250));
    assert_eq!(Note::new(&lines).unwrap().unwrap().chars(), 500);
    set(&store, &global(), "K", &lines);
    assert_eq!(
        read(&store, &global(), "K").state,
        text(&lines.replace("\r\n", "\n"))
    );
    // One more is refused before the store sees it.
    assert!(Note::new(&format!("{lines}c")).is_err());
}

// ---- what is bound to what -------------------------------------------------------------------

#[test]
fn a_note_does_not_open_for_another_name_scope_or_repository() {
    let (_dir, path, mut store) = file_store();
    let (g, web, api) = (
        global(),
        TargetName::Repository(slug("web")),
        TargetName::Repository(slug("api")),
    );
    let prod = TargetName::Environment(slug("web"), env("prod"));
    // Every variable of the test, with where it lives.
    let all = [
        (&g, 1, None, "A"),
        (&g, 1, None, "B"),
        (&web, 2, Some("web"), "A"),
        (&web, 2, Some("web"), "B"),
        (&api, 2, Some("api"), "A"),
        (&api, 2, Some("api"), "B"),
        (&prod, 3, Some("web"), "A"),
    ];
    for (target, _, _, var) in &all {
        put(&store, target, var, "v");
        set(&store, target, var, &format!("note of {var}"));
    }
    let ids: Vec<i64> = all
        .iter()
        .map(|(_, scope, repo, var)| vid(&path, &mut store, *scope, *repo, var))
        .collect();
    // Every note over every other variable's row: none opens there, and the original stays.
    let blobs: Vec<_> = ids
        .iter()
        .map(|id| note_blob(&path, &mut store, *id))
        .collect();
    for (to, (target, _, _, var)) in all.iter().enumerate() {
        for (from, blob) in blobs.iter().enumerate() {
            if from == to {
                continue;
            }
            put_note_blob(&path, &mut store, ids[to], blob);
            assert_eq!(
                read(&store, target, var).state,
                NoteState::Damaged,
                "{from} over {to}"
            );
            put_note_blob(&path, &mut store, ids[to], &blobs[to]);
        }
    }
    // All back as they were.
    for (target, _, _, var) in &all {
        assert_eq!(
            read(&store, target, var).state,
            text(&format!("note of {var}"))
        );
    }
}

#[test]
fn notes_and_values_never_open_as_each_other() {
    let (_dir, path, mut store) = file_store();
    for (var, secured) in [("PLAIN", false), ("SECRET", true)] {
        store
            .set_variable(&Target::Global, &name(var), &val("the value"), secured)
            .unwrap();
        set(&store, &global(), var, "the note");
    }
    for var in ["PLAIN", "SECRET"] {
        let id = vid(&path, &mut store, 1, None, var);
        let value = value_blob(&path, &mut store, id);
        let the_note = note_blob(&path, &mut store, id);
        // The value blob as the note: damaged, not text.
        put_note_blob(&path, &mut store, id, &value);
        assert_eq!(
            read(&store, &global(), var).state,
            NoteState::Damaged,
            "{var}"
        );
        // The note blob as the value: the value does not authenticate.
        raw(&path, &mut store, |c| {
            c.execute(
                "UPDATE variable_versions SET value_blob = ?1 WHERE variable_id = ?2",
                rusqlite::params![the_note, id],
            )
            .unwrap();
        });
        assert!(
            matches!(
                store.get_variable(&Target::Global, &name(var), None),
                Err(StoreError::Integrity)
            ),
            "{var}"
        );
    }
}

#[test]
fn the_secured_flag_is_not_bound_into_the_note() {
    // Flipping the flag in the file breaks the value, but a note stays readable: every
    // signed-in user may read it anyway, and a damaged note must not block securing.
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "v");
    set(&store, &global(), "K", "a note");
    sql(&path, &mut store, "UPDATE variables SET secured = 1");
    assert_eq!(read(&store, &global(), "K").state, text("a note"));
}

#[test]
fn an_older_note_put_back_or_a_deleted_one_is_not_noticed() {
    // The recorded limit of ADR 0028: the blob proves its name and scope, not its age.
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "v");
    set(&store, &global(), "K", "the old note");
    let id = vid(&path, &mut store, 1, None, "K");
    let old = note_blob(&path, &mut store, id);
    set(&store, &global(), "K", "the new note");
    put_note_blob(&path, &mut store, id, &old);
    let got = read(&store, &global(), "K");
    assert_eq!((got.revision, got.state), (2, text("the old note")));

    // A deleted row reads as no note.
    sql(&path, &mut store, "DELETE FROM variable_notes");
    let got = read(&store, &global(), "K");
    assert_eq!((got.revision, got.state), (0, NoteState::None));

    // Also after the variable was deleted and added again: the old blob opens for the new one.
    assert!(store.delete_variable(&Target::Global, &name("K")).unwrap());
    put(&store, &global(), "K", "v2");
    let new_id = vid(&path, &mut store, 1, None, "K");
    sql(
        &path,
        &mut store,
        &format!("INSERT INTO variable_notes VALUES ({new_id}, 1, x'')"),
    );
    put_note_blob(&path, &mut store, new_id, &old);
    assert_eq!(read(&store, &global(), "K").state, text("the old note"));
}

#[test]
fn deleting_a_variable_deletes_its_note_and_a_new_one_starts_without() {
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "v");
    set(&store, &global(), "K", "gone with it");
    assert_eq!(
        count(&path, &mut store, "SELECT count(*) FROM variable_notes"),
        1
    );
    assert!(store.delete_variable(&Target::Global, &name("K")).unwrap());
    assert_eq!(
        count(&path, &mut store, "SELECT count(*) FROM variable_notes"),
        0
    );
    put(&store, &global(), "K", "again");
    let got = read(&store, &global(), "K");
    assert_eq!((got.revision, got.state), (0, NoteState::None));
    assert_eq!(set(&store, &global(), "K", "fresh"), done(NoteDone::Added));
    assert_eq!(read(&store, &global(), "K").revision, 1);
    // The same through the UI's delete.
    let seen = store.variable_seen(&global(), &name("K")).unwrap().unwrap();
    assert!(
        store
            .delete_variable_seen_as(&Actor::Container, &global(), &name("K"), Some(seen))
            .unwrap()
    );
    assert_eq!(
        count(&path, &mut store, "SELECT count(*) FROM variable_notes"),
        0
    );
}

// ---- saves ---------------------------------------------------------------------------------

fn new_value(v: &str) -> ValueChange<'_> {
    // Only used with a value that outlives the call.
    let value = Box::leak(Box::new(val(v)));
    ValueChange::New {
        value,
        format: ValueFormat::Text,
        file_name: None,
    }
}

#[test]
fn a_value_save_changes_the_note_in_the_same_transaction() {
    let (_dir, path, mut store) = file_store();
    let k = name("K");
    let who = alice();
    // A new variable with a note.
    let (out, _) = store
        .put_variable_when_as(
            acting(&who),
            &global(),
            &k,
            (new_value("one"), SecuredChoice::Plain),
            (None, NoteChange::Set(&note("with the first value"))),
            WriteWhen::New,
        )
        .unwrap();
    assert_eq!((out.version, out.created), (1, true));
    assert_eq!(
        read(&store, &global(), "K").state,
        text("with the first value")
    );
    // A new value, the note kept.
    store
        .put_variable_when_as(
            acting(&who),
            &global(),
            &k,
            (new_value("two"), SecuredChoice::Keep),
            (None, NoteChange::Keep),
            WriteWhen::Always,
        )
        .unwrap();
    assert_eq!(read(&store, &global(), "K").revision, 1);
    // A new value and a changed note.
    store
        .put_variable_when_as(
            acting(&who),
            &global(),
            &k,
            (new_value("three"), SecuredChoice::Keep),
            (None, NoteChange::Set(&note("changed"))),
            WriteWhen::Always,
        )
        .unwrap();
    assert_eq!(
        count(&path, &mut store, "SELECT current_version FROM variables"),
        3
    );
    let got = read(&store, &global(), "K");
    assert_eq!((got.revision, got.state), (2, text("changed")));
    // The same note again: a version, and no note entry.
    let before = note_rows(&store).len();
    store
        .put_variable_when_as(
            acting(&who),
            &global(),
            &k,
            (new_value("four"), SecuredChoice::Keep),
            (None, NoteChange::Set(&note("changed"))),
            WriteWhen::Always,
        )
        .unwrap();
    assert_eq!(note_rows(&store).len(), before);
    assert_eq!(read(&store, &global(), "K").revision, 2);
    // A note change that cannot be made makes the whole save fail: the version is not written.
    let rows = audit_rows(&store);
    let r = store.put_variable_when_as(
        acting(&who),
        &global(),
        &k,
        (new_value("five"), SecuredChoice::Plain),
        (None, NoteChange::Clear),
        WriteWhen::New,
    );
    assert!(matches!(
        r,
        Err(AccessError::Store(StoreError::VariableExists))
    ));
    assert_eq!(audit_rows(&store), rows);
    assert_eq!(
        count(&path, &mut store, "SELECT current_version FROM variables"),
        4
    );
    // Cleared with a value.
    store
        .put_variable_when_as(
            acting(&who),
            &global(),
            &k,
            (ValueChange::Keep, SecuredChoice::Keep),
            (None, NoteChange::Clear),
            WriteWhen::Always,
        )
        .unwrap();
    let got = read(&store, &global(), "K");
    assert_eq!((got.revision, got.state), (3, NoteState::None));
}

/// Everything a refused save must leave as it was.
fn state_of(
    store: &mut Store,
    path: &Path,
) -> (Vec<(String, String, String)>, VariableNote, i64, i64) {
    let (audit, note) = (audit_rows(store), read(store, &global(), "K"));
    (
        audit,
        note,
        count(path, store, "SELECT count(*) FROM variable_versions"),
        count(path, store, "SELECT count(*) FROM variables"),
    )
}

/// What somebody else does to the note while a form is open.
type Theirs = fn(&Store);

#[test]
fn a_form_made_before_a_note_change_is_refused_in_every_combination() {
    let off = LifecycleChange {
        enabled: Some(false),
        ..LifecycleChange::default()
    };
    let none = LifecycleChange::default();
    // What the other person did to the note after the form was opened.
    let theirs: [(&str, Theirs); 3] = [
        ("set", |s| _ = set(s, &global(), "K", "theirs")),
        ("changed", |s| _ = set(s, &global(), "K", "text to replace")),
        ("cleared", |s| _ = clear(s, &global(), "K")),
    ];
    for (what, act) in theirs {
        let (_dir, path, mut store) = file_store();
        put(&store, &global(), "K", "v");
        if what != "set" {
            set(&store, &global(), "K", "text to replace");
        }
        if what == "changed" {
            set(&store, &global(), "K", "an earlier text");
        }
        let seen = store.variable_seen(&global(), &name("K")).unwrap().unwrap();
        act(&store);
        let now = store.variable_seen(&global(), &name("K")).unwrap().unwrap();
        assert_ne!(now.note_revision, seen.note_revision, "{what}");
        let before = state_of(&mut store, &path);

        let changed = |e: &StoreError| matches!(e, StoreError::VariableChanged);
        let k = name("K");
        let mine = note("mine");
        for note_change in [NoteChange::Keep, NoteChange::Set(&mine), NoteChange::Clear] {
            for value in [new_value("mine"), ValueChange::Keep] {
                let r = store.put_variable_when_as(
                    acting(&alice()),
                    &global(),
                    &k,
                    (value, SecuredChoice::Plain),
                    (None, note_change),
                    WriteWhen::Same(seen),
                );
                let Err(AccessError::Store(e)) = r else {
                    panic!("{what}: {r:?}")
                };
                assert!(changed(&e), "{what}: {e:?}");
            }
            for lifecycle in [&none, &off] {
                let r = store.set_variable_lifecycle_seen_as(
                    acting(&alice()),
                    &global(),
                    &k,
                    lifecycle,
                    note_change,
                    Some(seen),
                );
                let Err(AccessError::Store(e)) = r else {
                    panic!("{what}: {r:?}")
                };
                assert!(changed(&e), "{what}: {e:?}");
            }
        }
        let r = store.set_variable_note_as(acting(&alice()), &global(), &k, &mine, Some(seen));
        assert!(matches!(
            r,
            Err(AccessError::Store(StoreError::VariableChanged))
        ));
        let r = store.clear_variable_note_as(acting(&alice()), &global(), &k, Some(seen));
        assert!(matches!(
            r,
            Err(AccessError::Store(StoreError::VariableChanged))
        ));
        let r = store.delete_variable_seen_as(acting(&alice()), &global(), &k, Some(seen));
        assert!(matches!(r, Err(StoreError::VariableChanged)), "{what}");
        assert_eq!(
            state_of(&mut store, &path),
            before,
            "{what}: nothing was written"
        );

        // As the form sees it now, each of them goes through.
        let seen = now;
        store
            .set_variable_lifecycle_seen_as(
                acting(&alice()),
                &global(),
                &k,
                &none,
                NoteChange::Set(&mine),
                Some(seen),
            )
            .unwrap();
        assert_eq!(read(&store, &global(), "K").state, text("mine"));
        let seen = store.variable_seen(&global(), &k).unwrap().unwrap();
        store
            .put_variable_when_as(
                acting(&alice()),
                &global(),
                &k,
                (new_value("after"), SecuredChoice::Plain),
                (None, NoteChange::Clear),
                WriteWhen::Same(seen),
            )
            .unwrap();
        assert_eq!(read(&store, &global(), "K").state, NoteState::None);
    }
}

#[test]
fn the_same_text_written_by_someone_else_does_not_outdate_a_form() {
    let (_dir, _path, store) = file_store();
    put(&store, &global(), "K", "v");
    set(&store, &global(), "K", "same");
    let seen = store.variable_seen(&global(), &name("K")).unwrap().unwrap();
    assert_eq!(
        set(&store, &global(), "K", "same"),
        done(NoteDone::Unchanged)
    );
    assert_eq!(
        store.variable_seen(&global(), &name("K")).unwrap().unwrap(),
        seen
    );
    store
        .set_variable_note_as(&alice(), &global(), &name("K"), &note("mine"), Some(seen))
        .unwrap();
    // A value save does not change the revision of the note, and a note change does not
    // change the version.
    let after = store.variable_seen(&global(), &name("K")).unwrap().unwrap();
    assert_eq!((after.note_revision, after.version), (2, seen.version));
}

#[test]
fn a_note_can_be_set_when_no_stored_version_is_intact() {
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "v");
    store
        .set_variable(&Target::Global, &name("K"), &val("v2"), false)
        .unwrap();
    sql(
        &path,
        &mut store,
        "UPDATE variable_versions SET value_blob = randomblob(length(value_blob))",
    );
    assert!(
        store
            .get_variable(&Target::Global, &name("K"), None)
            .is_err()
    );
    let k = name("K");
    let seen = store.variable_seen(&global(), &k).unwrap().unwrap();
    let off = LifecycleChange {
        enabled: Some(false),
        ..LifecycleChange::default()
    };
    // The note alone, and with a lifetime, through the save of the details.
    store
        .set_variable_lifecycle_seen_as(
            acting(&alice()),
            &global(),
            &k,
            &LifecycleChange::default(),
            NoteChange::Set(&note("the value is broken: ask the owner")),
            Some(seen),
        )
        .unwrap();
    let seen = store.variable_seen(&global(), &k).unwrap().unwrap();
    store
        .set_variable_lifecycle_seen_as(
            acting(&alice()),
            &global(),
            &k,
            &off,
            NoteChange::Set(&note("disabled until fixed")),
            Some(seen),
        )
        .unwrap();
    assert_eq!(
        read(&store, &global(), "K").state,
        text("disabled until fixed")
    );
    assert!(!store.variable_lifecycle(&global(), &k).unwrap().enabled);
    // No version was written, and the broken blobs are as they were.
    assert_eq!(
        count(&path, &mut store, "SELECT count(*) FROM variable_versions"),
        2
    );
    clear(&store, &global(), "K");
    assert_eq!(read(&store, &global(), "K").state, NoteState::None);
}

#[test]
fn a_note_of_an_existing_variable_can_change_while_the_access_data_fails_its_check() {
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "v");
    set(&store, &global(), "K", "before");
    // Some access data, so that there is something to fail.
    store
        .create_identity(
            &seraf_core::IdentityName::new("runner-1").unwrap(),
            seraf_core::IdentityKind::Runner,
        )
        .unwrap();
    sql(
        &path,
        &mut store,
        "UPDATE access_integrity SET generation = generation + 5",
    );
    assert!(matches!(
        store.access_status(),
        seraf_store::AccessStatus::Failed(_)
    ));
    let k = name("K");
    // The note changes, three ways.
    assert_eq!(
        set(&store, &global(), "K", "after"),
        done(NoteDone::Changed)
    );
    let seen = store.variable_seen(&global(), &k).unwrap().unwrap();
    assert_eq!(seen.lifecycle, None, "not known while the check fails");
    store
        .set_variable_lifecycle_seen_as(
            acting(&alice()),
            &global(),
            &k,
            &LifecycleChange::default(),
            NoteChange::Set(&note("from the details")),
            Some(seen),
        )
        .unwrap();
    store
        .put_variable_when_as(
            acting(&alice()),
            &global(),
            &k,
            (new_value("rotated"), SecuredChoice::Keep),
            (None, NoteChange::Set(&note("with a value"))),
            WriteWhen::Always,
        )
        .unwrap();
    assert_eq!(read(&store, &global(), "K").state, text("with a value"));
    assert_eq!(clear(&store, &global(), "K"), done(NoteDone::Removed));
    // Everything else the check protects is still refused, and nothing was written for it.
    let before = audit_rows(&store);
    let off = LifecycleChange {
        enabled: Some(false),
        ..LifecycleChange::default()
    };
    let refused = |r: Result<_, AccessError>| matches!(r, Err(AccessError::AccessIntegrity));
    assert!(refused(
        store
            .set_variable_lifecycle_seen_as(
                acting(&alice()),
                &global(),
                &k,
                &off,
                NoteChange::Set(&note("x")),
                None
            )
            .map(drop)
    ));
    // An empty change with no note change is not a note-only save: it still needs the check.
    assert!(refused(
        store
            .set_variable_lifecycle_seen_as(
                acting(&alice()),
                &global(),
                &k,
                &LifecycleChange::default(),
                NoteChange::Keep,
                None
            )
            .map(drop)
    ));
    // A new variable cannot be created, even with a note.
    assert!(refused(
        store
            .put_variable_when_as(
                acting(&alice()),
                &global(),
                &name("NEW"),
                (new_value("v"), SecuredChoice::Plain),
                (None, NoteChange::Set(&note("x"))),
                WriteWhen::New,
            )
            .map(drop)
    ));
    assert_eq!(audit_rows(&store), before);
    assert!(
        store
            .variable_note(&global(), &name("NEW"))
            .unwrap()
            .is_none()
    );
}

// ---- damage ---------------------------------------------------------------------------------

#[test]
fn a_damaged_note_reads_as_damaged_and_a_save_replaces_or_removes_it() {
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "the value");
    put(&store, &global(), "OTHER", "other");
    set(&store, &global(), "K", "the note");
    set(&store, &global(), "OTHER", "fine");
    let id = vid(&path, &mut store, 1, None, "K");
    let mut blob = note_blob(&path, &mut store, id);
    let last = blob.len() - 1;
    blob[last] ^= 1;
    put_note_blob(&path, &mut store, id, &blob);

    let got = read(&store, &global(), "K");
    assert_eq!((got.revision, got.state), (1, NoteState::Damaged));
    // Nothing else cares: the value, the list, a runner's read, the other note.
    let v = store
        .get_variable(&Target::Global, &name("K"), None)
        .unwrap()
        .unwrap();
    assert_eq!(v.value.expose_secret(), "the value");
    assert!(
        store
            .resolve(&slug("web"), None, &name("K"))
            .unwrap()
            .is_some()
    );
    assert_eq!(store.list_variables(&Target::Global).unwrap().len(), 2);
    assert_eq!(read(&store, &global(), "OTHER").state, text("fine"));
    let seen = store.variable_seen(&global(), &name("K")).unwrap().unwrap();
    assert_eq!(seen.note_revision, 1);
    // Securing the variable, which writes every version again, is not blocked by it.
    let out = store
        .put_variable(
            &Target::Global,
            &name("K"),
            &val("the value"),
            SecuredChoice::Secured,
        )
        .unwrap();
    assert!(out.newly_secured);
    assert_eq!(read(&store, &global(), "K").state, NoteState::Damaged);

    // Saving replaces it, audited as damaged; saving nothing removes it.
    let out = set(&store, &global(), "K", "a new note");
    assert_eq!(
        out,
        NoteOutcome {
            done: NoteDone::Changed,
            was_damaged: true
        }
    );
    assert_eq!(read(&store, &global(), "K").state, text("a new note"));
    put_note_blob(&path, &mut store, id, &blob);
    let out = clear(&store, &global(), "K");
    assert_eq!(
        out,
        NoteOutcome {
            done: NoteDone::Removed,
            was_damaged: true
        }
    );
    let details: Vec<String> = note_rows(&store).into_iter().map(|r| r.2).collect();
    assert_eq!(
        &details[2..],
        [
            "global K; note=changed; was=damaged",
            "global K; note=removed; was=damaged"
        ]
    );
    let got = read(&store, &global(), "K");
    assert_eq!((got.revision, got.state), (3, NoteState::None));
}

#[test]
fn bytes_that_are_not_a_sealed_note_read_as_damaged() {
    // Bytes that are no blob at all, of any length, are damaged too, not an error.
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "K", "v");
    set(&store, &global(), "K", "text");
    let id = vid(&path, &mut store, 1, None, "K");
    for bad in [vec![], vec![1_u8; 3], vec![0_u8; 4000]] {
        put_note_blob(&path, &mut store, id, &bad);
        assert_eq!(read(&store, &global(), "K").state, NoteState::Damaged);
    }
}

#[test]
fn no_runner_facing_read_or_file_holds_the_note_text() {
    let (dir, path, store) = file_store();
    let web = TargetName::Repository(slug("web"));
    put(&store, &global(), "G", "g-value");
    put(&store, &web, "R", "r-value");
    set(&store, &global(), "G", &format!("{MARKER} global"));
    set(&store, &web, "R", &format!("{MARKER} repository"));
    let repo = slug("web");
    let shown = [
        format!("{:?}", store.resolve(&repo, None, &name("R")).unwrap()),
        format!("{:?}", store.resolve_all(&repo, None, true).unwrap()),
        format!("{:?}", store.list_all_variables().unwrap()),
        format!("{:?}", store.list_variables(&Target::Global).unwrap()),
        format!("{:?}", store.variable_seen(&global(), &name("G")).unwrap()),
        format!("{:?}", store.variable_note(&global(), &name("G")).unwrap()),
        format!("{:?}", store.audit_events(1000).unwrap()),
        format!("{:?}", store.rekey_plan().unwrap()),
        format!(
            "{:?}",
            store
                .get_variable(&Target::Global, &name("G"), None)
                .unwrap()
        ),
    ];
    for text in &shown {
        assert!(!text.contains(MARKER), "{text}");
    }
    // The file holds it only sealed, in the database and in its log.
    store.seal();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(
            !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
            "the file holds the note in clear"
        );
    }
    let _ = path;
}

/// Whether `line` has the table's name as a word, not as part of a longer one.
fn names_the_table(line: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    line.match_indices("variable_notes").any(|(i, hit)| {
        let before = line[..i].chars().next_back();
        let after = line[i + hit.len()..].chars().next();
        !before.is_some_and(word) && !after.is_some_and(word)
    })
}

/// Only `notes.rs` names the table in SQL: the runner queries cannot join it by accident, and
/// the migration and the rekey (which calls into `notes.rs`) are the only other places.
#[test]
fn only_notes_rs_names_the_table() {
    fn walk(dir: &Path, hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, hits);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if name == "notes.rs" && path.to_string_lossy().contains("seraf-store/src") {
                    continue;
                }
                for (i, line) in std::fs::read_to_string(&path).unwrap().lines().enumerate() {
                    let code = line.trim_start();
                    // The migration file is included by name; comments do not run.
                    if names_the_table(code) && !code.starts_with("//") && !code.contains(".sql\"")
                    {
                        hits.push(format!("{}:{}", path.display(), i + 1));
                    }
                }
            }
        }
    }
    let mut hits = Vec::new();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for entry in std::fs::read_dir(crates).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            walk(&src, &mut hits);
        }
    }
    // Tests of this crate that look at the file as an attacker do, and this one.
    assert!(
        hits.is_empty(),
        "the table is named outside notes.rs: {hits:?}"
    );
}

// ---- backup ----------------------------------------------------------------------------------

#[test]
fn backup_and_restore_copy_notes_as_they_are_damaged_ones_too() {
    let (dir, path, mut store) = file_store();
    put(&store, &global(), "GOOD", "v");
    put(&store, &global(), "BAD", "v");
    put(&store, &global(), "GONE", "v");
    set(&store, &global(), "GOOD", "a good note");
    set(&store, &global(), "BAD", "a note that will break");
    set(&store, &global(), "GONE", "removed");
    clear(&store, &global(), "GONE");
    let id = vid(&path, &mut store, 1, None, "BAD");
    let mut blob = note_blob(&path, &mut store, id);
    blob[10] ^= 1;
    put_note_blob(&path, &mut store, id, &blob);

    let base = std::fs::canonicalize(dir.path()).unwrap();
    let backups = base.join("backups");
    std::fs::create_dir(&backups).unwrap();
    std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (copy, summary) = store.backup_into(&backups, false).unwrap();
    assert_eq!(summary.schema_version, 8);
    let bytes = std::fs::read(copy).unwrap();
    assert!(
        !bytes
            .windows("a good note".len())
            .any(|w| w == "a good note".as_bytes()),
        "the backup holds the note sealed"
    );

    let target = base.join("restored");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = target.join("seraf.db");
    let mut input = bytes.as_slice();
    restore(&mut input, &db).unwrap();
    let mut restored = reopen(&db);
    assert_eq!(
        read(&restored, &global(), "GOOD").state,
        text("a good note")
    );
    assert_eq!(read(&restored, &global(), "BAD").state, NoteState::Damaged);
    let gone = read(&restored, &global(), "GONE");
    assert_eq!((gone.revision, gone.state), (2, NoteState::None));
    assert_eq!(
        count(&db, &mut restored, "SELECT count(*) FROM variable_notes"),
        3
    );
}

/// A note whose variable was deleted in the file is not skipped: the rekey stops, and nothing
/// is changed.
#[test]
fn a_note_without_its_variable_stops_the_rekey() {
    let (_dir, path, mut store) = file_store();
    put(&store, &global(), "AAA", "v1");
    put(&store, &global(), "BBB", "v1");
    set(&store, &global(), "BBB", "a note");
    sql(
        &path,
        &mut store,
        "PRAGMA foreign_keys = OFF;
         DELETE FROM variable_versions
         WHERE variable_id = (SELECT id FROM variables WHERE name = 'BBB');
         DELETE FROM variables WHERE name = 'BBB';",
    );
    let blob = |store: &mut Store| -> Vec<u8> {
        raw(&path, store, |c| {
            c.query_row("SELECT note_blob FROM variable_notes", [], |r| r.get(0))
                .unwrap()
        })
    };
    let before = blob(&mut store);
    let plan = store.rekey_plan().unwrap();
    assert_eq!((plan.blockers.len(), plan.notes), (1, 0));
    let text = plan.blockers[0].to_string();
    assert!(
        text.contains("restore the database from a backup"),
        "{text}"
    );
    assert!(!text.contains("var note clear"), "{text}");
    let r = store.rekey(&pass(), &pass(), &recovery(), common::params());
    assert!(matches!(r, Err(StoreError::RekeyRefused(_))), "{r:?}");
    assert_eq!(blob(&mut store), before);
}
