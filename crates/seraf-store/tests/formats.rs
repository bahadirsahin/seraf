//! Value formats (ADR 0026): Text, Multiline and File values in the store.
//!
//! The rules of every format, what a fetch and a listing show, the switch between Text and
//! Multiline, the audit detail, and what a writer of the database file cannot do to a value's
//! format. Rekey, the secured upgrade, backup and restore with mixed histories are at the end.

#![allow(clippy::unwrap_used)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use base64ct::{Base64, Encoding};
use common::{edit, env, name, new_db, pass, query_i64, recovery, reopen, slug, unsealed, val};
use rusqlite::Connection;
use seraf_auth::audit::Actor;
use seraf_auth::types::Username;
use seraf_core::{
    FileName, FormatChangeError, MAX_FILE_BYTES, SecretValue, ValueFormat, ValueRuleError,
};
use seraf_store::{
    Acting, AuditDetail, ExpirySpec, Lifecycle, LifecycleChange, NoteChange, Passphrase, Reminders,
    SecuredChoice, SeenVariable, SetOutcome, Store, StoreError, Target, TargetName, ValueChange,
    WriteWhen, restore,
};

const MARKER: &str = "CONTENT-MARKER-4471";

fn b64(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

fn file_name(s: &str) -> FileName {
    FileName::new(s).unwrap()
}

/// Some bytes that are not text.
fn binary(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i * 7 % 256).unwrap())
        .collect()
}

fn put_new(
    store: &Store,
    target: &Target,
    n: &str,
    value: &str,
    format: ValueFormat,
    file: Option<&str>,
    choice: SecuredChoice,
) -> Result<SetOutcome, StoreError> {
    let file = file.map(file_name);
    store.put_variable_change(
        target,
        &name(n),
        ValueChange::New {
            value: &val(value),
            format,
            file_name: file.as_ref(),
        },
        choice,
    )
}

fn put_text(store: &Store, n: &str, value: &str, choice: SecuredChoice) -> SetOutcome {
    put_new(
        store,
        &Target::Global,
        n,
        value,
        ValueFormat::Text,
        None,
        choice,
    )
    .unwrap()
}

fn put_multiline(store: &Store, n: &str, value: &str, choice: SecuredChoice) -> SetOutcome {
    put_new(
        store,
        &Target::Global,
        n,
        value,
        ValueFormat::Multiline,
        None,
        choice,
    )
    .unwrap()
}

fn put_file(
    store: &Store,
    n: &str,
    bytes: &[u8],
    file: Option<&str>,
    choice: SecuredChoice,
) -> SetOutcome {
    put_new(
        store,
        &Target::Global,
        n,
        &b64(bytes),
        ValueFormat::File,
        file,
        choice,
    )
    .unwrap()
}

fn change(store: &Store, n: &str, change: ValueChange<'_>) -> Result<SetOutcome, StoreError> {
    store.put_variable_change(&Target::Global, &name(n), change, SecuredChoice::Keep)
}

fn get(store: &Store, n: &str, version: Option<u32>) -> seraf_store::Variable {
    store
        .get_variable(&Target::Global, &name(n), version)
        .unwrap()
        .unwrap()
}

fn value_of(store: &Store, n: &str, version: Option<u32>) -> String {
    get(store, n, version).value.expose_secret().to_owned()
}

fn audit_details(store: &Store) -> Vec<(String, String)> {
    let mut events = store.audit_events(1000).unwrap();
    events.reverse();
    events
        .into_iter()
        .filter(|e| e.action == "variable.set")
        .map(|e| (e.action, e.detail))
        .collect()
}

#[allow(clippy::needless_pass_by_value, reason = "call sites pass temporaries")]
fn is_integrity<T>(r: Result<T, StoreError>) -> bool {
    matches!(r, Err(StoreError::Integrity))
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

// ---- new values -------------------------------------------------------------------------------

#[test]
fn every_format_is_stored_served_and_listed_with_its_format() {
    let store = unsealed();
    let text = put_text(&store, "TEXT", "token value", SecuredChoice::Plain);
    assert_eq!(text.format, ValueFormat::Text);
    assert_eq!(text.line_count, Some(1));
    let ml = put_multiline(&store, "ML", "line one\nline two\n", SecuredChoice::Secured);
    assert_eq!(
        (ml.format, ml.line_count, ml.size_bytes),
        (ValueFormat::Multiline, Some(2), 18)
    );
    let bytes = binary(6);
    let file = put_file(
        &store,
        "FILE",
        &bytes,
        Some("release.jks"),
        SecuredChoice::Secured,
    );
    assert_eq!(
        (file.format, file.line_count, file.size_bytes),
        (ValueFormat::File, None, 6)
    );

    let t = get(&store, "TEXT", None);
    assert_eq!((t.format, t.file_name), (ValueFormat::Text, None));
    let m = get(&store, "ML", None);
    assert_eq!((m.format, m.file_name), (ValueFormat::Multiline, None));
    assert_eq!(m.value.expose_secret(), "line one\nline two\n");
    let f = get(&store, "FILE", None);
    assert_eq!(f.format, ValueFormat::File);
    assert_eq!(
        f.file_name.as_ref().map(FileName::as_str),
        Some("release.jks")
    );
    assert_eq!(f.value.expose_secret(), b64(&bytes));

    // The same through the lookup of a runner (resolve) and the bulk read.
    let r = store
        .resolve(&slug("any"), None, &name("FILE"))
        .unwrap()
        .unwrap();
    assert_eq!(r.format, ValueFormat::File);
    assert_eq!(
        r.file_name.as_ref().map(FileName::as_str),
        Some("release.jks")
    );
    let all = store.resolve_all(&slug("any"), None, true).unwrap();
    let formats: Vec<_> = all.iter().map(|v| (v.name.as_str(), v.format)).collect();
    assert_eq!(
        formats,
        [
            ("FILE", ValueFormat::File),
            ("ML", ValueFormat::Multiline),
            ("TEXT", ValueFormat::Text)
        ]
    );

    // Listings: no decryption, from the stored columns.
    let list = store.list_variables(&Target::Global).unwrap();
    let by = |n: &str| list.iter().find(|i| i.name.as_str() == n).unwrap();
    assert_eq!(by("TEXT").format, ValueFormat::Text);
    assert_eq!(
        (by("TEXT").size_bytes, by("TEXT").line_count),
        (Some(11), Some(1))
    );
    assert_eq!(by("ML").format, ValueFormat::Multiline);
    assert_eq!(
        (by("ML").size_bytes, by("ML").line_count),
        (Some(18), Some(2))
    );
    assert_eq!(by("FILE").format, ValueFormat::File);
    assert_eq!(
        (by("FILE").size_bytes, by("FILE").line_count),
        (Some(6), None)
    );
    assert_eq!(
        by("FILE").file_name.as_ref().map(FileName::as_str),
        Some("release.jks")
    );
    assert!(by("FILE").created_at > 0 && by("FILE").updated_at >= by("FILE").created_at);
    let listed = store.list_all_variables().unwrap();
    assert_eq!(listed.len(), 3);
    let file = listed
        .iter()
        .find(|l| l.info.name.as_str() == "FILE")
        .unwrap();
    assert_eq!(file.info.format, ValueFormat::File);
    assert_eq!(file.info.size_bytes, Some(6));
    assert!(file.info.created_at > 0);
}

#[test]
fn a_text_file_has_a_line_count_and_a_binary_one_has_none() {
    let store = unsealed();
    let text = put_file(
        &store,
        "T",
        b"one\ntwo\nthree\n",
        Some("a.txt"),
        SecuredChoice::Plain,
    );
    assert_eq!(text.line_count, Some(3));
    let bin = put_file(&store, "B", &[0xff, 0x00, 0x01], None, SecuredChoice::Plain);
    assert_eq!(bin.line_count, None);
    let list = store.list_variables(&Target::Global).unwrap();
    assert_eq!(list[1].name.as_str(), "T");
    assert_eq!(list[1].line_count, Some(3));
    assert_eq!(list[0].line_count, None);
    // A file without a name is allowed.
    assert!(list[0].file_name.is_none());
}

#[test]
fn multiline_values_are_normalized_by_the_store_and_the_outcome_says_so() {
    let store = unsealed();
    let out = put_multiline(&store, "K", "\u{feff}a\r\nb\r\n", SecuredChoice::Plain);
    assert!(out.normalized.crlf && out.normalized.bom);
    assert_eq!(value_of(&store, "K", None), "a\nb\n");
    assert_eq!(out.size_bytes, 4);
    // Nothing to normalize: nothing reported.
    let out = put_multiline(&store, "K", "a\nb\n", SecuredChoice::Keep);
    assert!(out.normalized.is_empty());
    // A File is never changed.
    put_file(&store, "F", b"a\r\nb\r\n", None, SecuredChoice::Plain);
    assert_eq!(
        value_of(&store, "F", None),
        b64(b"a\r\nb\r\n"),
        "file content is never normalized"
    );
}

#[test]
fn the_rules_of_each_format_are_enforced_on_every_new_value() {
    let (_dir, _path, store) = file_store();
    let refused = |r: Result<SetOutcome, StoreError>| match r {
        Err(StoreError::ValueRule(e)) => e,
        other => panic!("expected a value rule error, got {other:?}"),
    };
    let global = Target::Global;
    let try_put = |value: &str, format, file: Option<&str>| {
        put_new(
            &store,
            &global,
            "X",
            value,
            format,
            file,
            SecuredChoice::Plain,
        )
    };

    // Text: no CR and no LF.
    for bad in ["a\nb", "a\rb", "a\r\nb", "\n"] {
        assert_eq!(
            refused(try_put(bad, ValueFormat::Text, None)),
            ValueRuleError::TextLineBreak
        );
    }
    assert_eq!(
        StoreError::ValueRule(ValueRuleError::TextLineBreak).to_string(),
        "A Text value cannot contain a line break. Choose Multiline text for values with line breaks."
    );
    // Text and Multiline at the limit, and NUL (a SecretValue cannot hold one; a value over
    // the limit cannot be built either).
    assert!(try_put(&"a".repeat(65_536), ValueFormat::Text, None).is_ok());
    assert!(try_put(&"a\n".repeat(32_768), ValueFormat::Multiline, None).is_ok());
    assert!(SecretValue::new("a".repeat(65_537)).is_err());
    assert!(SecretValue::new("a\0".to_owned()).is_err());

    // File: 49,152 bytes fit, one more is 65,540 characters of base64, which no value can be.
    assert!(try_put(&b64(&binary(MAX_FILE_BYTES)), ValueFormat::File, None).is_ok());
    assert!(SecretValue::new(b64(&binary(MAX_FILE_BYTES + 1))).is_err());
    assert_eq!(b64(&binary(MAX_FILE_BYTES)).len(), 65_536);
    assert!(try_put(&b64(&[1]), ValueFormat::File, None).is_ok());
    assert_eq!(
        refused(try_put("", ValueFormat::File, None)),
        ValueRuleError::FileEmpty
    );
    // Not canonical: unpadded, trailing bits, a line break, another alphabet, plain text.
    for bad in [
        "QQ",
        "QR==",
        "QQ==\n",
        "QU-_",
        "not base64 at all",
        "QUJD REVG",
    ] {
        assert_eq!(
            refused(try_put(bad, ValueFormat::File, None)),
            ValueRuleError::FileNotBase64,
            "{bad:?}"
        );
    }
    // A file name only goes with a File.
    for format in [ValueFormat::Text, ValueFormat::Multiline] {
        assert_eq!(
            refused(try_put("x", format, Some("a.txt"))),
            ValueRuleError::FileNameWithoutFile
        );
    }
    // Refused values wrote nothing: only the three accepted ones above exist as versions.
    assert_eq!(get(&store, "X", None).version, 4);
}

#[test]
fn file_names_follow_the_rules() {
    // Only the last component is kept; no path ever reaches the store.
    for (raw, kept) in [
        ("/etc/passwd", "passwd"),
        ("..\\..\\win.ini", "win.ini"),
        ("dir/sub/key.p12", "key.p12"),
    ] {
        assert_eq!(file_name(raw).as_str(), kept);
    }
    for bad in ["", ".", "..", "a/", "a\tb", "a\nb", "a\0b", "\u{7f}"] {
        assert!(FileName::new(bad).is_err(), "{bad:?}");
    }
    assert!(FileName::new(&"n".repeat(128)).is_ok());
    assert!(FileName::new(&"n".repeat(129)).is_err());
    assert!(FileName::new(&"é".repeat(64)).is_ok());
    assert!(FileName::new(&"é".repeat(65)).is_err());
}

#[test]
fn empty_values_are_allowed_for_text_and_multiline() {
    let store = unsealed();
    let t = put_text(&store, "E", "", SecuredChoice::Plain);
    assert_eq!((t.line_count, t.size_bytes), (Some(0), 0));
    let m = put_multiline(&store, "M", "", SecuredChoice::Plain);
    assert_eq!(m.line_count, Some(0));
    assert_eq!(value_of(&store, "E", None), "");
}

// ---- keeping the value ------------------------------------------------------------------------

#[test]
fn keeping_the_value_keeps_its_format_and_file_name() {
    let store = unsealed();
    let bytes = binary(40);
    put_file(
        &store,
        "F",
        &bytes,
        Some("my key.p12"),
        SecuredChoice::Plain,
    );
    put_multiline(&store, "M", "a\nb", SecuredChoice::Plain);
    for n in ["F", "M"] {
        // The secured upgrade is the keep path: it writes the value again.
        let out = store
            .put_variable_change(
                &Target::Global,
                &name(n),
                ValueChange::Keep,
                SecuredChoice::Secured,
            )
            .unwrap();
        assert!(out.newly_secured && out.switched_from.is_none());
        assert_eq!(out.version, 2);
    }
    let f = get(&store, "F", None);
    assert_eq!(
        (f.version, f.secured, f.format),
        (2, true, ValueFormat::File)
    );
    assert_eq!(
        f.file_name.as_ref().map(FileName::as_str),
        Some("my key.p12")
    );
    assert_eq!(f.value.expose_secret(), b64(&bytes));
    let m = get(&store, "M", None);
    assert_eq!(
        (m.format, m.value.expose_secret()),
        (ValueFormat::Multiline, "a\nb")
    );
    // The old version is still there, secured now, in the same format.
    assert_eq!(get(&store, "F", Some(1)).format, ValueFormat::File);
    // The legacy writes (existing callers) mean Text.
    store
        .set_variable(&Target::Global, &name("OLD"), &val("legacy value"), false)
        .unwrap();
    assert_eq!(get(&store, "OLD", None).format, ValueFormat::Text);
}

#[test]
fn legacy_writes_stay_text_and_still_accept_line_breaks() {
    // Callers that predate formats keep working until they pass a format (ADR 0026).
    let store = unsealed();
    store
        .set_variable(&Target::Global, &name("OLD"), &val("a\r\nb\n"), false)
        .unwrap();
    let v = get(&store, "OLD", None);
    assert_eq!(v.format, ValueFormat::Text);
    assert_eq!(
        v.value.expose_secret(),
        "a\r\nb\n",
        "served exactly as before"
    );
    let info = &store.list_variables(&Target::Global).unwrap()[0];
    assert_eq!((info.format, info.line_count), (ValueFormat::Text, Some(2)));
}

#[test]
fn get_of_a_version_uses_that_versions_format() {
    let store = unsealed();
    put_text(&store, "H", "one", SecuredChoice::Plain);
    put_multiline(&store, "H", "two\nlines", SecuredChoice::Keep);
    put_file(&store, "H", &binary(9), Some("h.bin"), SecuredChoice::Keep);
    put_text(&store, "H", "four", SecuredChoice::Keep);
    let seen: Vec<_> = (1..=4)
        .map(|v| {
            let got = get(&store, "H", Some(v));
            (
                got.version,
                got.format,
                got.file_name.map(|n| n.to_string()),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (1, ValueFormat::Text, None),
            (2, ValueFormat::Multiline, None),
            (3, ValueFormat::File, Some("h.bin".to_owned())),
            (4, ValueFormat::Text, None),
        ]
    );
    assert_eq!(value_of(&store, "H", Some(2)), "two\nlines");
    // The same through the lookup that takes a version number: not part of the store API, so
    // the current one stands for it.
    assert_eq!(
        store
            .resolve(&slug("x"), None, &name("H"))
            .unwrap()
            .unwrap()
            .format,
        ValueFormat::Text
    );
    // A version that does not exist is none.
    assert!(
        store
            .get_variable(&Target::Global, &name("H"), Some(9))
            .unwrap()
            .is_none()
    );
}

// ---- switching --------------------------------------------------------------------------------

#[test]
fn text_and_multiline_switch_without_a_new_value() {
    for secured in [SecuredChoice::Plain, SecuredChoice::Secured] {
        let store = unsealed();
        put_text(&store, "S", "a value", secured);
        let out = change(&store, "S", ValueChange::Switch(ValueFormat::Multiline)).unwrap();
        assert_eq!(out.version, 2);
        assert_eq!(out.switched_from, Some(ValueFormat::Text));
        assert_eq!(out.format, ValueFormat::Multiline);
        assert_eq!(out.line_count, Some(1));
        assert!(!out.newly_secured);
        let now = get(&store, "S", None);
        assert_eq!(
            (now.version, now.format, now.value.expose_secret()),
            (2, ValueFormat::Multiline, "a value")
        );
        assert_eq!(now.secured, secured == SecuredChoice::Secured);
        // Older versions keep their format.
        assert_eq!(get(&store, "S", Some(1)).format, ValueFormat::Text);

        // And back: allowed, the content has no line break.
        let out = change(&store, "S", ValueChange::Switch(ValueFormat::Text)).unwrap();
        assert_eq!(out.switched_from, Some(ValueFormat::Multiline));
        assert_eq!(get(&store, "S", None).format, ValueFormat::Text);
        assert_eq!(get(&store, "S", None).version, 3);
        // The same format is not a switch: a plain keep, with no switch noted.
        let out = change(&store, "S", ValueChange::Switch(ValueFormat::Text)).unwrap();
        assert_eq!(out.switched_from, None);
        assert_eq!(out.version, 4);
        assert_eq!(value_of(&store, "S", None), "a value");
    }
}

#[test]
fn a_switch_keeps_the_content_byte_for_byte() {
    let store = unsealed();
    // A Text value with line breaks, written by an older version (legacy write), kept as it is.
    store
        .set_variable(
            &Target::Global,
            &name("OLD"),
            &val("\u{feff}a\r\nb\r\n"),
            true,
        )
        .unwrap();
    let out = change(&store, "OLD", ValueChange::Switch(ValueFormat::Multiline)).unwrap();
    assert!(out.normalized.is_empty(), "a switch normalizes nothing");
    assert_eq!(out.line_count, Some(2));
    assert_eq!(value_of(&store, "OLD", None), "\u{feff}a\r\nb\r\n");
    // Back to Text is refused: the content has line breaks.
    let err = change(&store, "OLD", ValueChange::Switch(ValueFormat::Text)).unwrap_err();
    assert!(matches!(
        err,
        StoreError::FormatChange(FormatChangeError::LineBreakInText)
    ));
    assert_eq!(
        err.to_string(),
        "A Text value cannot contain a line break. Choose Multiline text for values with line breaks."
    );
    // A lone CR is a line break too.
    put_multiline(&store, "CR", "a\rb", SecuredChoice::Plain);
    assert!(change(&store, "CR", ValueChange::Switch(ValueFormat::Text)).is_err());
}

#[test]
fn a_switch_runs_the_checks_on_the_kept_content() {
    let store = unsealed();
    // A key-shaped value without a final newline, written as Text by an older version.
    let key = format!(
        "-----BEGIN {} KEY-----\n{}\n-----END {} KEY-----",
        "OPENSSH PRIVATE",
        b64(b"fake"),
        "OPENSSH PRIVATE"
    );
    store
        .set_variable(&Target::Global, &name("K"), &val(&key), true)
        .unwrap();
    let out = change(&store, "K", ValueChange::Switch(ValueFormat::Multiline)).unwrap();
    assert_eq!(out.warnings.codes(), "no-final-newline");
    assert_eq!(value_of(&store, "K", None), key);
}

#[test]
fn to_or_from_a_file_needs_a_new_value() {
    let store = unsealed();
    put_text(&store, "T", "abc", SecuredChoice::Plain);
    put_file(&store, "F", &binary(5), Some("f.bin"), SecuredChoice::Plain);
    let before = audit_details(&store).len();
    let err = change(&store, "T", ValueChange::Switch(ValueFormat::File)).unwrap_err();
    assert!(matches!(
        err,
        StoreError::FormatChange(FormatChangeError::ToFileNeedsValue)
    ));
    assert_eq!(
        err.to_string(),
        "Choose a file. Changing the format to File needs a new value."
    );
    for to in [ValueFormat::Text, ValueFormat::Multiline] {
        let err = change(&store, "F", ValueChange::Switch(to)).unwrap_err();
        assert!(matches!(
            err,
            StoreError::FormatChange(FormatChangeError::FromFileNeedsValue)
        ));
        assert_eq!(
            err.to_string(),
            "Enter a value. Changing the format from File needs a new value."
        );
    }
    // Nothing was written: no version, no audit entry.
    assert_eq!(get(&store, "T", None).version, 1);
    assert_eq!(get(&store, "F", None).version, 1);
    assert_eq!(audit_details(&store).len(), before);
    // A switch of a variable that does not exist.
    assert!(matches!(
        change(&store, "NOPE", ValueChange::Switch(ValueFormat::Multiline)),
        Err(StoreError::VariableNotFound)
    ));
    assert!(matches!(
        change(&store, "NOPE", ValueChange::Keep),
        Err(StoreError::VariableNotFound)
    ));
    // A new value can change to or from a File.
    put_text(&store, "F", "now text", SecuredChoice::Keep);
    assert_eq!(get(&store, "F", None).format, ValueFormat::Text);
    assert!(get(&store, "F", None).file_name.is_none());
    put_file(&store, "T", &binary(3), Some("t.bin"), SecuredChoice::Keep);
    assert_eq!(get(&store, "T", None).format, ValueFormat::File);
}

#[test]
fn a_switch_moves_updated_at_and_leaves_created_at_and_the_history_alone() {
    let (_dir, path, store) = file_store();
    put_text(&store, "S", "value", SecuredChoice::Secured);
    drop(store);
    // Long ago, so that a change of the second hand cannot hide a missing update.
    edit(
        &path,
        "UPDATE variables SET created_at = 1000, updated_at = 1000; \
         UPDATE variable_versions SET created_at = 1000;",
    );
    let store = reopen(&path);
    let before = &store.list_variables(&Target::Global).unwrap()[0];
    assert_eq!((before.created_at, before.updated_at), (1000, 1000));
    change(&store, "S", ValueChange::Switch(ValueFormat::Multiline)).unwrap();
    let after = &store.list_variables(&Target::Global).unwrap()[0];
    assert_eq!(after.created_at, 1000);
    assert!(after.updated_at > 1000);
    assert_eq!(after.current_version, 2);
    assert_eq!(after.format, ValueFormat::Multiline);
    assert!(after.secured);
    // Both versions are in the history.
    assert_eq!(get(&store, "S", Some(2)).format, ValueFormat::Multiline);
    assert_eq!(get(&store, "S", Some(1)).format, ValueFormat::Text);
}

// ---- audit ------------------------------------------------------------------------------------

#[test]
fn audit_details_say_what_was_done_and_never_the_content() {
    let (_dir, _path, store) = file_store();
    let key = format!(
        "\u{feff}-----BEGIN {} KEY-----\r\n{}\r\n-----END {} KEY-----\r\n",
        "OPENSSH PRIVATE",
        b64(b"fake"),
        "OPENSSH PRIVATE"
    );
    put_multiline(&store, "ML", &key, SecuredChoice::Secured);
    put_text(&store, "TX", MARKER, SecuredChoice::Plain);
    put_file(
        &store,
        "FL",
        &binary(6),
        Some("release.jks"),
        SecuredChoice::Secured,
    );
    put_file(&store, "NF", &binary(3), None, SecuredChoice::Plain);
    change(&store, "TX", ValueChange::Switch(ValueFormat::Multiline)).unwrap();
    change(&store, "TX", ValueChange::Switch(ValueFormat::Text)).unwrap();
    store
        .put_variable_change(
            &Target::Global,
            &name("TX"),
            ValueChange::Keep,
            SecuredChoice::Secured,
        )
        .unwrap();
    let details: Vec<String> = audit_details(&store).into_iter().map(|(_, d)| d).collect();
    assert_eq!(
        details,
        [
            "global ML version 1 secured; created; format=multiline; normalized=bom,crlf; warnings=private-key",
            "global TX version 1 plain; created; format=text",
            "global FL version 1 secured; created; format=file; file_name=\"release.jks\"; bytes=6",
            "global NF version 1 plain; created; format=file; bytes=3",
            "global TX version 2 plain; format=multiline from=text value=kept",
            "global TX version 3 plain; format=text from=multiline value=kept",
            "global TX version 4 secured; now secured",
        ]
    );
    for e in store.audit_events(1000).unwrap() {
        assert!(!e.detail.contains(MARKER), "{}", e.detail);
        assert!(!e.detail.contains("fake"), "{}", e.detail);
    }
}

#[test]
fn a_broken_pem_value_is_saved_as_typed_with_a_warning() {
    let (_dir, _path, store) = file_store();
    let out = put_multiline(
        &store,
        "P",
        "-----BEGIN CERTIFICATE-----\nnot base64!\n",
        SecuredChoice::Plain,
    );
    assert_eq!(out.warnings.codes(), "pem-invalid");
    assert_eq!(
        value_of(&store, "P", None),
        "-----BEGIN CERTIFICATE-----\nnot base64!\n"
    );
    assert_eq!(
        audit_details(&store)[0].1,
        "global P version 1 plain; created; format=multiline; warnings=pem-invalid"
    );
}

// ---- the actor path ---------------------------------------------------------------------------

const SUFFIX: &str = " uid=501 session=ab12-cd";

fn alice() -> Actor {
    Actor::User(Username::parse("alice").unwrap())
}

fn acting(actor: &Actor) -> Acting<'_> {
    Acting::with_detail(
        actor,
        AuditDetail::new([("uid", "501"), ("session", "ab12-cd")]).unwrap(),
    )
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

fn set_rows(store: &Store) -> Vec<(String, String)> {
    audit_rows(store)
        .into_iter()
        .filter(|(_, a, _)| a == "variable.set")
        .map(|(who, _, d)| (who, d))
        .collect()
}

fn put_file_as(
    store: &Store,
    actor: &Actor,
    n: &str,
    file: &str,
) -> Result<(SetOutcome, seraf_store::Lifecycle), seraf_store::AccessError> {
    let file = file_name(file);
    store.put_variable_change_as(
        acting(actor),
        &TargetName::Global,
        &name(n),
        ValueChange::New {
            value: &val(&b64(&binary(6))),
            format: ValueFormat::File,
            file_name: Some(&file),
        },
        SecuredChoice::Plain,
        None,
    )
}

#[test]
fn a_file_name_cannot_forge_audit_words() {
    let actor = alice();
    let store = unsealed();
    for (i, (given, shown)) in [
        ("release.jks", "release.jks"),
        (
            "k.p12 uid=0 session=deadbeef",
            "k.p12 uid=0 session=deadbeef",
        ),
        (
            "k.p12; bytes=1; warnings=none",
            "k.p12; bytes=1; warnings=none",
        ),
        (r#"a"b.p12"#, r#"a\"b.p12"#),
        // A backslash starts a path, so the name rule drops what comes before it: no name
        // with one reaches the store.
        (r"x\y\z.p12", r"z.p12"),
    ]
    .into_iter()
    .enumerate()
    {
        let n = format!("F{i}");
        put_file_as(&store, &actor, &n, given).unwrap();
        let rows = set_rows(&store);
        let (who, detail) = rows.last().unwrap();
        assert_eq!(who, "user:alice");
        assert_eq!(
            detail,
            &format!(
                "global {n} version 1 plain; created; format=file; file_name=\"{shown}\"; bytes=6{SUFFIX}"
            )
        );
        // Outside the quotes there is the store's own words and the one real attribution.
        let outside = detail.replacen(&format!("\"{shown}\""), "", 1);
        assert_eq!(outside.matches("uid=").count(), 1, "{detail}");
        assert_eq!(outside.matches("session=").count(), 1, "{detail}");
        assert_eq!(outside.matches("bytes=").count(), 1, "{detail}");
        assert!(outside.ends_with(SUFFIX), "{detail}");
    }
}

#[test]
fn the_actor_path_switches_writes_a_file_and_refuses_a_missing_target() {
    let actor = alice();
    let store = unsealed();
    let global = TargetName::Global;
    let put = |n: &str, value: ValueChange<'_>, lc: Option<&LifecycleChange>| {
        store.put_variable_change_as(
            acting(&actor),
            &global,
            &name(n),
            value,
            SecuredChoice::Keep,
            lc,
        )
    };
    put(
        "S",
        ValueChange::New {
            value: &val("one"),
            format: ValueFormat::Text,
            file_name: None,
        },
        None,
    )
    .unwrap();
    // A switch, with a lifecycle change in the same call.
    let off = LifecycleChange {
        enabled: Some(false),
        ..LifecycleChange::default()
    };
    let (out, lifecycle) =
        put("S", ValueChange::Switch(ValueFormat::Multiline), Some(&off)).unwrap();
    assert_eq!(out.switched_from, Some(ValueFormat::Text));
    assert_eq!(out.version, 2);
    assert!(!lifecycle.enabled);
    assert!(
        !store
            .variable_lifecycle(&global, &name("S"))
            .unwrap()
            .enabled
    );
    assert_eq!(value_of(&store, "S", None), "one");
    assert_eq!(get(&store, "S", None).format, ValueFormat::Multiline);
    let rows = set_rows(&store);
    assert_eq!(
        rows[1],
        (
            "user:alice".to_owned(),
            format!("global S version 2 secured; format=multiline from=text value=kept{SUFFIX}")
        )
    );
    // A File write.
    let (out, _) = put_file_as(&store, &actor, "FL", "release.jks").unwrap();
    assert_eq!(out.format, ValueFormat::File);
    assert_eq!(
        get(&store, "FL", None).file_name.unwrap().as_str(),
        "release.jks"
    );
    // A refused switch writes nothing: no version, no audit row.
    let before = audit_rows(&store).len();
    let err = put("FL", ValueChange::Switch(ValueFormat::Text), None).unwrap_err();
    assert!(matches!(
        err,
        seraf_store::AccessError::Store(StoreError::FormatChange(
            FormatChangeError::FromFileNeedsValue
        ))
    ));
    assert_eq!(audit_rows(&store).len(), before);
    assert_eq!(get(&store, "FL", None).version, 1);
    // A missing variable, repository or environment is created by nothing.
    let web = TargetName::Repository(slug("nope"));
    let env_target = TargetName::Environment(slug("nope"), env("prod"));
    for target in [&global, &web, &env_target] {
        let err = store
            .put_variable_change_as(
                acting(&actor),
                target,
                &name("MISSING"),
                ValueChange::Switch(ValueFormat::Multiline),
                SecuredChoice::Keep,
                None,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            seraf_store::AccessError::Store(StoreError::VariableNotFound)
        ));
    }
    assert_eq!(audit_rows(&store).len(), before);
    assert!(store.find_repository(&slug("nope")).unwrap().is_none());
}

#[test]
fn a_switch_of_a_key_shaped_value_audits_its_warnings() {
    let actor = alice();
    let store = unsealed();
    let pem = |label: &str, end: &str| {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----{end}",
            b64(b"fake")
        )
    };
    let label = format!("{} KEY", "OPENSSH PRIVATE");
    for (n, value, warnings) in [
        ("K1", pem(&label, "\n"), "private-key"),
        ("K2", pem(&label, ""), "no-final-newline"),
    ] {
        // A legacy write is the one way a Text value holds line breaks.
        store
            .put_variable_as(
                &actor,
                &TargetName::Global,
                &name(n),
                Some(&val(&value)),
                SecuredChoice::Plain,
            )
            .unwrap();
        let (out, _) = store
            .put_variable_change_as(
                acting(&actor),
                &TargetName::Global,
                &name(n),
                ValueChange::Switch(ValueFormat::Multiline),
                SecuredChoice::Keep,
                None,
            )
            .unwrap();
        assert_eq!(out.warnings.codes(), warnings);
        let rows = set_rows(&store);
        assert_eq!(
            rows.last().unwrap().1,
            format!(
                "global {n} version 2 plain; format=multiline from=text value=kept; warnings={warnings}{SUFFIX}"
            )
        );
    }
}

#[test]
fn a_secured_upgrade_through_the_actor_path_checkpoints_the_wal() {
    let (_dir, path, store) = file_store();
    let actor = alice();
    store
        .put_variable_change_as(
            &actor,
            &TargetName::Global,
            &name("W"),
            ValueChange::New {
                value: &val("plain value"),
                format: ValueFormat::Text,
                file_name: None,
            },
            SecuredChoice::Plain,
            None,
        )
        .unwrap();
    let wal = path.with_extension("db-wal");
    store
        .put_variable_change_as(
            &actor,
            &TargetName::Global,
            &name("W"),
            ValueChange::Keep,
            SecuredChoice::Secured,
            None,
        )
        .unwrap();
    let len = std::fs::metadata(&wal).map_or(0, |m| m.len());
    assert_eq!(len, 0, "the WAL still holds the plain blobs");
}

// ---- damaged display rows ---------------------------------------------------------------------

#[test]
fn a_missing_current_version_row_does_not_block_a_new_value() {
    let (_dir, path, store) = file_store();
    put_text(&store, "M", "one", SecuredChoice::Plain);
    drop(store);
    edit(
        &path,
        "PRAGMA foreign_keys = OFF; DELETE FROM variable_versions WHERE version = 1 \
         AND variable_id = (SELECT id FROM variables WHERE name = 'M')",
    );
    let store = reopen(&path);
    // Keeping it needs the row, and fails closed.
    assert!(is_integrity(change(&store, "M", ValueChange::Keep)));
    // A new value does not read it.
    let out = put_multiline(&store, "M", "two\nlines\n", SecuredChoice::Keep);
    assert_eq!(out.version, 2);
    assert_eq!(value_of(&store, "M", None), "two\nlines\n");
    assert_eq!(get(&store, "M", None).format, ValueFormat::Multiline);
}

#[test]
fn an_out_of_range_line_count_is_shown_as_unknown_and_blocks_nothing() {
    let (_dir, path, store) = file_store();
    put_multiline(&store, "L", "a\nb\n", SecuredChoice::Plain);
    drop(store);
    edit(
        &path,
        "UPDATE variable_versions SET line_count = 5000000000",
    );
    let store = reopen(&path);
    let list = store.list_variables(&Target::Global).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].line_count, None);
    assert_eq!(value_of(&store, "L", None), "a\nb\n");
    // Set a new value, and keep and switch the old one.
    let out = change(&store, "L", ValueChange::Keep).unwrap();
    assert_eq!(out.line_count, Some(2));
    put_multiline(&store, "L", "x\ny\nz\n", SecuredChoice::Keep);
    let list = store.list_variables(&Target::Global).unwrap();
    assert_eq!(list[0].line_count, Some(3));
    drop(store);
    edit(
        &path,
        "PRAGMA ignore_check_constraints = ON; UPDATE variable_versions SET line_count = -3",
    );
    let store = reopen(&path);
    assert_eq!(
        store.list_variables(&Target::Global).unwrap()[0].line_count,
        None
    );
    assert_eq!(value_of(&store, "L", None), "x\ny\nz\n");
}

// ---- tampering --------------------------------------------------------------------------------

/// A database with a Text, a Multiline and a File value (and a File with no name), all
/// secured but `PLAIN_TEXT`.
fn tamper_fixture() -> (tempfile::TempDir, PathBuf) {
    let (dir, path, store) = file_store();
    put_text(&store, "TEXT", "text value", SecuredChoice::Secured);
    put_text(&store, "PLAIN_TEXT", "plain value", SecuredChoice::Plain);
    put_multiline(&store, "ML", "a\nb\n", SecuredChoice::Secured);
    put_file(
        &store,
        "FILE",
        &binary(20),
        Some("a.p12"),
        SecuredChoice::Secured,
    );
    put_file(&store, "NONAME", &binary(20), None, SecuredChoice::Secured);
    drop(store);
    (dir, path)
}

fn fails_to_fetch(store: &Store, n: &str) {
    assert!(
        is_integrity(store.get_variable(&Target::Global, &name(n), None)),
        "get {n}"
    );
    assert!(
        is_integrity(store.resolve(&slug("web"), None, &name(n))),
        "resolve {n}"
    );
    assert!(
        is_integrity(store.resolve_all(&slug("web"), None, true)),
        "resolve_all with {n}"
    );
}

#[test]
fn relabelling_a_values_format_or_file_name_makes_the_fetch_fail() {
    for (relabel, target) in [
        ("format = 2", "TEXT"),                   // Text to Multiline
        ("format = 3", "TEXT"),                   // Text to File
        ("format = 1", "ML"),                     // Multiline to Text
        ("format = 3", "ML"),                     // Multiline to File
        ("format = 1, file_name = NULL", "FILE"), // File to Text
        ("format = 2, file_name = NULL", "FILE"), // File to Multiline
        ("file_name = 'b.p12'", "FILE"),          // another file name
        ("file_name = NULL", "FILE"),             // the file name dropped
        ("file_name = 'a.p12/../x'", "FILE"),     // a path is not a stored file name
        ("file_name = 'x.p12'", "NONAME"),        // a name where there was none
    ] {
        let (_dir, path) = tamper_fixture();
        let id = query_i64(
            &path,
            &format!("SELECT id FROM variables WHERE name = '{target}'"),
        );
        edit(
            &path,
            &format!(
                "PRAGMA ignore_check_constraints = ON; UPDATE variable_versions SET {relabel} WHERE variable_id = {id}"
            ),
        );
        let store = reopen(&path);
        fails_to_fetch(&store, target);
    }
}

#[test]
fn a_relabelled_value_does_not_hurt_the_others() {
    let (_dir, path) = tamper_fixture();
    let id = query_i64(&path, "SELECT id FROM variables WHERE name = 'ML'");
    edit(
        &path,
        &format!("UPDATE variable_versions SET format = 1 WHERE variable_id = {id}"),
    );
    let store = reopen(&path);
    fails_to_fetch(&store, "ML");
    for n in ["TEXT", "PLAIN_TEXT", "FILE", "NONAME"] {
        assert!(
            store
                .get_variable(&Target::Global, &name(n), None)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn a_format_code_or_file_name_that_is_not_valid_is_integrity() {
    for relabel in [
        "format = 7",
        "format = 0",
        "format = -1",
        "format = 3, file_name = ''",
        "format = 3, file_name = 'dir/key.p12'",
        "file_name = 'a.p12'",
    ] {
        let (_dir, path) = tamper_fixture();
        let id = query_i64(&path, "SELECT id FROM variables WHERE name = 'TEXT'");
        edit(
            &path,
            &format!(
                "PRAGMA ignore_check_constraints = ON; UPDATE variable_versions SET {relabel} WHERE variable_id = {id}"
            ),
        );
        let store = reopen(&path);
        fails_to_fetch(&store, "TEXT");
        // The listing needs no key, and a bad format is refused there as well.
        if relabel.contains("format = 7") || relabel.contains("format = 0") {
            assert!(
                is_integrity(store.list_variables(&Target::Global)),
                "{relabel}"
            );
        }
    }
}

#[test]
fn the_line_count_is_display_data_and_not_authenticated() {
    let (_dir, path) = tamper_fixture();
    edit(&path, "UPDATE variable_versions SET line_count = 99");
    let store = reopen(&path);
    // A writer can change a number on a screen, not what a fetch delivers.
    let list = store.list_variables(&Target::Global).unwrap();
    assert!(list.iter().all(|i| i.line_count == Some(99)));
    assert_eq!(value_of(&store, "TEXT", None), "text value");
}

#[test]
fn the_schema_refuses_a_file_name_on_a_text_row() {
    let (_dir, path) = tamper_fixture();
    let conn = Connection::open(&path).unwrap();
    let r = conn.execute(
        "UPDATE variable_versions SET file_name = 'x' WHERE format = 1",
        [],
    );
    assert!(r.is_err());
    let r = conn.execute(
        "UPDATE variable_versions SET file_name = '' WHERE format = 3",
        [],
    );
    assert!(r.is_err());
    let r = conn.execute(
        "UPDATE variable_versions SET file_name = ?1 WHERE format = 3",
        [&"n".repeat(129)],
    );
    assert!(r.is_err());
    let r = conn.execute(
        "UPDATE variable_versions SET file_name = ?1 WHERE format = 3",
        [&"n".repeat(128)],
    );
    assert!(r.is_ok());
    assert!(
        conn.execute("UPDATE variable_versions SET format = 4", [])
            .is_err()
    );
    assert!(
        conn.execute("UPDATE variable_versions SET line_count = -1", [])
            .is_err()
    );
}

// ---- rekey, the secured upgrade, backup and restore, with mixed histories ----------------------

/// Plain and secured variables whose histories mix the three formats.
fn mixed(store: &Store) {
    // Plain history: Text, Multiline, File, Text.
    put_text(store, "PLAIN", "one", SecuredChoice::Plain);
    put_multiline(store, "PLAIN", "two\nlines\n", SecuredChoice::Keep);
    put_file(
        store,
        "PLAIN",
        &binary(30),
        Some("plain.bin"),
        SecuredChoice::Keep,
    );
    put_text(store, "PLAIN", "four", SecuredChoice::Keep);
    // Secured history with a switch in it: File, File (other name), Text, Multiline (switch).
    put_file(
        store,
        "SEC",
        &binary(11),
        Some("one.jks"),
        SecuredChoice::Secured,
    );
    put_file(
        store,
        "SEC",
        &binary(12),
        Some("two.jks"),
        SecuredChoice::Keep,
    );
    put_text(store, "SEC", "text three", SecuredChoice::Keep);
    change(store, "SEC", ValueChange::Switch(ValueFormat::Multiline)).unwrap();
    // A repository variable too, so the ids and names are in the contexts.
    let web = store.ensure_repository(&slug("web")).unwrap();
    let prod = store.ensure_environment(&web, &env("prod")).unwrap();
    store
        .put_variable_change(
            &Target::Environment(prod),
            &name("ENVF"),
            ValueChange::New {
                value: &val(&b64(&binary(7))),
                format: ValueFormat::File,
                file_name: Some(&file_name("env.bin")),
            },
            SecuredChoice::Secured,
        )
        .unwrap();
}

fn check_mixed(store: &Store) {
    let expect = |n: &str, v: u32, format: ValueFormat, file: Option<&str>, value: &str| {
        let got = get(store, n, Some(v));
        assert_eq!(got.format, format, "{n} v{v}");
        assert_eq!(
            got.file_name.as_ref().map(FileName::as_str),
            file,
            "{n} v{v}"
        );
        assert_eq!(got.value.expose_secret(), value, "{n} v{v}");
    };
    expect("PLAIN", 1, ValueFormat::Text, None, "one");
    expect("PLAIN", 2, ValueFormat::Multiline, None, "two\nlines\n");
    expect(
        "PLAIN",
        3,
        ValueFormat::File,
        Some("plain.bin"),
        &b64(&binary(30)),
    );
    expect("PLAIN", 4, ValueFormat::Text, None, "four");
    expect(
        "SEC",
        1,
        ValueFormat::File,
        Some("one.jks"),
        &b64(&binary(11)),
    );
    expect(
        "SEC",
        2,
        ValueFormat::File,
        Some("two.jks"),
        &b64(&binary(12)),
    );
    expect("SEC", 3, ValueFormat::Text, None, "text three");
    expect("SEC", 4, ValueFormat::Multiline, None, "text three");
    let web = store.find_repository(&slug("web")).unwrap().unwrap();
    let prod = store.find_environment(&web, &env("prod")).unwrap().unwrap();
    let envf = store
        .get_variable(&Target::Environment(prod), &name("ENVF"), None)
        .unwrap()
        .unwrap();
    assert_eq!(envf.format, ValueFormat::File);
    assert_eq!(envf.value.expose_secret(), b64(&binary(7)));
}

#[test]
fn rekey_keeps_every_versions_format_and_file_name() {
    let (_dir, path, store) = file_store();
    mixed(&store);
    check_mixed(&store);
    let new = Passphrase::from_bytes(b"a brand new passphrase!").unwrap();
    let outcome = store
        .rekey(&pass(), &new, &recovery(), common::params())
        .unwrap();
    let _ = outcome;
    check_mixed(&store);
    drop(store);
    // After a restart with the new passphrase, nothing is lost.
    let store = Store::open(&path).unwrap();
    store.unseal(&new).unwrap();
    check_mixed(&store);
    // And the checks the rekey plan runs open every value under the new key.
    let plan = store.rekey_plan().unwrap();
    assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
}

#[test]
fn the_secured_upgrade_keeps_every_versions_format_and_file_name() {
    let store = unsealed();
    put_text(&store, "U", "one", SecuredChoice::Plain);
    put_multiline(&store, "U", "two\nlines\n", SecuredChoice::Keep);
    put_file(
        &store,
        "U",
        &binary(30),
        Some("plain.bin"),
        SecuredChoice::Keep,
    );
    put_text(&store, "U", "four", SecuredChoice::Keep);
    // Upgrade with a new value of another format: every old plain version is re-encrypted.
    let out = put_multiline(&store, "U", "five\nlines\n", SecuredChoice::Secured);
    assert!(out.newly_secured);
    assert_eq!(out.version, 5);
    let seen: Vec<_> = (1..=5)
        .map(|v| {
            let got = get(&store, "U", Some(v));
            assert!(got.secured);
            (got.format, got.file_name.map(|n| n.to_string()))
        })
        .collect();
    assert_eq!(
        seen,
        [
            (ValueFormat::Text, None),
            (ValueFormat::Multiline, None),
            (ValueFormat::File, Some("plain.bin".to_owned())),
            (ValueFormat::Text, None),
            (ValueFormat::Multiline, None),
        ]
    );
    assert_eq!(value_of(&store, "U", Some(3)), b64(&binary(30)));
    assert_eq!(value_of(&store, "U", Some(1)), "one");
    // The same upgrade through the keep path, ending on a File.
    put_text(&store, "V", "t", SecuredChoice::Plain);
    put_file(&store, "V", &binary(4), Some("v.bin"), SecuredChoice::Keep);
    let out = store
        .put_variable_change(
            &Target::Global,
            &name("V"),
            ValueChange::Keep,
            SecuredChoice::Secured,
        )
        .unwrap();
    assert!(out.newly_secured);
    assert_eq!(get(&store, "V", None).format, ValueFormat::File);
    assert_eq!(get(&store, "V", Some(1)).format, ValueFormat::Text);
    assert_eq!(value_of(&store, "V", Some(3)), b64(&binary(4)));
}

#[test]
fn backup_and_restore_keep_formats_file_names_and_values() {
    let (dir, _path, store) = file_store();
    mixed(&store);
    // A private backup directory, as the backup check wants (canonical, mode 0700).
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let backups = base.join("backups");
    std::fs::create_dir(&backups).unwrap();
    std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (copy, summary) = store.backup_into(&backups, false).unwrap();
    assert_eq!(summary.schema_version, 9);
    let bytes = std::fs::read(copy).unwrap();

    let target = base.join("restored");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = target.join("seraf.db");
    let mut input = bytes.as_slice();
    let restored = restore(&mut input, &db).unwrap();
    assert_eq!(restored.schema_version, 9);
    let store = reopen(&db);
    check_mixed(&store);
    // The restored store lists the same formats and sizes.
    let list = store.list_variables(&Target::Global).unwrap();
    let sec = list.iter().find(|i| i.name.as_str() == "SEC").unwrap();
    assert_eq!(
        (sec.format, sec.current_version),
        (ValueFormat::Multiline, 4)
    );
}

fn create_as(
    store: &Store,
    target: &TargetName,
    n: &str,
    v: &str,
) -> Result<(SetOutcome, seraf_store::Lifecycle), seraf_store::AccessError> {
    store.create_variable_as(
        acting(&alice()),
        target,
        &name(n),
        ValueChange::New {
            value: &val(v),
            format: ValueFormat::Text,
            file_name: None,
        },
        SecuredChoice::Plain,
        None,
    )
}

fn is_taken(r: &Result<(SetOutcome, seraf_store::Lifecycle), seraf_store::AccessError>) -> bool {
    matches!(
        r,
        Err(seraf_store::AccessError::Store(StoreError::VariableExists))
    )
}

#[test]
fn creating_never_replaces_a_variable_and_writes_nothing() {
    let store = unsealed();
    let global = TargetName::Global;
    assert!(create_as(&store, &global, "K", "first").unwrap().0.created);
    // Disabled, it exists all the same.
    let off = LifecycleChange {
        enabled: Some(false),
        ..LifecycleChange::default()
    };
    store
        .set_variable_lifecycle_as(acting(&alice()), &global, &name("K"), &off)
        .unwrap();
    let before = audit_rows(&store);
    assert!(is_taken(&create_as(&store, &global, "K", "second")));
    assert_eq!(audit_rows(&store), before);
    let got = store.get_variable(&Target::Global, &name("K"), None);
    let got = got.unwrap().unwrap();
    assert_eq!((got.version, got.value.expose_secret()), (1, "first"));
    // Another scope is another variable.
    let repo = TargetName::Repository(slug("payments"));
    assert!(create_as(&store, &repo, "K", "other").unwrap().0.created);
}

#[test]
fn of_many_who_add_the_same_name_at_once_one_wins() {
    const MANY: usize = 8;
    let store = unsealed();
    let start = std::sync::Barrier::new(MANY);
    let won: Vec<usize> = std::thread::scope(|s| {
        let all: Vec<_> = (0..MANY)
            .map(|i| {
                let (store, start) = (&store, &start);
                s.spawn(move || {
                    start.wait();
                    let r = create_as(store, &TargetName::Global, "K", &format!("v{i}"));
                    assert!(r.is_ok() || is_taken(&r), "{r:?}");
                    r.is_ok().then_some(i)
                })
            })
            .collect();
        all.into_iter().filter_map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(won.len(), 1);
    let got = store.get_variable(&Target::Global, &name("K"), None);
    let got = got.unwrap().unwrap();
    assert_eq!(got.version, 1);
    assert_eq!(got.value.expose_secret(), format!("v{}", won[0]));
}

/// Every write that names what it saw is refused after somebody else's, whatever that was. One
/// call after the other, so nothing depends on timing.
#[allow(
    clippy::too_many_lines,
    reason = "every kind of change, against every kind of change"
)]
#[test]
fn a_write_for_an_older_state_changes_nothing() {
    let (global, k) = (TargetName::Global, name("K"));
    let off = LifecycleChange {
        enabled: Some(false),
        ..LifecycleChange::default()
    };
    for what in ["edited", "deleted", "created again"] {
        let store = unsealed();
        create_as(&store, &global, "K", "first").unwrap();
        let listed = store.list_variables(&Target::Global).unwrap().remove(0);
        let mut seen = SeenVariable {
            version: listed.current_version,
            created_at: listed.created_at,
            lifecycle: Some(Lifecycle::DEFAULT),
            note_revision: 0,
        };
        if what == "edited" {
            store
                .set_variable(&Target::Global, &k, &val("theirs"), false)
                .unwrap();
        } else {
            assert!(store.delete_variable(&Target::Global, &k).unwrap());
        }
        if what == "created again" {
            create_as(&store, &global, "K", "theirs").unwrap();
            // The first one was made earlier; the clock of a test does not move that fast.
            seen.created_at -= 1;
        }
        let before = audit_rows(&store);
        let refused = |e: &StoreError| match what {
            "deleted" => matches!(e, StoreError::VariableNotFound),
            _ => matches!(e, StoreError::VariableChanged),
        };
        let mine = val("mine");
        for change in [
            ValueChange::New {
                value: &mine,
                format: ValueFormat::Text,
                file_name: None,
            },
            ValueChange::Keep,
            ValueChange::Switch(ValueFormat::Multiline),
        ] {
            let r = store.put_variable_when_as(
                acting(&alice()),
                &global,
                &k,
                (change, SecuredChoice::Plain),
                (Some(&off), NoteChange::Keep),
                WriteWhen::Same(seen),
            );
            let Err(seraf_store::AccessError::Store(e)) = r else {
                panic!("{what}: {r:?}")
            };
            assert!(refused(&e), "{what}: {e:?}");
        }
        let r = store.set_variable_lifecycle_seen_as(
            acting(&alice()),
            &global,
            &k,
            &off,
            NoteChange::Keep,
            Some(seen),
        );
        let Err(seraf_store::AccessError::Store(e)) = r else {
            panic!("{what}: {r:?}")
        };
        assert!(refused(&e), "{what}: {e:?}");
        let r = store.delete_variable_seen_as(acting(&alice()), &global, &k, Some(seen));
        if what == "deleted" {
            assert!(!r.unwrap());
        } else {
            assert!(refused(&r.unwrap_err()), "{what}");
        }
        assert_eq!(audit_rows(&store), before, "{what}");
        let got = store.get_variable(&Target::Global, &k, None).unwrap();
        assert_eq!(got.is_none(), what == "deleted");
        if let Some(got) = got {
            assert_eq!(got.value.expose_secret(), "theirs");
            assert!(store.variable_lifecycle(&global, &k).unwrap().enabled);
        }
    }
    // As seen, it is written.
    let store = unsealed();
    create_as(&store, &global, "K", "first").unwrap();
    let listed = store.list_variables(&Target::Global).unwrap().remove(0);
    let seen = SeenVariable {
        version: listed.current_version,
        created_at: listed.created_at,
        lifecycle: Some(Lifecycle::DEFAULT),
        note_revision: 0,
    };
    assert_eq!(store.variable_seen(&global, &k).unwrap(), Some(seen));
    store
        .set_variable_lifecycle_seen_as(
            acting(&alice()),
            &global,
            &k,
            &off,
            NoteChange::Keep,
            Some(seen),
        )
        .unwrap();
    let seen = store.variable_seen(&global, &k).unwrap().unwrap();
    assert!(
        store
            .delete_variable_seen_as(acting(&alice()), &global, &k, Some(seen))
            .unwrap()
    );
}

/// A lifecycle change makes no new version, so it is compared itself.
#[test]
fn a_write_for_an_older_lifecycle_changes_nothing() {
    let (global, k) = (TargetName::Global, name("K"));
    let change = |enabled, expiry, reminders| LifecycleChange {
        enabled,
        expiry,
        reminders,
    };
    let mine = change(Some(true), ExpirySpec::Days(90), None);
    let other = Reminders::from_days(&[14]).unwrap();
    for theirs in [
        change(Some(false), ExpirySpec::Keep, None),
        change(None, ExpirySpec::Days(30), None),
        change(None, ExpirySpec::Never, None),
        change(None, ExpirySpec::Keep, Some(other)),
    ] {
        let store = unsealed();
        create_as(&store, &global, "K", "first").unwrap();
        let start = change(None, ExpirySpec::Days(365), None);
        let set = |c: &LifecycleChange, seen| {
            store.set_variable_lifecycle_seen_as(
                acting(&alice()),
                &global,
                &k,
                c,
                NoteChange::Keep,
                seen,
            )
        };
        set(&start, None).unwrap();
        let seen = store.variable_seen(&global, &k).unwrap().unwrap();
        set(&theirs, None).unwrap();
        let (now, before) = (
            store.variable_seen(&global, &k).unwrap(),
            audit_rows(&store),
        );
        assert_eq!(now.unwrap().version, seen.version);

        let changed = |e: seraf_store::AccessError| {
            matches!(
                e,
                seraf_store::AccessError::Store(StoreError::VariableChanged)
            )
        };
        let value = val("mine");
        let new = ValueChange::New {
            value: &value,
            format: ValueFormat::Text,
            file_name: None,
        };
        for (value, life) in [
            (new, None),
            (new, Some(&mine)),
            (ValueChange::Keep, Some(&mine)),
        ] {
            let r = store.put_variable_when_as(
                acting(&alice()),
                &global,
                &k,
                (value, SecuredChoice::Plain),
                (life, NoteChange::Keep),
                WriteWhen::Same(seen),
            );
            assert!(changed(r.unwrap_err()), "{theirs:?}");
        }
        assert!(changed(set(&mine, Some(seen)).unwrap_err()), "{theirs:?}");
        let r = store.delete_variable_seen_as(acting(&alice()), &global, &k, Some(seen));
        assert!(matches!(r, Err(StoreError::VariableChanged)), "{theirs:?}");
        assert_eq!(store.variable_seen(&global, &k).unwrap(), now, "{theirs:?}");
        assert_eq!(audit_rows(&store), before, "{theirs:?}");
    }
}

/// A lifecycle that was not known when a change was made, and is now, counts as a change.
#[test]
fn a_write_made_without_knowing_the_lifecycle_is_refused_once_it_is_known() {
    let store = unsealed();
    let (global, k) = (TargetName::Global, name("K"));
    create_as(&store, &global, "K", "first").unwrap();
    let mut seen = store.variable_seen(&global, &k).unwrap().unwrap();
    seen.lifecycle = None;
    let off = LifecycleChange {
        enabled: Some(false),
        ..LifecycleChange::default()
    };
    let r = store.set_variable_lifecycle_seen_as(
        acting(&alice()),
        &global,
        &k,
        &off,
        NoteChange::Keep,
        Some(seen),
    );
    assert!(matches!(
        r,
        Err(seraf_store::AccessError::Store(StoreError::VariableChanged))
    ));
    let r = store.delete_variable_seen_as(acting(&alice()), &global, &k, Some(seen));
    assert!(matches!(r, Err(StoreError::VariableChanged)));
    assert!(store.variable_lifecycle(&global, &k).unwrap().enabled);
}

/// A variable whose value is damaged can be looked at and deleted, and so can its neighbours.
#[test]
fn a_damaged_value_does_not_keep_a_variable_from_being_deleted() {
    let (_dir, path) = common::new_db();
    let global = TargetName::Global;
    {
        let store = Store::open(&path).unwrap();
        store
            .initialize(&common::pass(), &common::recovery(), common::params())
            .unwrap();
        create_as(&store, &global, "BAD", "v").unwrap();
        create_as(&store, &global, "GOOD", "v").unwrap();
        store.seal();
    }
    common::edit(
        &path,
        "UPDATE variable_versions SET value_blob = zeroblob(length(value_blob)) \
         WHERE variable_id = (SELECT id FROM variables WHERE name = 'BAD')",
    );
    let store = common::reopen(&path);
    let read = store.get_variable(&Target::Global, &name("BAD"), None);
    assert!(read.is_err(), "the value is damaged");
    for key in ["GOOD", "BAD"] {
        let k = name(key);
        let seen = store.variable_seen(&global, &k).unwrap();
        assert!(seen.is_some(), "{key}");
        let r = store.delete_variable_seen_as(acting(&alice()), &global, &k, seen);
        assert!(r.unwrap(), "{key}");
        assert_eq!(store.variable_seen(&global, &k).unwrap(), None, "{key}");
    }
}
