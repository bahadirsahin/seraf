//! Value formats on the runner API (ADR 0026): the format and the file name of the served
//! version come with the value, `ListVariableNames` carries the format, and a withheld or
//! missing name is answered as before and says nothing about formats.

use seraf_core::{FileName, ValueFormat};
use seraf_proto::v1::ValueFormat as Wire;
use seraf_store::{ExpirySpec, LifecycleChange, SecuredChoice, TargetName, ValueChange};
use tonic_prost::prost::Message;

use super::*;

const MULTI: &str = "FMT_MULTI";
const FILE_NAMED: &str = "FMT_FILE_NAMED";
const FILE_BARE: &str = "FMT_FILE_BARE";
const FILE_SECRET: &str = "FMT_FILE_SECRET";
const CHANGED: &str = "FMT_CHANGED";
const TEXT: &str = "FMT_TEXT";
const OFF_FILE: &str = "FMT_OFF_FILE";
const MISSING: &str = "FMT_MISSING_ONE";
/// A file name that must never appear in a log or in the answer for a withheld name.
const SECRET_FILE_NAME: &str = "fmt-withheld-name.jks";
/// Base64 of the bytes 0, 1, 2, 3, 255.
const FILE_B64: &str = "AAECA/8=";
const KEY_TEXT: &str = "line one\nline two\n";

fn put(
    fx: &Fixture,
    name: &str,
    value: &str,
    format: ValueFormat,
    file: Option<&str>,
    secured: bool,
) {
    let repo = fx
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let value = SecretValue::new(value.to_owned()).unwrap();
    let file_name = file.map(|f| FileName::new(f).unwrap());
    fx.store
        .put_variable_change(
            &Target::Repository(repo),
            &VariableName::new(name).unwrap(),
            ValueChange::New {
                value: &value,
                format,
                file_name: file_name.as_ref(),
            },
            if secured {
                SecuredChoice::Secured
            } else {
                SecuredChoice::Plain
            },
        )
        .unwrap();
}

fn setup() -> (Fixture, Client) {
    let fx = fixture();
    put(&fx, TEXT, "a text", ValueFormat::Text, None, false);
    put(&fx, MULTI, KEY_TEXT, ValueFormat::Multiline, None, true);
    put(
        &fx,
        FILE_NAMED,
        FILE_B64,
        ValueFormat::File,
        Some("release.jks"),
        false,
    );
    put(&fx, FILE_BARE, FILE_B64, ValueFormat::File, None, false);
    put(
        &fx,
        FILE_SECRET,
        FILE_B64,
        ValueFormat::File,
        Some("k.p12"),
        true,
    );
    // Version 1 is a file, version 2 is text: each version answers as it was written.
    put(
        &fx,
        CHANGED,
        FILE_B64,
        ValueFormat::File,
        Some("old.bin"),
        false,
    );
    put(&fx, CHANGED, "now text", ValueFormat::Text, None, false);
    put(
        &fx,
        OFF_FILE,
        FILE_B64,
        ValueFormat::File,
        Some(SECRET_FILE_NAME),
        false,
    );
    fx.store
        .set_variable_lifecycle_as(
            &seraf_auth::audit::Actor::Container,
            &TargetName::Repository(RepositorySlug::new("web").unwrap()),
            &VariableName::new(OFF_FILE).unwrap(),
            &LifecycleChange {
                enabled: Some(false),
                expiry: ExpirySpec::Keep,
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    let client = fx.runner("ci-fmt", &web_rules());
    (fx, client)
}

fn get(name: &str, version: Option<u32>) -> GetVariableRequest {
    GetVariableRequest {
        context: web_context(),
        name: name.into(),
        version,
    }
}

#[tokio::test]
async fn get_variable_carries_the_format_and_file_name_of_the_served_version() {
    let (fx, client) = setup();
    let variables = fx.variables(fx.channel(Some(&client)).await);
    let fetch = |name: &'static str, version: Option<u32>| {
        let mut variables = variables.clone();
        async move {
            variables
                .get_variable(get(name, version))
                .await
                .unwrap()
                .into_inner()
                .variable
                .unwrap()
        }
    };

    let text = fetch(TEXT, None).await;
    assert!(text.format == Wire::Text as i32 && text.file_name.is_none());
    assert!(text.value == "a text");
    let multi = fetch(MULTI, None).await;
    assert!(multi.format == Wire::Multiline as i32 && multi.file_name.is_none());
    assert!(multi.value == KEY_TEXT && multi.secured);
    // A File carries the stored base64 and its name.
    let named = fetch(FILE_NAMED, None).await;
    assert!(named.format == Wire::File as i32);
    assert!(named.file_name.as_deref() == Some("release.jks"));
    assert!(named.value == FILE_B64);
    let bare = fetch(FILE_BARE, None).await;
    assert!(bare.format == Wire::File as i32 && bare.file_name.is_none());
    let secret = fetch(FILE_SECRET, None).await;
    assert!(secret.format == Wire::File as i32 && secret.secured);
    assert!(secret.file_name.as_deref() == Some("k.p12"));

    // Each version answers as it was written.
    let current = fetch(CHANGED, None).await;
    assert!(current.format == Wire::Text as i32 && current.file_name.is_none());
    assert!(current.version == 2 && current.value == "now text");
    let first = fetch(CHANGED, Some(1)).await;
    assert!(first.format == Wire::File as i32 && first.version == 1);
    assert!(first.file_name.as_deref() == Some("old.bin"));
    assert!(first.value == FILE_B64);
}

#[tokio::test]
async fn list_variables_and_names_carry_formats() {
    let (fx, client) = setup();
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let all = variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: true,
            names: vec![],
        })
        .await
        .unwrap()
        .into_inner()
        .variables;
    let find = |name: &str| all.iter().find(|v| v.name == name).unwrap();
    assert!(find(MULTI).format == Wire::Multiline as i32);
    assert!(find(FILE_NAMED).format == Wire::File as i32);
    assert!(find(FILE_NAMED).file_name.as_deref() == Some("release.jks"));
    assert!(find(TEXT).format == Wire::Text as i32);
    assert!(find(FILE_BARE).file_name.is_none());
    assert!(!all.iter().any(|v| v.name == OFF_FILE));

    let infos = variables
        .list_variable_names(ListVariableNamesRequest {
            context: web_context(),
        })
        .await
        .unwrap()
        .into_inner();
    let format_of = |name: &str| {
        infos
            .variables
            .iter()
            .find(|v| v.name == name)
            .unwrap()
            .format
    };
    assert!(format_of(TEXT) == Wire::Text as i32);
    assert!(format_of(MULTI) == Wire::Multiline as i32);
    assert!(format_of(FILE_SECRET) == Wire::File as i32);
    assert!(format_of(CHANGED) == Wire::Text as i32);
    assert!(!infos.variables.iter().any(|v| v.name == OFF_FILE));
}

#[tokio::test]
async fn a_withheld_file_is_answered_as_a_missing_name_and_leaves_no_trace() {
    let (fx, client) = setup();
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let missing = variables
        .get_variable(get(MISSING, None))
        .await
        .unwrap_err();
    let withheld = variables
        .get_variable(get(OFF_FILE, None))
        .await
        .unwrap_err();
    assert!(withheld.code() == Code::NotFound && missing.code() == Code::NotFound);
    assert!(reason_of(&withheld) == Some(Reason::NotFound));
    assert!(
        withheld.message().replace(OFF_FILE, "<N>") == missing.message().replace(MISSING, "<N>"),
        "a withheld file answered differently from a missing name"
    );
    assert!(!withheld.message().contains(SECRET_FILE_NAME));
    let log = log_text();
    assert!(
        !log.contains(SECRET_FILE_NAME),
        "a file name reached the log"
    );
    assert!(!log.contains(FILE_B64), "file content reached the log");
    assert!(!log.contains(KEY_TEXT.trim()), "a value reached the log");
}

#[test]
fn the_answer_limit_counts_the_stored_base64_and_the_file_name() {
    use crate::api::variables::{answer_bytes, value_bytes, wire_variable};

    // The largest name, value and file name, as the real functions count and encode them.
    let name = "N".repeat(128);
    let base64 = "A".repeat(65_536);
    let found = seraf_store::Variable {
        name: seraf_core::VariableName::new(&name).unwrap(),
        value: SecretValue::new(base64.clone()).unwrap(),
        secured: true,
        scope: seraf_core::Scope::Repository,
        version: u32::MAX,
        format: ValueFormat::File,
        file_name: Some(FileName::new(&"f".repeat(128)).unwrap()),
    };
    assert!(
        value_bytes(&found) == base64.len() + 128,
        "the file name is counted"
    );
    let wire = wire_variable(&found);
    assert!(wire.file_name.as_deref().map(str::len) == Some(128));
    assert!(
        wire.encoded_len() <= answer_bytes(name.len(), value_bytes(&found)),
        "the answer limit counts less than what is sent"
    );
    // A file without a name counts its base64 alone.
    let bare = seraf_store::Variable {
        file_name: None,
        ..found
    };
    assert!(value_bytes(&bare) == base64.len());
}
