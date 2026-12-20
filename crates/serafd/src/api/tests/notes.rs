//! The note of a variable (ADR 0028) on the runner API: no call carries it, whatever the
//! variable's state, and nothing logs it.

use seraf_core::Note;
use seraf_store::{ExpirySpec, LifecycleChange, SecuredChoice, TargetName, ValueChange};
use tonic_prost::prost::Message;

use super::*;

const NOTED: &str = "NOTE_NAMED";
const NOTED_SECURED: &str = "NOTE_SECURED";
const NOTED_OFF: &str = "NOTE_OFF";
/// A note no runner answer and no log may contain.
const MARKER: &str = "zq-runner-note-marker-3d90-must-never-be-served";

fn put(fx: &Fixture, name: &str, secured: bool) {
    let repo = fx
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let value = SecretValue::new("made-up value".to_owned()).unwrap();
    fx.store
        .put_variable_change(
            &Target::Repository(repo),
            &VariableName::new(name).unwrap(),
            ValueChange::New {
                value: &value,
                format: seraf_core::ValueFormat::Text,
                file_name: None,
            },
            if secured {
                SecuredChoice::Secured
            } else {
                SecuredChoice::Plain
            },
        )
        .unwrap();
    let target = TargetName::Repository(RepositorySlug::new("web").unwrap());
    let note = Note::new(&format!("{MARKER} ask Dana")).unwrap().unwrap();
    fx.store
        .set_variable_note_as(
            &seraf_auth::audit::Actor::Container,
            &target,
            &VariableName::new(name).unwrap(),
            &note,
            None,
        )
        .unwrap();
}

#[tokio::test]
async fn no_runner_call_carries_a_note_and_nothing_logs_it() {
    capture_logs();
    let fx = fixture();
    put(&fx, NOTED, false);
    put(&fx, NOTED_SECURED, true);
    put(&fx, NOTED_OFF, false);
    fx.store
        .set_variable_lifecycle_as(
            &seraf_auth::audit::Actor::Container,
            &TargetName::Repository(RepositorySlug::new("web").unwrap()),
            &VariableName::new(NOTED_OFF).unwrap(),
            &LifecycleChange {
                enabled: Some(false),
                expiry: ExpirySpec::Keep,
                ..LifecycleChange::default()
            },
        )
        .unwrap();
    let client = fx.runner("ci-note", &web_rules());
    let mut variables = fx.variables(fx.channel(Some(&client)).await);

    // Every answer, as the bytes that go on the wire.
    let mut wire: Vec<Vec<u8>> = Vec::new();
    for name in [NOTED, NOTED_SECURED] {
        let got = variables
            .get_variable(GetVariableRequest {
                context: web_context(),
                name: name.into(),
                version: None,
            })
            .await
            .unwrap()
            .into_inner();
        wire.push(got.encode_to_vec());
    }
    let missing = variables
        .get_variable(GetVariableRequest {
            context: web_context(),
            name: NOTED_OFF.into(),
            version: None,
        })
        .await
        .unwrap_err();
    assert!(!missing.message().contains(MARKER));
    wire.push(
        variables
            .list_variables(ListVariablesRequest {
                context: web_context(),
                include_secured: true,
                names: vec![],
            })
            .await
            .unwrap()
            .into_inner()
            .encode_to_vec(),
    );
    wire.push(
        variables
            .list_variable_names(ListVariableNamesRequest {
                context: web_context(),
            })
            .await
            .unwrap()
            .into_inner()
            .encode_to_vec(),
    );
    assert!(
        wire.iter()
            .all(|bytes| !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()))
    );
    assert!(!log_text().contains(MARKER), "a note reached the log");
}
