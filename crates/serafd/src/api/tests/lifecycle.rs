//! Variable lifecycle on the runner API (ADR 0024): a disabled, expired or masked variable
//! gets exactly the answer of a missing one, and the expiry is reported only for variables
//! that are served.
//!
//! Lifecycle rows can only be created through the store API here. An expiry must lie in the
//! future when it is set, so the expired variable gets one two seconds ahead and the test
//! waits for it to pass.

use std::time::SystemTime;

use seraf_auth::audit::Actor;
use seraf_proto::v1::ListVariableNamesResponse;
use seraf_store::{ExpirySpec, LifecycleChange, TargetName};
use tonic_prost::prost::Message;

use super::*;

const SERVED_PLAIN: &str = "LCY_SERVED_PLAIN";
const SERVED_EXPIRING: &str = "LCY_SERVED_EXPIRING";
const SERVED_SECRET: &str = "LCY_SERVED_SECRET";
const DISABLED: &str = "LCY_DISABLED_ONE";
const EXPIRED: &str = "LCY_EXPIRED_ONE";
/// Enabled and served at global scope, but masked by a disabled repository definition.
const MASKED: &str = "LCY_MASKED_ONE";
const MISSING: &str = "LCY_MISSING_ONE";
/// Names that exist only to be withheld, as the log and the audit must not mention them.
const WITHHELD: [&str; 3] = [DISABLED, EXPIRED, MASKED];

fn now_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn lifecycle(fx: &Fixture, name: &str, change: &LifecycleChange) {
    fx.store
        .set_variable_lifecycle_as(
            &Actor::Container,
            &TargetName::Repository(RepositorySlug::new("web").unwrap()),
            &VariableName::new(name).unwrap(),
            change,
        )
        .unwrap();
}

fn expiry(spec: ExpirySpec) -> LifecycleChange {
    LifecycleChange {
        expiry: spec,
        ..LifecycleChange::default()
    }
}

fn disabled() -> LifecycleChange {
    LifecycleChange {
        enabled: Some(false),
        ..LifecycleChange::default()
    }
}

/// The repository `web` with served, disabled, expired and masked variables, and a runner
/// that may read it.
fn setup() -> (Fixture, Client) {
    let fx = fixture();
    let repo = fx
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let target = Target::Repository(repo);
    fx.put(&target, SERVED_PLAIN, "plain-value", false);
    fx.put(&target, SERVED_EXPIRING, "expiring-value", false);
    fx.put(&target, SERVED_SECRET, "secret-value", true);
    fx.put(&target, DISABLED, "disabled-value", false);
    fx.put(&target, EXPIRED, "expired-value", false);
    fx.put(&target, MASKED, "repository-value", false);
    fx.put(&Target::Global, MASKED, "global-value", false);

    lifecycle(&fx, SERVED_EXPIRING, &expiry(ExpirySpec::Days(30)));
    lifecycle(&fx, SERVED_SECRET, &expiry(ExpirySpec::Days(90)));
    lifecycle(&fx, DISABLED, &disabled());
    lifecycle(&fx, MASKED, &disabled());
    let at = now_secs() + 2;
    lifecycle(&fx, EXPIRED, &expiry(ExpirySpec::At(at)));
    while now_secs() < at {
        std::thread::sleep(Duration::from_millis(100));
    }
    let client = fx.runner("ci-1", &web_rules());
    (fx, client)
}

/// Everything a caller can see of a refusal, with the requested name replaced so that the
/// answers for different names can be compared byte for byte. Only the `date` header is left
/// out: it is the time of the answer, so it changes every second whatever the name.
fn fingerprint(status: &Status, name: &str) -> (Code, String, Vec<(String, Vec<u8>)>) {
    let mut metadata: Vec<(String, Vec<u8>)> = status
        .metadata()
        .iter()
        .map(|entry| match entry {
            tonic::metadata::KeyAndValueRef::Ascii(k, v) => {
                (k.as_str().to_owned(), v.as_bytes().to_vec())
            }
            tonic::metadata::KeyAndValueRef::Binary(k, v) => {
                (k.as_str().to_owned(), v.as_encoded_bytes().to_vec())
            }
        })
        .collect();
    metadata.retain(|(key, _)| key != "date");
    metadata.sort();
    (
        status.code(),
        status.message().replace(name, "<NAME>"),
        metadata,
    )
}

fn get(name: &str, version: Option<u32>) -> GetVariableRequest {
    GetVariableRequest {
        context: web_context(),
        name: name.into(),
        version,
    }
}

fn names_of(variables: &[seraf_proto::v1::Variable]) -> Vec<&str> {
    variables.iter().map(|v| v.name.as_str()).collect()
}

#[tokio::test]
async fn get_variable_answers_the_same_for_missing_disabled_expired_and_masked_names() {
    let (fx, client) = setup();
    let mut variables = fx.variables(fx.channel(Some(&client)).await);

    for version in [None, Some(1), Some(99)] {
        let reference = variables
            .get_variable(get(MISSING, version))
            .await
            .unwrap_err();
        assert!(reference.code() == Code::NotFound);
        assert!(reason_of(&reference) == Some(Reason::NotFound));
        let reference = fingerprint(&reference, MISSING);
        for name in WITHHELD {
            let status = variables
                .get_variable(get(name, version))
                .await
                .unwrap_err();
            assert!(
                fingerprint(&status, name) == reference,
                "a withheld name answered differently from a missing one"
            );
        }
    }

    // The served ones still work: the contrast is not an error everywhere.
    for name in [SERVED_PLAIN, SERVED_EXPIRING, SERVED_SECRET] {
        assert!(variables.get_variable(get(name, None)).await.is_ok());
    }
}

#[tokio::test]
async fn a_name_answers_the_same_just_before_and_just_after_it_is_disabled() {
    let (fx, client) = setup();
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let repo = fx
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let name = "LCY_LATE_ONE";
    // Raw comparison, with no replacing: the same name before it exists and once withheld.
    let before = variables.get_variable(get(name, None)).await.unwrap_err();
    fx.put(&Target::Repository(repo), name, "late-value", false);
    assert!(variables.get_variable(get(name, None)).await.is_ok());
    lifecycle(&fx, name, &disabled());
    let after = variables.get_variable(get(name, None)).await.unwrap_err();
    assert!(
        fingerprint(&before, "") == fingerprint(&after, ""),
        "disabling a variable changed how it is refused"
    );
}

#[tokio::test]
async fn bulk_get_leaves_withheld_names_out_as_missing_ones_are() {
    let (fx, client) = setup();
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let list = |names: Vec<&str>| ListVariablesRequest {
        context: web_context(),
        include_secured: true,
        names: names.into_iter().map(str::to_owned).collect(),
    };

    // Asked for by name: withheld names and missing ones give the same bytes.
    let missing = variables
        .list_variables(list(vec![MISSING, "LCY_MISSING_TWO", "LCY_MISSING_THREE"]))
        .await
        .unwrap()
        .into_inner();
    let withheld = variables
        .list_variables(list(WITHHELD.to_vec()))
        .await
        .unwrap()
        .into_inner();
    assert!(names_of(&missing.variables) == Vec::<&str>::new());
    assert!(withheld.encode_to_vec() == missing.encode_to_vec());

    // Mixed with a served name, the answer is the served variable alone, byte for byte.
    let with_missing = variables
        .list_variables(list(vec![
            MISSING,
            SERVED_PLAIN,
            "LCY_MISSING_TWO",
            "LCY_X",
        ]))
        .await
        .unwrap()
        .into_inner();
    let with_withheld = variables
        .list_variables(list(vec![DISABLED, SERVED_PLAIN, EXPIRED, MASKED]))
        .await
        .unwrap()
        .into_inner();
    assert!(names_of(&with_withheld.variables) == [SERVED_PLAIN]);
    assert!(with_withheld.encode_to_vec() == with_missing.encode_to_vec());

    // Asked for with no names: exactly the served ones. The masked name is not replaced by
    // its global definition.
    let all = variables
        .list_variables(list(vec![]))
        .await
        .unwrap()
        .into_inner();
    assert!(names_of(&all.variables) == [SERVED_EXPIRING, SERVED_PLAIN, SERVED_SECRET]);
    // Without secured values the secured winner is left out too, and still no fallback.
    let plain = variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: false,
            names: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(names_of(&plain.variables) == [SERVED_EXPIRING, SERVED_PLAIN]);
}

#[tokio::test]
async fn the_names_list_reports_expiry_only_for_served_variables() {
    let (fx, client) = setup();
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let now = now_secs();
    let day = 86_400;
    let listed: ListVariableNamesResponse = variables
        .list_variable_names(ListVariableNamesRequest {
            context: web_context(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(listed.reports_expiry, "this server says it reports expiry");

    let names: Vec<&str> = listed.variables.iter().map(|v| v.name.as_str()).collect();
    assert!(names == [SERVED_EXPIRING, SERVED_PLAIN, SERVED_SECRET]);
    for name in WITHHELD.into_iter().chain([MISSING]) {
        assert!(!names.contains(&name), "a withheld name was listed");
    }
    let by_name = |name: &str| listed.variables.iter().find(|v| v.name == name).unwrap();
    assert!(by_name(SERVED_PLAIN).expires_at.is_none());
    let soon = by_name(SERVED_EXPIRING).expires_at.unwrap();
    assert!(soon > now + 29 * day && soon <= now + 31 * day);
    let later = by_name(SERVED_SECRET).expires_at.unwrap();
    assert!(later > now + 89 * day && later <= now + 91 * day);
    // The masking global variable's own definition is not listed through the mask.
    assert!(
        listed
            .variables
            .iter()
            .all(|v| v.scope == seraf_proto::v1::Scope::Repository as i32)
    );
}

#[tokio::test]
async fn refusing_a_withheld_name_writes_no_log_line_and_no_audit_entry() {
    let (fx, client) = setup();
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    // The first use of a certificate is audited once: let it happen before counting.
    variables
        .list_variable_names(ListVariableNamesRequest {
            context: web_context(),
        })
        .await
        .unwrap();
    let audited = fx.store.audit_events(10_000).unwrap().len();
    for name in WITHHELD {
        for version in [None, Some(1)] {
            variables
                .get_variable(get(name, version))
                .await
                .unwrap_err();
        }
    }
    variables
        .list_variables(ListVariablesRequest {
            context: web_context(),
            include_secured: true,
            names: WITHHELD.iter().map(|n| (*n).to_owned()).collect(),
        })
        .await
        .unwrap();
    variables
        .list_variable_names(ListVariableNamesRequest {
            context: web_context(),
        })
        .await
        .unwrap();

    // The request path says nothing: neither the log (the captured log is shared by the
    // tests, so the names are unique to this module) ...
    let log = log_text();
    for name in WITHHELD {
        assert!(!log.contains(name), "a withheld name reached the log");
    }
    // ... nor the audit trail, before the queue is flushed (setting the lifecycle wrote its
    // own entries earlier, which is why the count is taken after that).
    let events = fx.store.audit_events(10_000).unwrap();
    assert!(
        events.len() == audited && events.iter().all(|e| e.action != "variable.withheld"),
        "a refusal was written during the request"
    );
}

#[tokio::test]
async fn withheld_values_do_not_count_toward_the_answer_limit() {
    let fx = fixture();
    let repo = fx
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let target = Target::Repository(repo);
    fx.put(&target, SERVED_PLAIN, "plain-value", false);
    // 72 values of 60 000 bytes: 4.3 million bytes, over the 4 MiB limit if they were sent.
    let value = "x".repeat(60_000);
    let big: Vec<String> = (0..72).map(|i| format!("LCY_BIG_{i:02}")).collect();
    for name in &big {
        fx.put(&target, name, &value, false);
        lifecycle(&fx, name, &disabled());
    }
    let client = fx.runner("ci-1", &web_rules());
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let mut names: Vec<String> = big.clone();
    names.push(SERVED_PLAIN.to_owned());
    let request = ListVariablesRequest {
        context: web_context(),
        include_secured: true,
        names,
    };

    // Withheld: the answer is the small served variable, not "too large".
    let answered = variables
        .list_variables(request.clone())
        .await
        .unwrap()
        .into_inner();
    assert!(names_of(&answered.variables) == [SERVED_PLAIN]);

    // The same request with the values enabled is too large, so the check above can fail.
    let on = LifecycleChange {
        enabled: Some(true),
        ..LifecycleChange::default()
    };
    for name in &big {
        lifecycle(&fx, name, &on);
    }
    let status = variables.list_variables(request).await.unwrap_err();
    assert!(status.code() == Code::ResourceExhausted);
    assert!(reason_of(&status) == Some(Reason::TooLarge));
}
