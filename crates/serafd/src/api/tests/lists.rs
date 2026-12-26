//! The two list calls as the server runs them: the same refusals, and on the wire the same
//! answers and errors as from the generated server.

use http_body_util::{BodyExt, Full};
use seraf_proto::v1::variable_service_server::VariableServiceServer;
use seraf_proto::v1::{ListVariableNamesResponse, ListVariablesResponse};
use seraf_proto::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_VALUE_BYTES_PER_LIST};
use tonic::body::Body;
use tonic::codegen::http;
use tonic_prost::prost::Message;
use tonic_prost::prost::bytes::Bytes;
use tower::{Layer, Service, ServiceExt};

use super::*;
use crate::api::variables::{VariableServer, Variables as Handlers, answer_bytes};

const LIST: &str = "/seraf.v1.VariableService/ListVariables";
const NAMES: &str = "/seraf.v1.VariableService/ListVariableNames";

/// Everything of a response that reaches the client.
#[derive(Debug, PartialEq)]
struct Wire {
    status: http::StatusCode,
    headers: http::HeaderMap,
    data: Bytes,
    trailers: Option<http::HeaderMap>,
}

impl Wire {
    fn grpc_status(&self) -> &str {
        self.trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .or_else(|| self.headers.get("grpc-status"))
            .map_or("", |v| v.to_str().unwrap())
    }
}

fn frame(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// Sends `body` through the authentication layer into `service`, as `client`.
async fn send<S>(
    shared: &Arc<crate::api::Shared>,
    service: S,
    client: &Client,
    path: &str,
    encoding: Option<&str>,
    body: Vec<u8>,
) -> Wire
where
    S: Service<
            http::Request<Body>,
            Response = http::Response<Body>,
            Error = std::convert::Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let mut service = crate::api::layer::AuthLayer::new(Arc::clone(shared)).layer(service);
    let mut request = http::Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/grpc")
        .header(HEADER_API_REVISION, "1");
    if let Some(encoding) = encoding {
        request = request.header("grpc-encoding", encoding);
    }
    let mut request = request
        .body(Body::new(Full::new(Bytes::from(body))))
        .unwrap();
    request
        .extensions_mut()
        .insert(crate::api::listener::PeerInfo {
            addr: "127.0.0.1:1".parse().unwrap(),
            client_cert: Some(client.chain[0].clone()),
            seat: None,
        });
    let Ok(ready) = service.ready().await;
    let Ok(response) = ready.call(request).await;
    let (parts, body) = response.into_parts();
    let Ok(body) = body.collect().await else {
        panic!("the body failed");
    };
    let trailers = body.trailers().cloned();
    Wire {
        status: parts.status,
        headers: parts.headers,
        data: body.to_bytes(),
        trailers,
    }
}

#[tokio::test]
async fn the_lists_look_on_the_wire_as_from_the_generated_server() {
    let fx = fixture();
    seed(&fx);
    let client = fx.runner("ci-1", &web_rules());
    let shared = Arc::new(crate::api::Shared::new(Arc::clone(&fx.store), None));
    let generated = VariableServiceServer::new(Handlers::new(Arc::clone(&shared)))
        .max_decoding_message_size(MAX_REQUEST_BYTES)
        .max_encoding_message_size(MAX_RESPONSE_BYTES);
    let ours = VariableServer::new(Arc::clone(&shared));

    let list = |context: Option<WireContext>, names: Vec<String>| {
        ListVariablesRequest {
            context,
            include_secured: true,
            names,
        }
        .encode_to_vec()
    };
    let good = list(web_context(), vec![]);
    let mut compressed = frame(&good);
    compressed[0] = 1;
    let mut two = frame(&good);
    two.extend(frame(&good));
    let mut trailing = frame(&good);
    trailing.push(7);
    let mut garbage_inside = good.clone();
    garbage_inside.extend_from_slice(&[0xff; 4]);
    let mut short = frame(&good);
    short.pop();
    let bodies: Vec<(&str, Vec<u8>)> = vec![
        ("good", frame(&good)),
        ("secured names by filter", {
            frame(&list(web_context(), vec!["SECRET_VAR".into()]))
        }),
        (
            "a context",
            frame(&list(wire_context("web", "prod"), vec![])),
        ),
        ("denied", frame(&list(wire_context("hidden", ""), vec![]))),
        (
            "bad repository",
            frame(&list(wire_context("-", ""), vec![])),
        ),
        ("bad name", frame(&list(web_context(), vec!["1".into()]))),
        ("too many names", {
            frame(&list(web_context(), vec!["A".into(); 257]))
        }),
        ("too large", {
            frame(&list(web_context(), vec!["N".repeat(70 * 1024)]))
        }),
        ("too large by its header", vec![0, 0x7f, 0xff, 0xff, 0xff]),
        ("malformed", frame(&[0xff, 0xff, 0xff])),
        ("garbage in the message", frame(&garbage_inside)),
        ("garbage after the message", trailing),
        ("two messages", two),
        ("cut short", short),
        ("no message", Vec::new()),
        ("compressed flag", compressed),
    ];
    let mut served = 0;
    for path in [LIST, NAMES] {
        for (what, body) in &bodies {
            for encoding in [None, Some("gzip")] {
                let expected = send(
                    &shared,
                    generated.clone(),
                    &client,
                    path,
                    encoding,
                    body.clone(),
                )
                .await;
                let got = send(&shared, ours.clone(), &client, path, encoding, body.clone()).await;
                served += usize::from(got.grpc_status() == "0" && !got.data.is_empty());
                assert!(got == expected, "{path}, {what}, {encoding:?}");
            }
        }
    }
    assert!(served >= 4, "no list was served: {served}");
    // Every other path is the generated server's.
    for path in [
        "/seraf.v1.VariableService/GetVariable",
        "/seraf.v1.VariableService/NoSuchMethod",
        "/seraf.v1.VariableService/ListVariables/",
    ] {
        let expected = send(&shared, generated.clone(), &client, path, None, frame(&[])).await;
        let got = send(&shared, ours.clone(), &client, path, None, frame(&[])).await;
        assert!(got == expected, "{path}");
    }
}

#[tokio::test]
async fn both_lists_are_behind_the_certificate_and_revision_checks() {
    let fx = fixture();
    let client = fx.runner("ci-1", &web_rules());
    let mut anonymous = fx.variables(fx.channel(None).await);
    let mut old = VariableServiceClient::with_interceptor(
        fx.channel(Some(&client)).await,
        Revision(Some("0")),
    );
    let values = ListVariablesRequest {
        context: web_context(),
        include_secured: false,
        names: vec![],
    };
    let names = ListVariableNamesRequest {
        context: web_context(),
    };
    for (result, reason) in [
        (
            answer(anonymous.list_variables(values.clone()).await),
            Reason::NoCertificate,
        ),
        (
            answer(anonymous.list_variable_names(names.clone()).await),
            Reason::NoCertificate,
        ),
        (
            answer(old.list_variables(values).await),
            Reason::ClientTooOld,
        ),
        (
            answer(old.list_variable_names(names).await),
            Reason::ClientTooOld,
        ),
    ] {
        assert!(result == Answer::Refused(reason));
    }
}

/// `count` secured values in the repository `web`, the answer of which counts for exactly
/// `total` bytes, and a runner that may read them.
fn counted(total: usize) -> (Fixture, Client) {
    const COUNT: usize = 72;
    const NAME_LEN: usize = 5;
    let fx = fixture();
    let repo = fx
        .store
        .ensure_repository(&RepositorySlug::new("web").unwrap())
        .unwrap();
    let values = total - COUNT * answer_bytes(NAME_LEN, 0);
    for i in 0..COUNT {
        let len = values / COUNT + usize::from(i < values % COUNT);
        fx.put(
            &Target::Repository(repo.clone()),
            &format!("BIG{i:02}"),
            &"x".repeat(len),
            true,
        );
    }
    let client = fx.runner("ci-1", &web_rules());
    (fx, client)
}

fn everything() -> ListVariablesRequest {
    ListVariablesRequest {
        context: web_context(),
        include_secured: true,
        names: vec![],
    }
}

fn reads(store: &Store) -> usize {
    store
        .audit_events(1000)
        .unwrap()
        .iter()
        .filter(|e| e.action == "variable.read")
        .count()
}

#[tokio::test]
async fn a_list_exactly_at_the_limit_is_served_and_audited() {
    let (fx, client) = counted(MAX_VALUE_BYTES_PER_LIST);
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let list: ListVariablesResponse = variables
        .list_variables(everything())
        .await
        .unwrap()
        .into_inner();
    assert!(list.variables.len() == 72);
    assert!(reads(&fx.store) == 1);
    let names: ListVariableNamesResponse = variables
        .list_variable_names(ListVariableNamesRequest {
            context: web_context(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(names.variables.len() == 72 && names.reports_expiry);
}

#[tokio::test]
async fn a_list_over_the_limit_is_refused_and_not_audited_as_read() {
    let (fx, client) = counted(MAX_VALUE_BYTES_PER_LIST + 1);
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    let status = variables.list_variables(everything()).await.unwrap_err();
    assert!(status.code() == Code::ResourceExhausted);
    assert!(reason_of(&status) == Some(Reason::TooLarge));
    assert!(status.message() == ApiError::TooLarge.message());
    assert!(reads(&fx.store) == 0);
}

#[tokio::test]
async fn nothing_is_sent_if_the_audit_entry_cannot_be_written() {
    let fx = fixture();
    seed(&fx);
    let client = fx.runner("ci-1", &web_rules());
    let mut variables = fx.variables(fx.channel(Some(&client)).await);
    fx.store
        .execute_batch_for_tests(
            "CREATE TRIGGER no_read_audit BEFORE INSERT ON audit_log \
             WHEN NEW.action = 'variable.read' BEGIN SELECT RAISE(ABORT, 'no'); END",
        )
        .unwrap();
    let status = variables.list_variables(everything()).await.unwrap_err();
    assert!(status.code() == Code::Internal);
}
