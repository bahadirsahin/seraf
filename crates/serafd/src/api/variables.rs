//! `VariableService`: read access to variables (ADR 0019).
//!
//! The layer has authenticated the caller. Here the request is validated, the store
//! decides (rules first, then lookups) and the answer is built. A context outside the
//! caller's rules gets one answer whatever exists; "not found" is only said inside an
//! allowed context.

use std::convert::Infallible;
use std::marker::PhantomData;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use seraf_core::{Context, EnvironmentName, RepositorySlug, Scope, ValueFormat, VariableName};
use seraf_proto::tonic_prost::prost::Message;
use seraf_proto::tonic_prost::prost::bytes::BufMut;
use seraf_proto::tonic_prost::{ProstCodec, ProstDecoder};
use seraf_proto::v1::variable_service_server::{VariableService, VariableServiceServer};
use seraf_proto::v1::{
    GetVariableRequest, GetVariableResponse, ListVariableNamesRequest, ListVariableNamesResponse,
    ListVariablesRequest, ListVariablesResponse, Variable, VariableInfo,
};
use seraf_proto::{MAX_NAMES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_VALUE_BYTES_PER_LIST, v1};
use tonic::body::Body;
use tonic::codec::{Codec, EncodeBuf, Encoder};
use tonic::codegen::{BoxFuture, Service, StdError, http};
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic::{Request, Response, Status};
use zeroize::Zeroizing;

use super::Shared;
use super::errors::ApiError;
use super::identity::principal_of;
use super::listener::PeerInfo;

#[cfg(fuzzing)]
pub mod fuzzing;

const REPOSITORY_RULE: &str =
    "use 1 to 128 characters from a-z, A-Z, 0-9, '.', '_' and '-', starting with a letter or digit";
const ENVIRONMENT_RULE: &str = "use 1 to 64 characters from a-z, A-Z, 0-9, '.', '_' and '-', starting with a letter or digit, or leave it out for no environment";
const NAME_RULE: &str = "use 1 to 128 letters, digits and '_', not starting with a digit";

/// The service.
pub struct Variables {
    shared: Arc<Shared>,
}

impl Variables {
    /// A service over `shared`.
    #[must_use]
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

/// What one variable adds to a `ListVariables` answer at most beyond its name and value:
/// the field tags and length prefixes of the message and of the list, the flags, the scope,
/// the version, the format (a tag and a varint) and the time stamp, plus the tag and length of
/// a file name. Names and this count toward the size limit too, so that an answer of many
/// small variables is refused with the catalogue's error and is not a message that is too
/// large to send. A file name itself counts as part of the value.
const PER_VARIABLE_OVERHEAD: usize = 44;

/// The same for one entry of `ListVariableNames`: also the update time and the optional
/// expiry (ADR 0024), each a tag and a varint of up to ten bytes, and the format (ADR 0026),
/// a tag and a varint.
const PER_INFO_OVERHEAD: usize = 54;

/// The size that a variable counts for in the answer limit of `ListVariables`.
pub(super) fn answer_bytes(name_len: usize, value_len: usize) -> usize {
    name_len
        .saturating_add(value_len)
        .saturating_add(PER_VARIABLE_OVERHEAD)
}

/// The size that a name counts for in the answer limit of `ListVariableNames`.
fn info_bytes(name_len: usize) -> usize {
    name_len.saturating_add(PER_INFO_OVERHEAD)
}

fn bad(field: &'static str, value: &str, rule: &'static str) -> ApiError {
    ApiError::BadRequest {
        field,
        value: value.to_owned(),
        rule,
    }
}

/// Checks the caller's claim of a context. Only syntax is checked here.
fn parse_context(context: Option<v1::Context>) -> Result<Context, ApiError> {
    let context = context.unwrap_or_default();
    let repository = RepositorySlug::new(context.repository.as_str())
        .map_err(|_| bad("repository", &context.repository, REPOSITORY_RULE))?;
    let environment = if context.environment.is_empty() {
        None
    } else {
        Some(
            EnvironmentName::new(context.environment.as_str())
                .map_err(|_| bad("environment", &context.environment, ENVIRONMENT_RULE))?,
        )
    };
    Ok(Context {
        repository,
        environment,
    })
}

/// The context of a call. With a certificate it is the one the caller names (see
/// [`parse_context`]). With a job token an empty repository means "take it from the token", and
/// an empty environment with `environment_from_token` means the same; every field that is named
/// is checked for syntax first, so a malformed one is `bad-request` whatever the token says.
///
/// The result is only what the caller asked for. **It is not compared with the token's context
/// here**: the store does that when it authorizes the read, and refuses, throttles, logs and
/// audits a context that is not the token's (`DenyReason::NotTheTokensContext`), which
/// [`ApiError::from_access`] answers as `context-mismatch`. The flag `environment_from_token`
/// is ignored for a certificate.
fn resolve_context(
    context: Option<v1::Context>,
    principal: &seraf_store::Principal,
) -> Result<Context, ApiError> {
    let Some(own) = principal.token_context() else {
        return parse_context(context);
    };
    let context = context.unwrap_or_default();
    let repository = if context.repository.is_empty() {
        own.repository.clone()
    } else {
        RepositorySlug::new(context.repository.as_str())
            .map_err(|_| bad("repository", &context.repository, REPOSITORY_RULE))?
    };
    let named = if context.environment.is_empty() {
        None
    } else {
        Some(
            EnvironmentName::new(context.environment.as_str())
                .map_err(|_| bad("environment", &context.environment, ENVIRONMENT_RULE))?,
        )
    };
    // An environment that is not named means "none", unless the caller said to take it from the
    // token.
    let environment = match named {
        None if context.environment_from_token => own.environment.clone(),
        other => other,
    };
    Ok(Context {
        repository,
        environment,
    })
}

fn parse_name(name: &str) -> Result<VariableName, ApiError> {
    VariableName::new(name).map_err(|_| bad("name", name, NAME_RULE))
}

fn wire_scope(scope: Scope) -> i32 {
    (match scope {
        Scope::Global => v1::Scope::Global,
        Scope::Repository => v1::Scope::Repository,
        Scope::Environment => v1::Scope::Environment,
    }) as i32
}

fn wire_format(format: ValueFormat) -> i32 {
    (match format {
        ValueFormat::Text => v1::ValueFormat::Text,
        ValueFormat::Multiline => v1::ValueFormat::Multiline,
        ValueFormat::File => v1::ValueFormat::File,
    }) as i32
}

/// What a variable counts for in the answer limit of `ListVariables`: its value (for a File
/// the stored base64) and its file name.
pub(super) fn value_bytes(found: &seraf_store::Variable) -> usize {
    found
        .value
        .len()
        .saturating_add(found.file_name.as_ref().map_or(0, |n| n.as_str().len()))
}

/// Copies a decrypted variable into the answer. The copy zeroizes itself on drop.
///
/// The format and file name are those the store returned for this version, which it read
/// only for a variable it serves (ADR 0026): a withheld or missing name never gets here.
pub(super) fn wire_variable(found: &seraf_store::Variable) -> Variable {
    Variable {
        name: found.name.as_str().to_owned(),
        value: found.value.expose_secret().to_owned(),
        secured: found.secured,
        scope: wire_scope(found.scope),
        version: found.version,
        format: wire_format(found.format),
        file_name: found.file_name.as_ref().map(|n| n.as_str().to_owned()),
    }
}

pub(super) fn peer_addr<T>(request: &Request<T>) -> Result<std::net::SocketAddr, ApiError> {
    request
        .extensions()
        .get::<PeerInfo>()
        .map(|p| p.addr)
        .ok_or_else(|| ApiError::internal("handler", &"a request without connection info"))
}

#[tonic::async_trait]
impl VariableService for Variables {
    async fn get_variable(
        &self,
        request: Request<GetVariableRequest>,
    ) -> Result<Response<GetVariableResponse>, Status> {
        self.get(request).await.map_err(|e| e.to_status())
    }

    // The server answers the two lists from the encoded bytes (see [`VariableServer`]); these
    // two decode those bytes for a caller of the trait.

    async fn list_variables(
        &self,
        request: Request<ListVariablesRequest>,
    ) -> Result<Response<ListVariablesResponse>, Status> {
        let answer = self.list(request).await.map_err(|e| e.to_status())?;
        answer.decoded("ListVariables")
    }

    async fn list_variable_names(
        &self,
        request: Request<ListVariableNamesRequest>,
    ) -> Result<Response<ListVariableNamesResponse>, Status> {
        let answer = self.names(request).await.map_err(|e| e.to_status())?;
        answer.decoded("ListVariableNames")
    }
}

impl Variables {
    async fn get(
        &self,
        request: Request<GetVariableRequest>,
    ) -> Result<Response<GetVariableResponse>, ApiError> {
        let principal = principal_of(&request)?;
        let peer = peer_addr(&request)?;
        let body = request.into_inner();
        let context = resolve_context(body.context, &principal)?;
        let name = parse_name(&body.name)?;
        if body.version == Some(0) {
            return Err(bad("version", "0", "versions start at 1"));
        }
        let version = body.version;
        let (who, shown) = (principal.name().to_string(), context.to_string());
        let store = Arc::clone(&self.shared.store);
        let (p, c, n) = (principal, context.clone(), name.clone());
        let found = self
            .shared
            .blocking(move || store.read_variable(&p, &c, &n, version, peer))
            .await?
            .map_err(|e| ApiError::from_access(&e, "GetVariable", &who, Some(&shown)))?;
        match found {
            Some(found) => Ok(Response::new(GetVariableResponse {
                variable: Some(wire_variable(&found)),
            })),
            None => Err(match version {
                Some(version) => ApiError::VersionNotFound {
                    name: name.as_str().to_owned(),
                    version,
                    context: shown,
                },
                None => ApiError::VariableNotFound {
                    name: name.as_str().to_owned(),
                    context: shown,
                },
            }),
        }
    }

    async fn list(&self, request: Request<ListVariablesRequest>) -> Result<Answer, ApiError> {
        let principal = principal_of(&request)?;
        let peer = peer_addr(&request)?;
        let body = request.into_inner();
        if body.names.len() > MAX_NAMES {
            return Err(ApiError::TooManyNames);
        }
        let context = resolve_context(body.context, &principal)?;
        let names = body
            .names
            .iter()
            .map(|n| parse_name(n))
            .collect::<Result<Vec<_>, _>>()?;
        let (who, shown) = (principal.name().to_string(), context.to_string());
        let store = Arc::clone(&self.shared.store);
        let include_secured = body.include_secured;
        let (flow, answer) = self
            .shared
            .blocking(move || {
                let mut list = ListAnswer::default();
                let flow = store.read_variables_each(
                    &principal,
                    &context,
                    include_secured,
                    &names,
                    peer,
                    |found| list.variable(&found),
                );
                (flow, list.answer)
            })
            .await?;
        // The answer is only used if the store says so: it has then written the audit entry.
        match flow.map_err(|e| ApiError::from_access(&e, "ListVariables", &who, Some(&shown)))? {
            ControlFlow::Continue(()) => Ok(answer),
            ControlFlow::Break(()) => Err(ApiError::TooLarge),
        }
    }

    async fn names(&self, request: Request<ListVariableNamesRequest>) -> Result<Answer, ApiError> {
        let principal = principal_of(&request)?;
        let peer = peer_addr(&request)?;
        let body = request.into_inner();
        let context = resolve_context(body.context, &principal)?;
        let (who, shown) = (principal.name().to_string(), context.to_string());
        let store = Arc::clone(&self.shared.store);
        let (flow, mut answer) = self
            .shared
            .blocking(move || {
                let mut list = ListAnswer::default();
                let flow = store.read_variable_names_each(
                    &principal,
                    &context,
                    peer,
                    |found, expires_at| list.info(&found, expires_at),
                );
                (flow, list.answer)
            })
            .await?;
        match flow
            .map_err(|e| ApiError::from_access(&e, "ListVariableNames", &who, Some(&shown)))?
        {
            ControlFlow::Continue(()) => {
                // The field after the list, so it goes last.
                answer.append(&ListVariableNamesResponse {
                    variables: Vec::new(),
                    reports_expiry: true,
                });
                Ok(answer)
            }
            ControlFlow::Break(()) => Err(ApiError::TooLarge),
        }
    }
}

/// An encoded list answer. It can hold secret values: the memory is wiped when the buffer
/// grows and when it is dropped.
#[derive(Default)]
struct Answer(Zeroizing<Vec<u8>>);

impl Answer {
    /// Appends the encoding of `message`. A message with one entry of a list adds that entry
    /// to the list: the encodings of repeated fields concatenate.
    fn append(&mut self, message: &impl Message) {
        let needed = self.0.len().saturating_add(message.encoded_len());
        if needed > self.0.capacity() {
            // A `Vec` that grows by itself leaves the old allocation behind as it was.
            let capacity = needed.max(self.0.capacity().saturating_mul(2));
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.0);
            self.0 = grown;
        }
        // Cannot fail: a `Vec` takes any length.
        message.encode_raw(&mut *self.0);
    }

    /// The answer as a message, for a caller of the trait.
    fn decoded<M: Message + Default>(self, call: &'static str) -> Result<Response<M>, Status> {
        M::decode(self.0.as_slice())
            .map(Response::new)
            .map_err(|e| ApiError::internal(call, &e).to_status())
    }
}

/// An answer under construction, one entry at a time, with what its entries count for.
#[derive(Default)]
struct ListAnswer {
    answer: Answer,
    total: usize,
}

impl ListAnswer {
    /// Counts an entry of `bytes`: stops once the list is larger than an answer may be.
    fn count(&mut self, bytes: usize) -> ControlFlow<()> {
        self.total = self.total.saturating_add(bytes);
        if self.total > MAX_VALUE_BYTES_PER_LIST {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }

    fn variable(&mut self, found: &seraf_store::Variable) -> ControlFlow<()> {
        self.count(answer_bytes(found.name.as_str().len(), value_bytes(found)))?;
        self.answer.append(&ListVariablesResponse {
            variables: vec![wire_variable(found)],
        });
        ControlFlow::Continue(())
    }

    fn info(
        &mut self,
        found: &seraf_store::VariableInfo,
        expires_at: Option<i64>,
    ) -> ControlFlow<()> {
        self.count(info_bytes(found.name.as_str().len()))?;
        self.answer.append(&ListVariableNamesResponse {
            variables: vec![VariableInfo {
                name: found.name.as_str().to_owned(),
                secured: found.secured,
                scope: wire_scope(found.scope),
                version: found.current_version,
                updated_at: found.updated_at,
                expires_at,
                format: wire_format(found.format),
            }],
            reports_expiry: false,
        });
        ControlFlow::Continue(())
    }
}

/// Puts an [`Answer`] on the wire as it is and reads the request as the generated code does.
struct ListCodec<R>(PhantomData<R>);

impl<R: Message + Default + Send + 'static> Codec for ListCodec<R> {
    type Encode = Answer;
    type Decode = R;
    type Encoder = AnswerEncoder;
    type Decoder = ProstDecoder<R>;

    fn encoder(&mut self) -> Self::Encoder {
        AnswerEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        ProstCodec::<R, R>::default().decoder()
    }
}

struct AnswerEncoder;

impl Encoder for AnswerEncoder {
    type Item = Answer;
    type Error = Status;

    fn encode(&mut self, item: Answer, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
        dst.put_slice(&item.0);
        Ok(())
    }
}

/// The method of one of the two lists, as a function of the service and the request.
#[derive(Clone, Copy)]
struct ListMethod<R> {
    handler: ListHandler<R>,
}

type ListHandler<R> = fn(Arc<Variables>, Request<R>) -> ListFuture;
type ListFuture = BoxFuture<Response<Answer>, Status>;

struct ListCall<R> {
    method: ListMethod<R>,
    service: Arc<Variables>,
}

impl<R> UnaryService<R> for ListCall<R> {
    type Response = Answer;
    type Future = ListFuture;

    fn call(&mut self, request: Request<R>) -> Self::Future {
        (self.method.handler)(Arc::clone(&self.service), request)
    }
}

/// The `VariableService` as the server runs it: the two list calls put their encoded answer on
/// the wire, with the limits of the generated server and, as there, no compression. Every other
/// path goes to the generated server.
#[derive(Clone)]
pub struct VariableServer {
    service: Arc<Variables>,
    generated: VariableServiceServer<Variables>,
}

impl VariableServer {
    /// The server over `shared`.
    #[must_use]
    pub fn new(shared: Arc<Shared>) -> Self {
        let service = Arc::new(Variables::new(shared));
        let generated = VariableServiceServer::from_arc(Arc::clone(&service))
            .max_decoding_message_size(MAX_REQUEST_BYTES)
            .max_encoding_message_size(MAX_RESPONSE_BYTES);
        Self { service, generated }
    }

    fn list_call<R, B>(
        &self,
        request: http::Request<B>,
        method: ListMethod<R>,
    ) -> BoxFuture<http::Response<Body>, Infallible>
    where
        R: Message + Default + Send + 'static,
        B: tonic::codegen::Body + Send + 'static,
        B::Error: Into<StdError> + Send + 'static,
    {
        let service = Arc::clone(&self.service);
        Box::pin(async move {
            let mut grpc = Grpc::new(ListCodec(PhantomData))
                .max_decoding_message_size(MAX_REQUEST_BYTES)
                .max_encoding_message_size(MAX_RESPONSE_BYTES);
            Ok(grpc.unary(ListCall { method, service }, request).await)
        })
    }
}

const LIST_PATH: &str = "/seraf.v1.VariableService/ListVariables";
const NAMES_PATH: &str = "/seraf.v1.VariableService/ListVariableNames";

impl NamedService for VariableServer {
    const NAME: &'static str = <VariableServiceServer<Variables> as NamedService>::NAME;
}

impl<B> Service<http::Request<B>> for VariableServer
where
    B: tonic::codegen::Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        match request.uri().path() {
            LIST_PATH => self.list_call(
                request,
                ListMethod {
                    handler: |service, request| {
                        Box::pin(async move {
                            let answer = service.list(request).await;
                            answer.map(Response::new).map_err(|e| e.to_status())
                        })
                    },
                },
            ),
            NAMES_PATH => self.list_call(
                request,
                ListMethod {
                    handler: |service, request| {
                        Box::pin(async move {
                            let answer = service.names(request).await;
                            answer.map(Response::new).map_err(|e| e.to_status())
                        })
                    },
                },
            ),
            _ => Service::call(&mut self.generated, request),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;
    use seraf_core::{FileName, SecretValue};

    use super::*;

    #[test]
    fn the_overhead_covers_the_encoded_size_of_the_largest_entries() {
        let name = "N".repeat(128);
        let value = "v".repeat(64 * 1024);
        let full = Variable {
            name: name.clone(),
            value: value.clone(),
            secured: true,
            scope: i32::MAX,
            version: u32::MAX,
            format: i32::MAX,
            file_name: Some("f".repeat(128)),
        };
        // Each entry of the list adds its own tag and length.
        let list = ListVariablesResponse {
            variables: vec![full.clone(), full],
        };
        assert!(list.encoded_len() <= 2 * answer_bytes(name.len(), value.len() + 128));
        let info = VariableInfo {
            name: name.clone(),
            secured: true,
            scope: i32::MAX,
            version: u32::MAX,
            updated_at: i64::MAX,
            expires_at: Some(i64::MIN),
            format: i32::MIN,
        };
        let names = ListVariableNamesResponse {
            variables: vec![info.clone(), info],
            reports_expiry: true,
        };
        assert!(names.encoded_len() <= 2 * info_bytes(name.len()));
    }

    #[test]
    fn names_alone_can_pass_the_limit() {
        // 30 000 variables with 128-character names and no value: 4.7 million bytes.
        let total: usize = (0..30_000).map(|_| info_bytes(128)).sum();
        assert!(total > MAX_VALUE_BYTES_PER_LIST);
    }

    fn text(n: usize) -> SecretValue {
        SecretValue::new("v".repeat(n)).unwrap()
    }

    fn scope() -> impl Strategy<Value = Scope> {
        prop_oneof![
            Just(Scope::Global),
            Just(Scope::Repository),
            Just(Scope::Environment)
        ]
    }

    fn format() -> impl Strategy<Value = ValueFormat> {
        prop_oneof![
            Just(ValueFormat::Text),
            Just(ValueFormat::Multiline),
            Just(ValueFormat::File)
        ]
    }

    /// Rows by name, which is the order the store hands them out in.
    fn rows<T: std::fmt::Debug>(
        row: impl Strategy<Value = T>,
    ) -> impl Strategy<Value = BTreeMap<String, T>> {
        prop::collection::btree_map("[A-Za-z_][A-Za-z0-9_]{0,127}", row, 0..40)
    }

    proptest! {
        /// Appending one entry at a time gives the bytes of the message built at once.
        #[test]
        fn the_list_of_values_has_the_bytes_of_the_whole_message(
            list in rows((0..3000usize, any::<bool>(), scope(), any::<u32>(), format(),
                proptest::option::of("[a-z]{1,128}")))
        ) {
            let found: Vec<seraf_store::Variable> = list
                .into_iter()
                .map(|(name, (len, secured, scope, version, format, file))| seraf_store::Variable {
                    name: VariableName::new(name.as_str()).unwrap(),
                    value: text(len),
                    secured,
                    scope,
                    version,
                    format,
                    file_name: file.map(|f| FileName::new(&f).unwrap()),
                })
                .collect();
            let mut list = ListAnswer::default();
            for v in &found {
                prop_assert!(list.variable(v).is_continue());
            }
            let mut whole: Vec<Variable> = found.iter().map(wire_variable).collect();
            whole.sort_by(|a, b| a.name.cmp(&b.name));
            let whole = ListVariablesResponse { variables: whole }.encode_to_vec();
            prop_assert!(*list.answer.0 == whole, "the bytes differ");
        }

        #[test]
        fn the_list_of_names_has_the_bytes_of_the_whole_message(
            list in rows((any::<bool>(), scope(), any::<u32>(), any::<i64>(),
                proptest::option::of(any::<i64>()), format()))
        ) {
            let mut answer = ListAnswer::default();
            let mut whole = Vec::new();
            for (name, (secured, scope, version, updated_at, expires_at, format)) in list {
                let found = seraf_store::VariableInfo {
                    name: VariableName::new(name.as_str()).unwrap(),
                    secured,
                    scope,
                    current_version: version,
                    updated_at,
                    created_at: 0,
                    format,
                    file_name: None,
                    size_bytes: None,
                    line_count: None,
                };
                prop_assert!(answer.info(&found, expires_at).is_continue());
                whole.push(VariableInfo {
                    name,
                    secured,
                    scope: wire_scope(scope),
                    version,
                    updated_at,
                    expires_at,
                    format: wire_format(format),
                });
            }
            answer.answer.append(&ListVariableNamesResponse {
                variables: Vec::new(),
                reports_expiry: true,
            });
            let whole = ListVariableNamesResponse {
                variables: whole,
                reports_expiry: true,
            };
            prop_assert!(*answer.answer.0 == whole.encode_to_vec(), "the bytes differ");
        }
    }

    #[test]
    fn a_list_stops_only_above_the_limit() {
        let mut list = ListAnswer::default();
        assert!(list.count(MAX_VALUE_BYTES_PER_LIST - 1).is_continue());
        assert!(list.count(1).is_continue());
        assert!(list.count(1).is_break());
    }

    /// An answer that is larger than a response may be gets the status that a message of that
    /// size gets from the generated code.
    #[tokio::test]
    async fn the_response_limit_counts_the_encoded_answer() {
        struct Fixed(usize);
        impl UnaryService<ListVariableNamesRequest> for Fixed {
            type Response = Answer;
            type Future = BoxFuture<Response<Answer>, Status>;
            fn call(&mut self, _: Request<ListVariableNamesRequest>) -> Self::Future {
                let answer = Answer(Zeroizing::new(vec![0; self.0]));
                Box::pin(async move { Ok(Response::new(answer)) })
            }
        }
        for (len, fits) in [(MAX_RESPONSE_BYTES, true), (MAX_RESPONSE_BYTES + 1, false)] {
            let request = http::Request::new(Body::new(http_body_util::Full::new(
                seraf_proto::tonic_prost::prost::bytes::Bytes::from_static(&[0; 5]),
            )));
            let response = Grpc::new(ListCodec::<ListVariableNamesRequest>(PhantomData))
                .max_encoding_message_size(MAX_RESPONSE_BYTES)
                .unary(Fixed(len), request)
                .await;
            let body = http_body_util::BodyExt::collect(response.into_body())
                .await
                .unwrap();
            let status = body.trailers().and_then(|t| t.get("grpc-status")).cloned();
            let code = status.map(|s| s.to_str().unwrap().to_owned());
            let expected = if fits {
                tonic::Code::Ok
            } else {
                tonic::Code::OutOfRange
            };
            assert_eq!(code, Some(i32::from(expected).to_string()));
        }
    }
}
