//! `VariableService`: read access to variables (ADR 0019).
//!
//! The layer has authenticated the caller. Here the request is validated, the store
//! decides (rules first, then lookups) and the answer is built. A context outside the
//! caller's rules gets one answer whatever exists; "not found" is only said inside an
//! allowed context.

use std::sync::Arc;

use seraf_core::{Context, EnvironmentName, RepositorySlug, Scope, ValueFormat, VariableName};
use seraf_proto::v1::variable_service_server::VariableService;
use seraf_proto::v1::{
    GetVariableRequest, GetVariableResponse, ListVariableNamesRequest, ListVariableNamesResponse,
    ListVariablesRequest, ListVariablesResponse, Variable, VariableInfo,
};
use seraf_proto::{MAX_NAMES, MAX_VALUE_BYTES_PER_LIST, v1};
use tonic::{Request, Response, Status};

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

    async fn list_variables(
        &self,
        request: Request<ListVariablesRequest>,
    ) -> Result<Response<ListVariablesResponse>, Status> {
        self.list(request).await.map_err(|e| e.to_status())
    }

    async fn list_variable_names(
        &self,
        request: Request<ListVariableNamesRequest>,
    ) -> Result<Response<ListVariableNamesResponse>, Status> {
        self.names(request).await.map_err(|e| e.to_status())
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

    async fn list(
        &self,
        request: Request<ListVariablesRequest>,
    ) -> Result<Response<ListVariablesResponse>, ApiError> {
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
        let found = self
            .shared
            .blocking(move || {
                store.read_variables(&principal, &context, include_secured, &names, peer)
            })
            .await?
            .map_err(|e| ApiError::from_access(&e, "ListVariables", &who, Some(&shown)))?;
        let total: usize = found
            .iter()
            .map(|v| answer_bytes(v.name.as_str().len(), value_bytes(v)))
            .sum();
        if total > MAX_VALUE_BYTES_PER_LIST {
            return Err(ApiError::TooLarge);
        }
        let mut variables: Vec<Variable> = found.iter().map(wire_variable).collect();
        variables.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Response::new(ListVariablesResponse { variables }))
    }

    async fn names(
        &self,
        request: Request<ListVariableNamesRequest>,
    ) -> Result<Response<ListVariableNamesResponse>, ApiError> {
        let principal = principal_of(&request)?;
        let peer = peer_addr(&request)?;
        let body = request.into_inner();
        let context = resolve_context(body.context, &principal)?;
        let (who, shown) = (principal.name().to_string(), context.to_string());
        let store = Arc::clone(&self.shared.store);
        let found = self
            .shared
            .blocking(move || store.read_variable_names_with_expiry(&principal, &context, peer))
            .await?
            .map_err(|e| ApiError::from_access(&e, "ListVariableNames", &who, Some(&shown)))?;
        let total: usize = found
            .iter()
            .map(|(v, _)| info_bytes(v.name.as_str().len()))
            .sum();
        if total > MAX_VALUE_BYTES_PER_LIST {
            return Err(ApiError::TooLarge);
        }
        let mut variables: Vec<VariableInfo> = found
            .iter()
            .map(|(v, expires_at)| VariableInfo {
                name: v.name.as_str().to_owned(),
                secured: v.secured,
                scope: wire_scope(v.scope),
                version: v.current_version,
                updated_at: v.updated_at,
                expires_at: *expires_at,
                format: wire_format(v.format),
            })
            .collect();
        variables.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Response::new(ListVariableNamesResponse {
            variables,
            reports_expiry: true,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic_prost::prost::Message;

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
}
