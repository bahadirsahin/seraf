//! `IdentityService`: the caller's own identity. `GetStatus` reports it; `Renew` and
//! `Unenroll` arrive with a later change and answer "not supported yet" until then.

use std::sync::Arc;

use seraf_core::IdentityKind;
use seraf_proto::v1::identity_service_server::IdentityService;
use seraf_proto::v1::{
    CertificateState, GetStatusRequest, GetStatusResponse, Identity, RenewRequest, RenewResponse,
    UnenrollRequest, UnenrollResponse,
};
use seraf_proto::{API_REVISION, v1};
use seraf_store::{CertificateState as StoredState, Pattern, Principal, Rule};
use tonic::{Request, Response, Status};

use super::Shared;
use super::errors::ApiError;

/// The service.
pub struct Identities {
    shared: Arc<Shared>,
}

impl Identities {
    /// A service over `shared`.
    #[must_use]
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

/// The principal the layer put into the request. A missing one fails closed.
pub(super) fn principal_of<T>(request: &Request<T>) -> Result<Principal, ApiError> {
    request
        .extensions()
        .get::<Principal>()
        .cloned()
        .ok_or_else(|| ApiError::internal("handler", &"a request without a principal"))
}

fn pattern<T: AsRef<str>>(p: &Pattern<T>) -> &str {
    match p {
        Pattern::Any => "*",
        Pattern::Exact(v) => v.as_ref(),
    }
}

/// A rule as text: `global`, `repository myapp`, `environment */staging (protected allowed)`.
pub(super) fn rule_text(rule: &Rule) -> String {
    match rule {
        Rule::Global => "global".to_owned(),
        Rule::Repository(p) => format!("repository {}", pattern(p)),
        Rule::Environment {
            repository,
            environment,
            allow_protected,
        } => {
            let mut text = format!(
                "environment {}/{}",
                pattern(repository),
                pattern(environment)
            );
            if *allow_protected {
                text.push_str(" (protected allowed)");
            }
            text
        }
    }
}

#[tonic::async_trait]
impl IdentityService for Identities {
    async fn get_status(
        &self,
        request: Request<GetStatusRequest>,
    ) -> Result<Response<GetStatusResponse>, Status> {
        let principal = principal_of(&request).map_err(|e| e.to_status())?;
        let store = Arc::clone(&self.shared.store);
        let who = principal.name().to_string();
        let current = principal.clone();
        let status = self
            .shared
            .blocking(move || store.principal_status(&current))
            .await
            .map_err(|e| e.to_status())?
            .map_err(|e| ApiError::from_access(&e, "GetStatus", &who, None).to_status())?;
        let kind = match status.kind {
            IdentityKind::Runner => v1::IdentityKind::Runner,
            IdentityKind::Personal => v1::IdentityKind::Personal,
        };
        let state = match status.certificate_state {
            StoredState::Current => CertificateState::Current,
            StoredState::Previous => CertificateState::Previous,
            StoredState::Replaced | StoredState::Revoked => CertificateState::Unspecified,
        };
        Ok(Response::new(GetStatusResponse {
            identity: Some(Identity {
                id: status.id.to_string(),
                kind: kind as i32,
                name: status.name.to_string(),
                enrolled_at: status.enrolled_at.unwrap_or(0),
                expires_at: status.expires_at,
            }),
            rules: status.rules.iter().map(rule_text).collect(),
            certificate_serial: status.serial.to_vec(),
            certificate_state: state as i32,
            certificate_not_after: status.certificate_not_after,
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            api_revision: API_REVISION,
        }))
    }

    async fn renew(
        &self,
        _request: Request<RenewRequest>,
    ) -> Result<Response<RenewResponse>, Status> {
        Err(ApiError::NotAvailable.to_status())
    }

    async fn unenroll(
        &self,
        _request: Request<UnenrollRequest>,
    ) -> Result<Response<UnenrollResponse>, Status> {
        Err(ApiError::NotAvailable.to_status())
    }
}
