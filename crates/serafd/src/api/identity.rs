//! `IdentityService`: the caller's own identity. `GetStatus` reports it, `Renew` replaces
//! its certificate and `Unenroll` revokes it (ADR 0018 and 0019).

use std::net::SocketAddr;
use std::sync::Arc;

use seraf_core::IdentityKind;
use seraf_proto::v1::identity_service_server::IdentityService;
use seraf_proto::v1::{
    CertificateState, GetStatusRequest, GetStatusResponse, Identity, RenewRequest, RenewResponse,
    UnenrollRequest, UnenrollResponse,
};
use seraf_proto::{API_REVISION, v1};
use seraf_store::{CertificateState as StoredState, Pattern, Principal, Rule, Store};
use tonic::{Request, Response, Status};
use tracing::{info, warn};

use super::Shared;
use super::errors::ApiError;
use super::listener::PeerInfo;
use super::pki::{self, CaSet};
use super::variables::peer_addr;
use crate::ca;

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

/// The wire form of an identity kind.
pub(super) const fn wire_kind(kind: IdentityKind) -> v1::IdentityKind {
    match kind {
        IdentityKind::Runner => v1::IdentityKind::Runner,
        IdentityKind::Personal => v1::IdentityKind::Personal,
        // Only a caller with a job token has this kind on the wire, never one
        // with a certificate.
        IdentityKind::Job => v1::IdentityKind::Job,
    }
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
        let kind = wire_kind(status.kind);
        // A job token has no certificate: its three fields stay empty.
        let (serial, state, not_after) = status.certificate.map_or_else(
            || (Vec::new(), CertificateState::Unspecified, 0),
            |c| {
                let state = match c.state {
                    StoredState::Current => CertificateState::Current,
                    StoredState::Previous => CertificateState::Previous,
                    StoredState::Replaced | StoredState::Revoked => CertificateState::Unspecified,
                };
                (c.serial.to_vec(), state, c.not_after)
            },
        );
        Ok(Response::new(GetStatusResponse {
            identity: Some(Identity {
                id: status.id.to_string(),
                kind: kind as i32,
                name: status.name.to_string(),
                enrolled_at: status.enrolled_at.unwrap_or(0),
                expires_at: status.expires_at,
            }),
            rules: status.rules.iter().map(rule_text).collect(),
            certificate_serial: serial,
            certificate_state: state as i32,
            certificate_not_after: not_after,
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            api_revision: API_REVISION,
            job_token: principal.token_status().map(|t| v1::JobTokenStatus {
                issuer: t.issuer.to_string(),
                valid_until: t.valid_until,
                repository: t.context.repository.as_str().to_owned(),
                environment: t
                    .context
                    .environment
                    .as_ref()
                    .map_or_else(String::new, |e| e.as_str().to_owned()),
            }),
        }))
    }

    async fn renew(
        &self,
        request: Request<RenewRequest>,
    ) -> Result<Response<RenewResponse>, Status> {
        self.renew_call(request).await.map_err(|e| e.to_status())
    }

    async fn unenroll(
        &self,
        request: Request<UnenrollRequest>,
    ) -> Result<Response<UnenrollResponse>, Status> {
        self.unenroll_call(request).await.map_err(|e| e.to_status())
    }
}

impl Identities {
    async fn renew_call(
        &self,
        request: Request<RenewRequest>,
    ) -> Result<Response<RenewResponse>, ApiError> {
        let principal = principal_of(&request)?;
        let peer = peer_addr(&request)?;
        // The limit comes before anything is checked or signed: a retry loop from the
        // previous certificate would otherwise sign and record a certificate per call.
        let now = std::time::Instant::now();
        if let Err(retry_after) = self.shared.renew_rate.try_take(principal.identity(), now) {
            if self.shared.rate_log.check(now).is_some() {
                warn!(
                    "identity {} asked from {peer} to renew too often ({} an hour, at most {} at once): if this machine is not meant to renew this often, its credentials may be copied; revoke it with `serafd identity revoke {}`",
                    principal.name(),
                    super::ratelimit::RENEWS_PER_HOUR,
                    super::ratelimit::RENEW_BURST,
                    principal.name()
                );
            }
            return Err(ApiError::RenewRateLimited { retry_after });
        }
        // The certificate that was presented, to compare its key with the new one.
        let presented = request
            .extensions()
            .get::<PeerInfo>()
            .and_then(|p| p.client_cert.clone())
            .ok_or_else(|| ApiError::internal("Renew", &"a request without a certificate"))?;
        let csr = request.into_inner().csr;
        let ca = self
            .shared
            .ca
            .clone()
            .ok_or_else(|| ApiError::internal("Renew", &"no CA is loaded"))?;
        let store = Arc::clone(&self.shared.store);
        let response = self
            .shared
            .blocking(move || renew_now(&store, &ca, &principal, &presented, &csr, peer))
            .await??;
        Ok(Response::new(response))
    }

    async fn unenroll_call(
        &self,
        request: Request<UnenrollRequest>,
    ) -> Result<Response<UnenrollResponse>, ApiError> {
        let principal = principal_of(&request)?;
        let peer = peer_addr(&request)?;
        let store = Arc::clone(&self.shared.store);
        let who = principal.name().to_string();
        self.shared
            .blocking(move || store.unenroll(&principal, ca::now_secs(), peer))
            .await?
            .map_err(|e| ApiError::from_access(&e, "Unenroll", &who, None))?;
        info!("identity {who} unenrolled itself from {peer}: its certificates are revoked");
        Ok(Response::new(UnenrollResponse {}))
    }
}

/// A renewal, on a blocking thread: the request, the same-key check, the cap, the new
/// certificate and its record. The store decides whether the presented certificate may
/// renew (current, or previous within its grace period).
fn renew_now(
    store: &Store,
    ca: &CaSet,
    principal: &Principal,
    presented: &rustls_pki_types::CertificateDer<'_>,
    csr_der: &[u8],
    peer: SocketAddr,
) -> Result<RenewResponse, ApiError> {
    let now = ca::now_secs();
    let who = principal.name().to_string();
    let csr = pki::verify_csr(csr_der)?;
    match csr.has_same_key(presented) {
        Ok(false) => {}
        Ok(true) => {
            warn!(
                "identity {who} asked from {peer} to renew with the key of its current certificate: the client must make a new key; update seraf on that machine"
            );
            return Err(ApiError::SameKey);
        }
        Err(e) => return Err(ApiError::internal("Renew", &e)),
    }
    let cap = store
        .renewal_cap(principal, now)
        .map_err(|e| ApiError::from_access(&e, "Renew", &who, None))?;
    let issued = pki::issue_client(
        ca,
        &csr,
        (principal.identity(), principal.kind(), principal.name()),
        cap,
        now,
    )?;
    store
        .record_renewal(principal, &issued.record, now, peer)
        .map_err(|e| ApiError::from_access(&e, "Renew", &who, None))?;
    info!(
        "identity {who} renewed its certificate from {peer}: new certificate {} valid until {} UTC",
        issued.certificate.serial,
        seraf_core::format_utc(issued.record.not_after)
    );
    Ok(RenewResponse {
        certificate: Some(pki::wire_certificate(ca, &issued)),
    })
}
