//! The authentication layer in front of every method (ADR 0019).
//!
//! In order:
//! 1. the API revision header: missing, unparsable or too low gives `client-too-old`;
//! 2. the store: sealed gives `sealed`, a failed access check gives `access-integrity`
//!    (for every method, `Enroll` included);
//! 3. `Enroll` passes without a certificate, with its own small limit on calls in
//!    progress;
//! 4. everything else needs a client certificate that rustls verified, which must follow
//!    the Seraf profile and be one the store knows and accepts. Such a call counts against
//!    the limit on calls in progress, which is applied only here, so callers without a
//!    certificate cannot use it up;
//! 5. the [`Principal`] goes into the request, and every response gets the server's
//!    version and revision headers.
//!
//! A handler that finds no `Principal` answers `internal`, so a missing check fails closed.

use std::convert::Infallible;
use std::sync::Arc;
use std::task::{Context, Poll};

use seraf_pki::{CaCertificate, parse_client_certificate};
use seraf_proto::{
    API_REVISION, ENROLL_PATH, HEADER_API_REVISION, HEADER_SERVER_VERSION, MIN_CLIENT_API_REVISION,
};
use seraf_store::{
    AccessStatus, PresentedCertificate, SealState, Store, ca_certificate_fingerprint,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::body::Body;
use tonic::codegen::{BoxFuture, http};
use tower::{Layer, Service};
use tracing::error;

use super::Shared;
use super::errors::ApiError;
use super::listener::PeerInfo;

/// The layer; it wraps the routes.
#[derive(Clone)]
pub struct AuthLayer {
    shared: Arc<Shared>,
}

impl AuthLayer {
    /// A layer that checks requests against `shared.store`.
    #[must_use]
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthService<S>;

    fn layer(&self, inner: S) -> AuthService<S> {
        AuthService {
            inner,
            shared: Arc::clone(&self.shared),
        }
    }
}

/// The wrapped service.
#[derive(Clone)]
pub struct AuthService<S> {
    inner: S,
    shared: Arc<Shared>,
}

impl<S> Service<http::Request<Body>> for AuthService<S>
where
    S: Service<http::Request<Body>, Response = http::Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<Body>) -> Self::Future {
        // The clone that was polled ready is the one that serves this request.
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        let shared = Arc::clone(&self.shared);
        Box::pin(async move {
            // The permit, if any, is held until the answer is made.
            let mut response = match shared.admit(&mut req).await {
                Ok(_permit) => inner.call(req).await?,
                Err(refusal) => refusal.to_status().into_http(),
            };
            shared.check_access();
            let headers = response.headers_mut();
            headers.insert(
                HEADER_SERVER_VERSION,
                http::HeaderValue::from_static(env!("CARGO_PKG_VERSION")),
            );
            headers.insert(HEADER_API_REVISION, http::HeaderValue::from(API_REVISION));
            Ok(response)
        })
    }
}

impl Shared {
    /// If the access check has failed, wakes the supervisor, so that `status` stops
    /// saying "listening" and the port closes.
    fn check_access(&self) {
        if let Some(wake) = &self.wake
            && matches!(self.store.access_status(), AccessStatus::Failed(_))
        {
            wake.poke(false);
        }
    }

    /// Waits for a permit of `limit`.
    async fn permit(limit: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, ApiError> {
        Arc::clone(limit)
            .acquire_owned()
            .await
            .map_err(|e| ApiError::internal("limit", &e))
    }

    /// Applies steps 1 to 5 to a request. The permit it returns counts the request
    /// against the limit that applies to it.
    async fn admit(&self, req: &mut http::Request<Body>) -> Result<OwnedSemaphorePermit, ApiError> {
        check_revision(req.headers())?;
        if self.store.state() != SealState::Unsealed {
            return Err(ApiError::Sealed);
        }
        if matches!(self.store.access_status(), AccessStatus::Failed(_)) {
            return Err(ApiError::AccessIntegrity);
        }
        if req.uri().path() == ENROLL_PATH {
            return Self::permit(&self.enrolls).await;
        }
        let peer = req.extensions().get::<PeerInfo>().cloned();
        let Some(peer) = peer else {
            // Not reachable through the listener: every connection carries its info.
            return Err(ApiError::internal(
                "admit",
                &"a request without connection info",
            ));
        };
        let Some(cert) = peer.client_cert.clone() else {
            return Err(ApiError::NoCertificate);
        };
        let identity = parse_client_certificate(&cert).map_err(|_| {
            error!(
                "a client certificate from {} passed the TLS check but does not follow the Seraf profile: check how it was issued",
                peer.addr
            );
            ApiError::UnknownCertificate
        })?;
        // Only callers with a verified certificate that follows the profile get this far,
        // and only they share these permits.
        let permit = Self::permit(&self.calls).await?;
        let presented = PresentedCertificate {
            identity: identity.id,
            kind: identity.kind,
            serial: *identity.serial.as_bytes(),
            not_after: i64::try_from(identity.validity.not_after.as_secs()).unwrap_or(i64::MAX),
            issuer_fingerprint: [0; 32],
        };
        let who = identity.id.to_string();
        let store = Arc::clone(&self.store);
        let addr = peer.addr;
        let now = crate::ca::now_secs();
        let principal = self
            .blocking(move || {
                let issuer_fingerprint = issuer_of(&store, &cert);
                let presented = PresentedCertificate {
                    issuer_fingerprint,
                    ..presented
                };
                store.authenticate(&presented, now, addr)
            })
            .await?
            .map_err(|e| ApiError::from_access(&e, "authenticate", &who, None))?;
        req.extensions_mut().insert(principal);
        Ok(permit)
    }
}

/// The fingerprint of the stored CA certificate that issued `leaf`; all zeros if none did
/// or the CAs cannot be read, which the store refuses like an unknown certificate. The
/// store then requires it to be the CA of the certificate's record.
fn issuer_of(store: &Store, leaf: &rustls_pki_types::CertificateDer<'_>) -> [u8; 32] {
    store
        .ca_records()
        .ok()
        .and_then(|cas| {
            cas.into_iter()
                .find(|ca| CaCertificate::from_der(&ca.cert_der).is_ok_and(|c| c.issued(leaf)))
        })
        .map_or([0; 32], |ca| ca_certificate_fingerprint(&ca.cert_der))
}

/// Step 1.
fn check_revision(headers: &http::HeaderMap) -> Result<(), ApiError> {
    let sent = headers
        .get(HEADER_API_REVISION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u32>().ok());
    match sent {
        Some(revision) if revision >= MIN_CLIENT_API_REVISION => Ok(()),
        other => Err(ApiError::ClientTooOld {
            client: other.unwrap_or(0),
            needed: MIN_CLIENT_API_REVISION,
        }),
    }
}
