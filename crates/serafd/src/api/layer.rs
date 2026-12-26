//! The authentication layer in front of every method (ADR 0019).
//!
//! In order:
//! 0. the header `seraf-id-token` is taken out of the request, whatever happens next, so that
//!    nothing behind the layer can see or print it ([`job_token`](super::job_token));
//! 1. the API revision header: missing, unparsable or too low gives `client-too-old`;
//! 2. the store: sealed gives `sealed`, a failed access check gives `access-integrity`
//!    (for every method, `Enroll` included);
//! 3. the header, if there was one: not exactly one value of visible ASCII within 8 KiB gives
//!    `bad-token`; with `Enroll` it gives `bad-request`, and with a verified client certificate
//!    `two-credentials`;
//! 4. `Enroll` passes without a certificate, with its own small limit on calls in
//!    progress;
//! 5. a request with a job token and no certificate is checked as
//!    [`job_token`](super::job_token) says: it may only read, and it takes its permits after the
//!    store's decision, because only then is its identity known;
//! 6. everything else needs a client certificate that rustls verified, which must follow
//!    the Seraf profile and be one the store knows and accepts. Such a call first takes a
//!    permit of its identity (at most 16 at once, waiting up to 10 seconds, then
//!    `too-many-requests`), then counts against the limit on calls in progress. Both are
//!    applied only here, so callers without a certificate cannot use them up, and a call
//!    that waits for its identity's permit holds no shared one;
//! 7. the [`Principal`] goes into the request, and every response gets the server's
//!    version and revision headers.
//!
//! A request with neither a certificate nor the header is `no-certificate`, as before; one with
//! the header is never `no-certificate`, also with no issuer set up, so that a client can tell an
//! old server (which ignores the header) from a new one.
//!
//! A handler that finds no `Principal` answers `internal`, so a missing check fails closed.

use std::convert::Infallible;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use seraf_core::IdentityId;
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
use tracing::{error, warn};

use super::errors::ApiError;
use super::job_token::{Header, take_header};
use super::listener::PeerInfo;
use super::ratelimit::KeyPermit;
use super::{IDENTITY_WAIT, MAX_IN_FLIGHT_PER_IDENTITY, Shared};

/// How long the log line about an identity at its limit waits for the identity's name.
const NAME_LOOKUP_WAIT: Duration = Duration::from_secs(2);

tokio::task_local! {
    /// The permits of the request that this task serves. [`Shared::blocking`] gives a
    /// share of them to every piece of store work, see [`Admitted`].
    static ADMITTED: Arc<Admitted>;
}

/// The permits of the request being served, if any.
pub(super) fn current_permits() -> Option<Arc<Admitted>> {
    ADMITTED.try_with(Arc::clone).ok()
}

/// The permits of a request. They are free again when the answer is made and the store
/// work of the request has ended, whichever comes last: a client that cancels, or the
/// request timeout, drops the request but not the work that is queued or running for it.
pub(super) struct Admitted {
    pub(super) _calls: OwnedSemaphorePermit,
    // Dropped after the shared permit.
    pub(super) _identity: Option<KeyPermit<IdentityId>>,
}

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
            let mut response = match shared.admit(&mut req).await {
                Ok(permits) => ADMITTED.scope(permits, inner.call(req)).await?,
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
    pub(super) async fn permit(limit: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, ApiError> {
        Arc::clone(limit)
            .acquire_owned()
            .await
            .map_err(|e| ApiError::internal("limit", &e))
    }

    /// Applies steps 1 to 5 to a request. The permit it returns counts the request
    /// against the limit that applies to it.
    async fn admit(&self, req: &mut http::Request<Body>) -> Result<Arc<Admitted>, ApiError> {
        // First of all, and for every way out below: nothing behind the layer sees the token.
        let header = take_header(req.headers_mut());
        check_revision(req.headers())?;
        if self.store.state() != SealState::Unsealed {
            return Err(ApiError::Sealed);
        }
        if matches!(self.store.access_status(), AccessStatus::Failed(_)) {
            return Err(ApiError::AccessIntegrity);
        }
        let token = match header {
            Header::Absent => None,
            Header::Present(token) => Some(token),
            Header::Invalid => {
                if let Some(peer) = req.extensions().get::<PeerInfo>() {
                    self.log_unreadable_token("token-header", peer.addr);
                }
                return Err(ApiError::BadToken);
            }
        };
        if req.uri().path() == ENROLL_PATH {
            if token.is_some() {
                return Err(ApiError::EnrollWithToken);
            }
            return Ok(Arc::new(Admitted {
                _calls: Self::permit(&self.enrolls).await?,
                _identity: None,
            }));
        }
        let peer = req.extensions().get::<PeerInfo>().cloned();
        let Some(peer) = peer else {
            // Not reachable through the listener: every connection carries its info.
            return Err(ApiError::internal(
                "admit",
                &"a request without connection info",
            ));
        };
        let cert = match (peer.client_cert.clone(), token) {
            (Some(_), Some(_)) => return Err(ApiError::TwoCredentials),
            (None, Some(token)) => {
                return self
                    .admit_token(req, peer.addr, peer.seat.as_ref(), token)
                    .await;
            }
            (None, None) => return Err(ApiError::NoCertificate),
            (Some(cert), None) => cert,
        };
        let identity = parse_client_certificate(&cert).map_err(|_| {
            error!(
                "a client certificate from {} passed the TLS check but does not follow the Seraf profile: check how it was issued",
                peer.addr
            );
            ApiError::UnknownCertificate
        })?;
        // Only callers with a verified certificate that follows the profile get this far,
        // and only they share these permits. The identity's permit comes first, so a
        // request that waits for it holds no shared permit. The answer does not depend on
        // anything the store holds (no lookup has happened yet), so it cannot tell a
        // caller whether a variable exists.
        let Ok(identity_permit) = self
            .identity_calls
            .acquire(identity.id, self.identity_wait)
            .await
        else {
            self.log_identity_limit(identity.id, peer.addr);
            return Err(ApiError::TooManyRequests {
                identity: identity.id.to_string(),
            });
        };
        let permits = Arc::new(Admitted {
            _calls: Self::permit(&self.calls).await?,
            _identity: Some(identity_permit),
        });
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
            .blocking_with(Some(Arc::clone(&permits)), move || {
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
        Ok(permits)
    }

    /// Logs that an identity is at its limit, at most one line a minute. Only then is the
    /// identity's name read, because that read goes through all identities. It runs on its
    /// own, so a slow store delays neither the refusal nor, for long, the line: without a
    /// name in time, the line has the id.
    fn log_identity_limit(&self, id: IdentityId, addr: std::net::SocketAddr) {
        if self.identity_log.check(Instant::now()).is_none() {
            return;
        }
        let store = Arc::clone(&self.store);
        tokio::spawn(async move {
            let lookup = tokio::task::spawn_blocking(move || {
                let all = store.list_identities().ok()?;
                all.into_iter().find(|i| i.id == id && i.verified)
            });
            let name = tokio::time::timeout(NAME_LOOKUP_WAIT, lookup)
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
                .map_or_else(|| id.to_string(), |i| i.name.to_string());
            warn!(
                "identity {name} has {MAX_IN_FLIGHT_PER_IDENTITY} requests in progress, and another one was refused after {} seconds, last from {addr}: run fewer jobs at the same time with this identity, or give each runner its own identity",
                IDENTITY_WAIT.as_secs()
            );
        });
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
