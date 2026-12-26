//! `EnrollmentService`: the only service that needs no client certificate (ADR 0018 and
//! 0019).
//!
//! `Enroll` takes a token and a certificate request. Every way a token can fail gives the
//! client the one answer G10; the exact reason goes to the operator log and the audit log.
//! The certificate is issued first and recorded in the same change that marks the token
//! used, so of two calls with one token exactly one certificate exists in the store: the
//! other call is refused, and the certificate it made is not recorded and does not work.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use seraf_core::format_utc;
use seraf_pki::{
    EnrollmentToken, StoredToken, TokenBinding, TokenError, TokenId, TokenMacKey, TokenVerifier,
};
use seraf_proto::v1::enrollment_service_server::EnrollmentService;
use seraf_proto::v1::{EnrollRequest, EnrollResponse, Identity};
use seraf_store::{AccessError, IdentityInfo, PERSONAL_LIFETIME_SECS, Store, TokenRefusal};
use tonic::{Request, Response, Status};
use tracing::{info, warn};
use zeroize::Zeroizing;

use super::Shared;
use super::errors::ApiError;
use super::identity::wire_kind;
use super::listener::{PeerInfo, source_of};
use super::pki::{self, CaSet};
use super::variables::peer_addr;
use crate::ca;

/// The service.
pub struct Enrollment {
    shared: Arc<Shared>,
}

impl Enrollment {
    /// A service over `shared`.
    #[must_use]
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    async fn enroll_call(
        &self,
        request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, ApiError> {
        let peer = peer_addr(&request)?;
        // The limits come first, before the token is even read. A source is checked before
        // the total, so one source cannot use up the calls everyone else needs.
        let now = Instant::now();
        let source = source_of(peer.ip());
        if let Err(retry_after) = self.shared.enroll_source_rate.try_take(source, now) {
            if self.shared.rate_log.check(now).is_some() {
                let limit = self.shared.enroll_per_source_per_minute;
                warn!(
                    "enrollment rate limit for one source reached ({limit} per minute), last attempt from {peer}: if these are your machines, raise `--enroll-limit-per-source`; if no enrollments are expected from there, find out who is connecting to the runner API"
                );
            }
            return Err(ApiError::RateLimited { retry_after });
        }
        if let Err(retry_after) = self.shared.enroll_rate.try_take(now) {
            if self.shared.rate_log.check(now).is_some() {
                let limit = self.shared.enroll_per_minute;
                warn!(
                    "enrollment rate limit reached ({limit} per minute), last attempt from {peer}: if these are your machines, raise `--enroll-limit`; if no enrollments are expected, find out who is connecting to the runner API"
                );
            }
            return Err(ApiError::RateLimited { retry_after });
        }
        // Both limits passed: the connection may stay open longer, to finish its enrollment.
        if let Some(seat) = request
            .extensions()
            .get::<PeerInfo>()
            .and_then(|peer| peer.seat.as_ref())
        {
            seat.mark_enrolling();
        }
        // The message zeroizes its token when it drops; the text moves into a buffer that
        // does the same.
        let mut message = request.into_inner();
        let presented_text = Zeroizing::new(std::mem::take(&mut message.token));
        let csr = std::mem::take(&mut message.csr);
        drop(message);
        let ca = self
            .shared
            .ca
            .clone()
            .ok_or_else(|| ApiError::internal("Enroll", &"no CA is loaded"))?;
        let store = Arc::clone(&self.shared.store);
        let response = self
            .shared
            .blocking(move || enroll_now(&store, &ca, &presented_text, &csr, peer))
            .await??;
        Ok(Response::new(response))
    }
}

#[tonic::async_trait]
impl EnrollmentService for Enrollment {
    async fn enroll(
        &self,
        request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        self.enroll_call(request).await.map_err(|e| e.to_status())
    }
}

/// The identity as `Enroll` reports it.
fn wire_identity(info: &IdentityInfo) -> Identity {
    Identity {
        id: info.id.to_string(),
        kind: wire_kind(info.kind) as i32,
        name: info.name.to_string(),
        enrolled_at: info.enrolled_at.unwrap_or(0),
        expires_at: info.expires_at,
    }
}

/// Writes the exact reason of a refused enrollment to the operator log (L6). Nothing here
/// is sent to the caller. `id` is the token's public id, never its secret.
fn log_refusal(
    who: Option<&IdentityInfo>,
    id: Option<[u8; 10]>,
    peer: SocketAddr,
    why: TokenRefusal,
) {
    let id_ref = id.map_or_else(String::new, |id| {
        format!(" with token {}", TokenId::from_bytes(id))
    });
    let name = who.map_or_else(|| "NAME".to_owned(), |i| i.name.to_string());
    let reason = match why {
        TokenRefusal::Malformed => "the text is not an enrollment token: check how the client sends it; if this repeats, someone may be guessing".to_owned(),
        TokenRefusal::Unknown => {
            "the token was not created on this server, or a newer token replaced it".to_owned()
        }
        TokenRefusal::WrongSecret => {
            "wrong secret: if this repeats, someone may be guessing".to_owned()
        }
        TokenRefusal::AlreadyUsed { at } => format!(
            "already used at {} UTC: if this machine did not use it, someone else did; revoke the identity with `serafd identity revoke {name}` and create a new token with `serafd token create {name}`",
            format_utc(at)
        ),
        TokenRefusal::Expired { at } => format!(
            "expired at {} UTC: create a new token with `serafd token create {name}`",
            format_utc(at)
        ),
    };
    let whose = who.map_or_else(String::new, |i| format!(" for identity {}", i.name));
    warn!("enrollment{whose}{id_ref} refused from {peer}: {reason}");
}

/// The whole call, on a blocking thread (the store, the signature checks and the CA's
/// signing all take real time).
fn enroll_now(
    store: &Store,
    ca: &CaSet,
    presented_text: &Zeroizing<String>,
    csr_der: &[u8],
    peer: SocketAddr,
) -> Result<EnrollResponse, ApiError> {
    let now = ca::now_secs();

    // The token, as text. A token that cannot be read is audited like an unknown one.
    let presented = match EnrollmentToken::parse(presented_text.as_bytes()) {
        Ok(parsed) => parsed,
        Err(cause) => {
            log_refusal(None, None, peer, TokenRefusal::Malformed);
            store.record_enrollment_failure(None, TokenRefusal::Malformed, peer);
            return Err(ApiError::from_token(&cause));
        }
    };
    let id = presented.id().to_bytes();

    // Its row.
    let found = store
        .enrollment_token(id)
        .map_err(|e| ApiError::from_access(&e, "Enroll", "", None))?;
    let Some((record, info)) = found else {
        log_refusal(None, Some(id), peer, TokenRefusal::Unknown);
        store.record_enrollment_failure(Some(id), TokenRefusal::Unknown, peer);
        return Err(ApiError::from_token(&TokenError::WrongSecret));
    };

    // The secret, the use and the expiry.
    let mac = store
        .enrollment_token_key()
        .map_err(|e| ApiError::from_access(&e, "Enroll", "", None))?;
    let stored = StoredToken {
        verifier: TokenVerifier::from_bytes(*record.verifier.expose()),
        binding: TokenBinding {
            identity: record.identity_id,
            kind: record.kind,
            expires_at: pki::unix_time(record.expires_at),
        },
        used_at: record.used_at.map(pki::unix_time),
    };
    if let Err(cause) = presented.check(
        &TokenMacKey::from_bytes(mac.as_bytes()),
        &stored,
        pki::unix_time(now),
    ) {
        let refusal = match cause {
            TokenError::AlreadyUsed => TokenRefusal::AlreadyUsed {
                at: record.used_at.unwrap_or(0),
            },
            TokenError::Expired => TokenRefusal::Expired {
                at: record.expires_at,
            },
            _ => TokenRefusal::WrongSecret,
        };
        log_refusal(Some(&info), Some(id), peer, refusal);
        store.record_enrollment_failure(Some(id), refusal, peer);
        return Err(ApiError::from_token(&cause));
    }

    // The request for the certificate. A refused request leaves the token unused.
    let csr = pki::verify_csr(csr_der).inspect_err(|e| {
        info!(
            "certificate request for identity {} from {peer} refused: {}",
            info.name,
            e.message()
        );
    })?;
    if info.kind != record.kind {
        return Err(ApiError::internal(
            "Enroll",
            &"a token and its identity differ in kind",
        ));
    }

    // Issue, then record in one change. If another call used the token in between, this
    // certificate is never recorded.
    let cap = (info.kind == seraf_core::IdentityKind::Personal)
        .then(|| now.saturating_add(PERSONAL_LIFETIME_SECS));
    let issued = pki::issue_client(ca, &csr, (info.id, info.kind, &info.name), cap, now)?;
    let enrolled = match store.complete_enrollment(id, &issued.record, now, peer) {
        Ok(enrolled) => enrolled,
        Err(AccessError::EnrollmentRefused(refusal)) => {
            log_refusal(Some(&info), Some(id), peer, refusal);
            store.record_enrollment_failure(Some(id), refusal, peer);
            return Err(ApiError::EnrollmentRefused);
        }
        Err(e) => return Err(ApiError::from_access(&e, "Enroll", "", None)),
    };
    info!(
        "identity {} enrolled from {peer}: certificate {} valid until {} UTC",
        enrolled.name,
        issued.certificate.serial,
        format_utc(issued.record.not_after)
    );
    Ok(EnrollResponse {
        identity: Some(wire_identity(&enrolled)),
        certificate: Some(pki::wire_certificate(ca, &issued)),
    })
}
