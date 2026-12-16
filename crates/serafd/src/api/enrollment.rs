//! `EnrollmentService`: the only service that needs no client certificate.
//!
//! `Enroll` arrives with a later change. Until then it answers with the catalogue's
//! "not supported yet" error, after the layer's checks (revision, sealed, integrity).

use std::sync::Arc;

use seraf_proto::v1::enrollment_service_server::EnrollmentService;
use seraf_proto::v1::{EnrollRequest, EnrollResponse};
use tonic::{Request, Response, Status};

use super::Shared;
use super::errors::ApiError;

/// The service.
pub struct Enrollment {
    _shared: Arc<Shared>,
}

impl Enrollment {
    /// A service over `shared`.
    #[must_use]
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { _shared: shared }
    }
}

#[tonic::async_trait]
impl EnrollmentService for Enrollment {
    async fn enroll(
        &self,
        _request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        Err(ApiError::NotAvailable.to_status())
    }
}
