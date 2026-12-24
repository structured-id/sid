// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC ClaimFreshnessService: another installation, registered here as a
//! federation site client, asks whether the fields it was given still hold
//! ([`sid::oauth::claim_freshness`]).

use std::sync::Arc;
use std::time::SystemTime;

use sid::oauth::claim_freshness::FreshnessRefused;
use sid_infra::grpc_error::refuse::dependency_unavailable;
use sid_infra::grpc_error::{ApiError, ErrorReason};
use sid_infra::platform_ca::claim_freshness::response;
use sid_proto::sid::v1::federation::claim_freshness_service_server::ClaimFreshnessService;
use sid_proto::sid::v1::federation::{CheckClaimFreshnessRequest, CheckClaimFreshnessResponse};
use tonic::{Request, Response, Status};

use super::auth_service::AuthServiceImpl;

pub struct ClaimFreshnessServiceImpl {
    auth: Arc<AuthServiceImpl>,
}

impl ClaimFreshnessServiceImpl {
    pub fn new(auth: Arc<AuthServiceImpl>) -> Self {
        Self { auth }
    }
}

/// The status a refusal answers with; what failed is never told.
fn refusal(refused: FreshnessRefused) -> Status {
    match refused {
        FreshnessRefused::NotPermitted => ApiError::new(
            ErrorReason::ClaimFreshnessNotPermitted,
            "the question is not permitted",
        )
        .into(),
        FreshnessRefused::Unavailable { what, cause } => dependency_unavailable(what, cause),
    }
}

#[tonic::async_trait]
impl ClaimFreshnessService for ClaimFreshnessServiceImpl {
    async fn check_claim_freshness(
        &self,
        request: Request<CheckClaimFreshnessRequest>,
    ) -> Result<Response<CheckClaimFreshnessResponse>, Status> {
        let asked = request.into_inner();
        self.auth
            .oauth()
            .claim_freshness(&asked.issuer_handle, &asked.request, SystemTime::now())
            .await
            .map(|copy| Response::new(response(copy.into())))
            .map_err(refusal)
    }
}
