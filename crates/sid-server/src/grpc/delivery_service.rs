// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC DeliveryManagementService implementation: authenticates the caller
//! and answers through [`sid::deliveries`]. Admin role required.

use sid::deliveries::{Deliveries, DeliveryError};
use sid_authn::caller::Caller;
use sid_authn::jwt::TokenVerifier;
use sid_authn::revocation_cache::RevocationCache;
use sid_infra::authn::caller::authenticate;
use sid_infra::authn::operation::context;
use sid_infra::grpc_error::refuse::{invalid_field, missing_field, not_found, storage_failure};
use sid_infra::grpc_error::{ApiError, ErrorReason, IntoStatus};
use sid_plugin::storage::StorageBackend;
use sid_proto::sid::v1::delivery_management_service_server::DeliveryManagementService;
use sid_proto::sid::v1::{self as pb};
use std::sync::Arc;
use tonic::{Request, Response, Status};
use tracing::instrument;

/// The status a delivery refusal answers with.
fn refusal(e: DeliveryError) -> Status {
    match e {
        DeliveryError::Caller(e) => e.into_status(),
        DeliveryError::Operation(e) => e.into_status(),
        DeliveryError::Store(e) => storage_failure(e),
        DeliveryError::MissingField(field) => missing_field(field),
        DeliveryError::InvalidField { field, reason } => invalid_field(field, reason),
        // The reference is the caller's own input; it is not repeated.
        DeliveryError::NotFound => not_found(ErrorReason::DeliveryNotFound, "Delivery", ""),
        DeliveryError::NotReplayable => ApiError::new(
            ErrorReason::DeliveryNotReplayable,
            "the delivery is not failed, or its validity ended",
        )
        .into(),
    }
}

pub struct DeliveryManagementServiceImpl {
    tokens: Arc<TokenVerifier>,
    revocation: Arc<RevocationCache>,
    deliveries: Deliveries,
}

impl DeliveryManagementServiceImpl {
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        tokens: Arc<TokenVerifier>,
        revocation: Arc<RevocationCache>,
    ) -> Self {
        Self {
            tokens,
            revocation,
            deliveries: Deliveries::new(storage),
        }
    }

    async fn caller<T>(&self, req: &Request<T>) -> Result<Caller, Status> {
        authenticate(req, &self.tokens, &self.revocation).await
    }
}

#[tonic::async_trait]
impl DeliveryManagementService for DeliveryManagementServiceImpl {
    #[instrument(skip(self, req))]
    async fn list_dlq_messages(
        &self,
        req: Request<pb::ListDlqRequest>,
    ) -> Result<Response<pb::ListDlqResponse>, Status> {
        let caller = self.caller(&req).await?;
        self.deliveries
            .list(&caller, req.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip(self, req))]
    async fn replay_dlq_message(
        &self,
        req: Request<pb::ReplayDlqRequest>,
    ) -> Result<Response<()>, Status> {
        let caller = self.caller(&req).await?;
        let operation = context(&req)?;
        self.deliveries
            .replay(&caller, operation, req.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }
}
