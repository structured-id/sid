// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC AdminService implementation: authenticates the caller and answers
//! through [`sid::admin`] (the instance claim, an administrator's Profile
//! update, bulk session revocation, Profile metadata).

use sid::admin::{Admin, AdminError};
use sid_authn::caller::Caller;
use sid_authn::jwt::TokenVerifier;
use sid_authn::revocation_cache::RevocationCache;
use sid_authn::revocation_cascade::RevocationCascadeService;
use sid_infra::authn::caller::authenticate;
use sid_infra::authn::operation::context;
use sid_infra::grpc_error::refuse::{
    changed_concurrently, invalid_field, not_found, storage_failure,
};
use sid_infra::grpc_error::{ApiError, ErrorReason, IntoStatus};
use sid_plugin::storage::StorageBackend;
use sid_proto::sid::v1::admin_service_server::AdminService;
use sid_proto::sid::v1::*;
use std::sync::Arc;
use tonic::{Request, Response, Status};
use tracing::instrument;

mod sessions;

/// The status an administration refusal answers with.
fn refusal(e: AdminError) -> Status {
    match e {
        AdminError::Caller(e) => e.into_status(),
        AdminError::Operation(e) => e.into_status(),
        AdminError::Store(e) => storage_failure(e),
        AdminError::Internal => ApiError::internal().into(),
        AdminError::InvalidField { field, reason } => invalid_field(field, reason),
        AdminError::ProfileNotFound(id) => {
            not_found(ErrorReason::ProfileNotFound, "Profile", id.to_string())
        }
        AdminError::StatusNotChangeable(id) => ApiError::new(
            ErrorReason::InvalidState,
            "the profile's status cannot be changed by an administrator",
        )
        .with_precondition("PROFILE_STATUS", id.to_string(), "not changeable")
        .into(),
        AdminError::MetadataNotFound { profile, key } => not_found(
            ErrorReason::ProfileMetadataNotFound,
            "ProfileMetadata",
            format!("{profile}:{key}"),
        ),
        AdminError::AlreadyClaimed => ApiError::new(
            ErrorReason::InvalidState,
            "the installation is already claimed",
        )
        .with_precondition("INSTANCE_CLAIM", "installation", "claimed")
        .into(),
        AdminError::ChangedConcurrently => changed_concurrently(),
        AdminError::WorkPreparedForClaim => ApiError::new(
            ErrorReason::InvalidState,
            "a self-managed installation prepares its Work for its claim",
        )
        .with_precondition("INSTALLATION_WORK", "installation", "self-managed")
        .into(),
    }
}

pub struct AdminServiceImpl {
    tokens: Arc<TokenVerifier>,
    revocation: Arc<RevocationCache>,
    admin: Admin,
    /// The registration ceremonies the installation claim starts.
    ceremonies: Arc<super::auth_service::AuthServiceImpl>,
}

impl AdminServiceImpl {
    /// `ceremonies` serves the registration ceremonies: the claim a
    /// signed-in caller presents starts one of them and is finished there.
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        tokens: Arc<TokenVerifier>,
        revocation: Arc<RevocationCache>,
        cascade: Arc<RevocationCascadeService>,
        ceremonies: Arc<super::auth_service::AuthServiceImpl>,
    ) -> Self {
        Self {
            tokens,
            revocation,
            admin: Admin::new(storage, cascade),
            ceremonies,
        }
    }

    /// The service whose installation Work creation also owes what
    /// `obligations` names for its holder (see
    /// [`sid::admin::InstallationWorkObligations`]).
    pub fn with_installation_work(
        mut self,
        obligations: Option<Arc<dyn sid::admin::InstallationWorkObligations>>,
    ) -> Self {
        self.admin = self.admin.with_installation_work(obligations);
        self
    }

    async fn caller<T>(&self, req: &Request<T>) -> Result<Caller, Status> {
        authenticate(req, &self.tokens, &self.revocation).await
    }

    /// The authenticated administrator: checked before the operation
    /// context, so a refused caller learns nothing more about it.
    async fn admin<T>(&self, req: &Request<T>) -> Result<Caller, Status> {
        let caller = self.caller(req).await?;
        caller.require_admin().map_err(|e| e.into_status())?;
        Ok(caller)
    }
}

#[tonic::async_trait]
impl AdminService for AdminServiceImpl {
    /// The signed-in caller presenting the claim token from the service log
    /// starts the registration ceremony of the installation's administrative
    /// account (enrollment-policy.md, Claim binds the prepared administrator
    /// account); that ceremony's own finish completes the claim.
    #[instrument(skip_all, name = "admin.claim_instance")]
    async fn claim_instance(
        &self,
        request: Request<ClaimInstanceRequest>,
    ) -> Result<Response<ClaimInstanceResponse>, Status> {
        let caller = self.caller(&request).await?;
        let presenter = self.admin.claim_presenter(&caller).await.map_err(refusal)?;
        match self
            .ceremonies
            .start_claim(presenter, request.into_inner())
            .await
        {
            Ok(response) => Ok(Response::new(response)),
            // Claimed by another ceremony meanwhile: the same refusal as a
            // claim that was closed when the call arrived.
            Err(status) => match self.admin.claim_presenter(&caller).await {
                Ok(_) => Err(status),
                Err(e) => Err(refusal(e)),
            },
        }
    }

    /// The installation's local administrative Work, created for the
    /// administrator taking the step or returned as created before; its
    /// holder, while it has no first factor, gets the enrollment context of
    /// its first password in this answer (the context's cookie with it).
    #[instrument(skip_all, name = "admin.create_installation_work")]
    async fn create_installation_work(
        &self,
        request: Request<CreateInstallationWorkRequest>,
    ) -> Result<Response<CreateInstallationWorkResponse>, Status> {
        let caller = self.admin(&request).await?;
        // The command's key is required; the creation itself is idempotent
        // by the installation's record of its Work.
        context(&request)?;
        let created = self
            .admin
            .create_installation_work(&caller)
            .await
            .map_err(refusal)?;
        let opened = if created.enrolls {
            self.ceremonies
                .open_work_enrollment(&request, created.account, caller.profile_id)
                .await?
        } else {
            None
        };
        let (enrollment, cookie) = match opened {
            Some((enrollment, cookie)) => (Some(enrollment), Some(cookie)),
            None => (None, None),
        };
        let mut response = Response::new(CreateInstallationWorkResponse { enrollment });
        if let Some(cookie) = cookie {
            let value = cookie
                .parse()
                .map_err(|_| ApiError::internal().into_status())?;
            response.metadata_mut().insert("set-cookie", value);
        }
        Ok(response)
    }

    #[instrument(skip_all, name = "admin.update_profile")]
    async fn admin_update_profile(
        &self,
        request: Request<AdminUpdateProfileRequest>,
    ) -> Result<Response<AdminUpdateProfileResponse>, Status> {
        let caller = self.admin(&request).await?;
        let operation = context(&request)?;
        self.admin
            .update_profile(&caller, operation, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip_all, name = "admin.revoke_all_sessions")]
    async fn revoke_all_sessions(
        &self,
        request: Request<RevokeAllSessionsRequest>,
    ) -> Result<Response<RevokeAllSessionsResponse>, Status> {
        let caller = self.admin(&request).await?;
        let operation = context(&request)?;
        self.admin
            .revoke_all_sessions(&caller, operation, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip_all, name = "admin.list_profile_metadata")]
    async fn list_profile_metadata(
        &self,
        request: Request<ListProfileMetadataRequest>,
    ) -> Result<Response<ListProfileMetadataResponse>, Status> {
        let caller = self.caller(&request).await?;
        self.admin
            .list_metadata(&caller, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip_all, name = "admin.get_profile_metadata")]
    async fn get_profile_metadata(
        &self,
        request: Request<GetProfileMetadataRequest>,
    ) -> Result<Response<ProfileMetadataEntry>, Status> {
        let caller = self.caller(&request).await?;
        self.admin
            .get_metadata(&caller, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip_all, name = "admin.set_profile_metadata")]
    async fn set_profile_metadata(
        &self,
        request: Request<SetProfileMetadataRequest>,
    ) -> Result<Response<ProfileMetadataEntry>, Status> {
        let caller = self.admin(&request).await?;
        let operation = context(&request)?;
        self.admin
            .set_metadata(&caller, operation, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip_all, name = "admin.delete_profile_metadata")]
    async fn delete_profile_metadata(
        &self,
        request: Request<DeleteProfileMetadataRequest>,
    ) -> Result<Response<()>, Status> {
        let caller = self.admin(&request).await?;
        let operation = context(&request)?;
        self.admin
            .delete_metadata(&caller, operation, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }
}

#[cfg(test)]
mod tests;
