// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC admin SessionService: the administrator's listing and counts of
//! every active session, and ending one, an application's or all of them,
//! answered through [`sid::admin::sessions`].

use sid_infra::authn::operation::context;
use sid_proto::sid::v1::admin::session_service_server::SessionService;
use sid_proto::sid::v1::admin::{
    AdminListSessionsRequest, AdminListSessionsResponse, AdminRevokeSessionRequest,
    GetSessionStatsRequest, RevokeApplicationSessionsRequest, RevokeRealmSessionsRequest,
    RevokeSessionsResult, SessionStats,
};
use tonic::{Request, Response, Status};
use tracing::instrument;

use super::{AdminServiceImpl, refusal};

#[tonic::async_trait]
impl SessionService for AdminServiceImpl {
    #[instrument(skip_all, name = "admin.list_sessions")]
    async fn list_sessions(
        &self,
        request: Request<AdminListSessionsRequest>,
    ) -> Result<Response<AdminListSessionsResponse>, Status> {
        let caller = self.admin(&request).await?;
        self.admin
            .list_all_sessions(&caller, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip_all, name = "admin.get_session_stats")]
    async fn get_session_stats(
        &self,
        request: Request<GetSessionStatsRequest>,
    ) -> Result<Response<SessionStats>, Status> {
        let caller = self.admin(&request).await?;
        self.admin
            .session_stats(&caller)
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    /// Naturally idempotent: an ended session stays ended, and a repeat
    /// finds none and answers as the first.
    #[instrument(skip_all, name = "admin.revoke_session")]
    async fn revoke_session(
        &self,
        request: Request<AdminRevokeSessionRequest>,
    ) -> Result<Response<()>, Status> {
        let caller = self.admin(&request).await?;
        self.admin
            .revoke_user_session(&caller, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip_all, name = "admin.revoke_application_sessions")]
    async fn revoke_application_sessions(
        &self,
        request: Request<RevokeApplicationSessionsRequest>,
    ) -> Result<Response<RevokeSessionsResult>, Status> {
        let caller = self.admin(&request).await?;
        let operation = context(&request)?;
        self.admin
            .revoke_application_sessions(&caller, operation, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip_all, name = "admin.revoke_realm_sessions")]
    async fn revoke_realm_sessions(
        &self,
        request: Request<RevokeRealmSessionsRequest>,
    ) -> Result<Response<RevokeSessionsResult>, Status> {
        let caller = self.admin(&request).await?;
        let operation = context(&request)?;
        self.admin
            .revoke_realm_sessions(&caller, operation, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }
}
