// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC SiteService: the installation's site summary and its name, answered
//! through [`sid::site`].

use sid::site::{Site, SiteError};
use sid::web_settings::WebSettingsError;
use sid_authn::caller::Caller;
use sid_authn::jwt::JwtService;
use sid_authn::revocation_cache::RevocationCache;
use sid_infra::authn::caller::authenticate;
use sid_infra::authn::operation::context;
use sid_infra::grpc_error::refuse::{dependency_unavailable, invalid_field, storage_failure};
use sid_infra::grpc_error::{ApiError, IntoStatus};
use sid_proto::sid::v1::admin::site_service_server::SiteService;
use sid_proto::sid::v1::admin::{GetSiteInfoRequest, SiteInfo, UpdateSiteNameRequest};
use std::sync::Arc;
use tonic::{Request, Response, Status};
use tracing::instrument;

/// The status a site summary refusal answers with.
fn refusal(e: SiteError) -> Status {
    match e {
        SiteError::Settings(WebSettingsError::Caller(e)) => e.into_status(),
        SiteError::Settings(WebSettingsError::Operation(e)) => e.into_status(),
        SiteError::Settings(WebSettingsError::Store(e)) | SiteError::Store(e) => storage_failure(e),
        SiteError::Settings(WebSettingsError::InvalidField { field, reason }) => {
            invalid_field(field, reason)
        }
        // Other administrators' changes kept landing first: the caller
        // repeats the command.
        SiteError::Settings(WebSettingsError::Contended) => {
            dependency_unavailable("web settings", "changed concurrently, repeat the change")
        }
        SiteError::NoOrganization => {
            tracing::error!("the installation serves a site summary without its organization");
            ApiError::internal().into()
        }
    }
}

pub struct SiteServiceImpl {
    jwt: Arc<JwtService>,
    revocation: Arc<RevocationCache>,
    site: Arc<Site>,
}

impl SiteServiceImpl {
    pub fn new(jwt: Arc<JwtService>, revocation: Arc<RevocationCache>, site: Arc<Site>) -> Self {
        Self {
            jwt,
            revocation,
            site,
        }
    }

    async fn caller<T>(&self, req: &Request<T>) -> Result<Caller, Status> {
        authenticate(req, self.jwt.verifier(), &self.revocation).await
    }
}

#[tonic::async_trait]
impl SiteService for SiteServiceImpl {
    #[instrument(skip(self, request), fields(rpc = "GetSiteInfo"))]
    async fn get_site_info(
        &self,
        request: Request<GetSiteInfoRequest>,
    ) -> Result<Response<SiteInfo>, Status> {
        let caller = self.caller(&request).await?;
        self.site
            .info(&caller)
            .await
            .map(Response::new)
            .map_err(refusal)
    }

    #[instrument(skip(self, request), fields(rpc = "UpdateSiteName"))]
    async fn update_site_name(
        &self,
        request: Request<UpdateSiteNameRequest>,
    ) -> Result<Response<SiteInfo>, Status> {
        let caller = self.caller(&request).await?;
        let operation = context(&request)?;
        self.site
            .rename(&caller, operation, request.into_inner())
            .await
            .map(Response::new)
            .map_err(refusal)
    }
}
