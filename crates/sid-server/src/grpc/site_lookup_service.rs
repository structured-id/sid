// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC SiteLookupService: another installation asks the host a domain
//! points to which site serves it ([`FederationSite::entry_serving`]).

use std::sync::Arc;

use sid::federation_site::{FederationSite, FederationSiteError};
use sid_infra::grpc_error::refuse::{dependency_unavailable, internal, invalid_field};
use sid_infra::grpc_error::{ApiError, ErrorReason};
use sid_proto::sid::v1::federation::site_lookup_service_server::SiteLookupService;
use sid_proto::sid::v1::federation::{FindSiteRequest, FindSiteResponse};
use tonic::{Request, Response, Status};

/// The status a lookup is refused with. The caller is anybody: what this
/// installation lacks is in its log, and every domain it does not serve is
/// refused alike.
fn refusal(e: FederationSiteError) -> Status {
    if e.undecided() {
        return dependency_unavailable("the site's certificate status", e);
    }
    match e {
        FederationSiteError::Key(cause) => internal("site key", cause),
        e => {
            tracing::debug!(error = %e, "site lookup refused");
            not_served()
        }
    }
}

/// The one refusal of a domain that no certified address of this host
/// serves, whichever of the host's installations was looked for.
pub fn not_served() -> Status {
    ApiError::new(
        ErrorReason::InvalidState,
        "this host serves no site for the domain",
    )
    .with_precondition(
        "DOMAIN_NOT_SERVED",
        "FederationSite",
        "no certified address of this host serves the domain",
    )
    .into()
}

/// Answers which site serves a domain, of the one installation served here.
pub struct SiteLookupServiceImpl {
    site: Arc<FederationSite>,
}

impl SiteLookupServiceImpl {
    pub fn new(site: Arc<FederationSite>) -> Self {
        Self { site }
    }
}

#[tonic::async_trait]
impl SiteLookupService for SiteLookupServiceImpl {
    async fn find_site(
        &self,
        request: Request<FindSiteRequest>,
    ) -> Result<Response<FindSiteResponse>, Status> {
        let domain = request.into_inner().domain;
        if !sid_core::models::is_full_domain(&domain) {
            return Err(invalid_field("domain", "a whole lowercase domain"));
        }
        let entry = self.site.entry_serving(&domain).await.map_err(refusal)?;
        Ok(Response::new(FindSiteResponse {
            mount: entry.mount.to_string(),
            certificate: entry.certificate,
            chain: entry.chain,
        }))
    }
}
