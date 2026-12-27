// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC FederationSiteService: an administrator's management of the
//! installation's enrollment as a site of the federation
//! ([`sid::federation_site`]).

use std::sync::Arc;

use sid::federation_site::{FederationSite, FederationSiteError};
use sid_authn::caller::Caller;
use sid_authn::jwt::TokenVerifier;
use sid_authn::revocation_cache::RevocationCache;
use sid_fed::participant::{Mount, Participant};
use sid_infra::authn::caller::authenticate;
use sid_infra::grpc_error::refuse::{
    changed_concurrently, dependency_unavailable, internal, invalid_field, storage_failure,
};
use sid_infra::grpc_error::{ApiError, ErrorReason, IntoStatus};
use sid_plugin::registration_invitation::InvitationError;
use sid_proto::sid::v1 as wire;
use sid_proto::sid::v1::federation_site_service_server::FederationSiteService;
use tonic::{Request, Response, Status};

/// A certificate that cannot be this site's enrollment, as a precondition
/// the administrator can act on.
fn not_this_sites(description: impl Into<String>) -> Status {
    ApiError::new(
        ErrorReason::InvalidState,
        "the certificate is not this site's enrollment",
    )
    .with_precondition("SITE_CERTIFICATE", "FederationSite", description)
    .into()
}

/// The status a site refusal answers with, to an administrator or to the
/// host that provisions the site.
pub fn refusal(e: FederationSiteError) -> Status {
    // What cannot be decided now (no current status, the store) is retried;
    // what is refused is the administrator's to correct.
    if e.undecided() {
        return match e {
            FederationSiteError::Store(e) => storage_failure(e),
            FederationSiteError::Contended => changed_concurrently(),
            e @ FederationSiteError::Invitation(_) => dependency_unavailable("the platform", e),
            other => dependency_unavailable("the platform's certificate status", other),
        };
    }
    match e {
        FederationSiteError::Caller(e) => e.into_status(),
        FederationSiteError::Store(e) => storage_failure(e),
        FederationSiteError::Contended => changed_concurrently(),
        FederationSiteError::Key(cause) => internal("site key", cause),
        FederationSiteError::Refused(refused) => not_this_sites(refused.to_string()),
        e @ (FederationSiteError::AnotherKey | FederationSiteError::AnotherOrganization) => {
            not_this_sites(e.to_string())
        }
        FederationSiteError::NotAnEntry(mount) => invalid_field(
            "mount",
            format!("{mount} is not an address this site is entered at"),
        ),
        FederationSiteError::NoPlatform => ApiError::new(
            ErrorReason::InvalidState,
            "this installation names no platform to invite to",
        )
        .with_precondition(
            "PLATFORM_NOT_CONFIGURED",
            "FederationSite",
            "the installation's build names no platform",
        )
        .into(),
        FederationSiteError::Invitation(InvitationError::Exhausted) => ApiError::new(
            ErrorReason::QuotaExceeded,
            "the organization has no registration invitation left",
        )
        .with_quota_violation(
            "registration_invitations",
            "the platform's operator sets how many the organization may issue",
        )
        .into(),
        FederationSiteError::Invitation(InvitationError::Ended) => ApiError::new(
            ErrorReason::InvalidState,
            "the invitation of this operation key can no longer be used",
        )
        .with_precondition(
            "REGISTRATION_INVITATION_ENDED",
            "RegistrationInvitation",
            "invite the visitor again under a new operation key",
        )
        .into(),
        // Only a refusal reaches here: an absent platform is undecided.
        FederationSiteError::Invitation(refused) => {
            tracing::warn!(error = %refused, "the platform refused a registration invitation");
            ApiError::new(
                ErrorReason::InsufficientPermissions,
                "the platform refused the invitation",
            )
            .into()
        }
        FederationSiteError::NotEnrolled => ApiError::new(
            ErrorReason::InvalidState,
            "this installation is not enrolled as a site",
        )
        .with_precondition(
            "SITE_NOT_ENROLLED",
            "FederationSite",
            "hold the certificate the platform issued for this site first",
        )
        .into(),
        FederationSiteError::AwaitingComparison => ApiError::new(
            ErrorReason::InvalidState,
            "the login settings wait for comparison with the platform's record",
        )
        .with_precondition(
            "ADMISSION_COMPARISON_PENDING",
            "LoginSettings",
            "confirm the login settings against the platform's record first",
        )
        .into(),
        FederationSiteError::Record(refused) => {
            invalid_field("admission_reference", refused.to_string())
        }
        FederationSiteError::NothingToCompare => ApiError::new(
            ErrorReason::InvalidState,
            "no login settings wait for comparison with the platform's record",
        )
        .with_precondition(
            "NO_ADMISSION_COMPARISON",
            "LoginSettings",
            "bring the platform's record only while the settings wait for comparison",
        )
        .into(),
    }
}

/// The platform's record of a site as the manager read it: every entry with
/// its statement or the platform's confirmed absence of one. An entry saying
/// neither is refused: an incomplete read is not the platform holding nothing.
pub fn recorded_admissions(
    reference: sid_proto::sid::v1::federation::SiteAdmissionReference,
) -> Result<sid::site_setup::RecordedAdmissions, String> {
    use sid_proto::sid::v1::federation::entry_admission_reference::Accepted;
    let organization = reference
        .organization
        .as_ref()
        .and_then(|id| uuid::Uuid::from_slice(&id.value).ok())
        .and_then(|uuid| sid_core::models::OrgId::from_uuid(uuid).ok())
        .ok_or("the record names no organization")?;
    let site = uuid::Uuid::parse_str(&reference.site).map_err(|_| "the record names no site")?;
    let entries = reference
        .entries
        .into_iter()
        .map(|entry| {
            let statement = match entry.accepted {
                Some(Accepted::Statement(statement)) => Some(statement),
                Some(Accepted::None(_)) => None,
                None => {
                    return Err(format!(
                        "the entry {} says nothing of what was accepted",
                        entry.mount
                    ));
                }
            };
            Ok(sid::site_setup::RecordedEntry {
                mount: entry.mount,
                statement,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(sid::site_setup::RecordedAdmissions {
        organization,
        site,
        entries,
    })
}

/// The site as an administrator reads it.
fn view(site: Participant) -> wire::FederationSite {
    wire::FederationSite {
        organization: Some(
            sid_core::models::OrgId::from_uuid(site.organization)
                .map(Into::into)
                .unwrap_or_default(),
        ),
        site: site.site.to_string(),
        mounts: site.mounts.iter().map(Mount::to_string).collect(),
    }
}

/// gRPC service for the installation's enrollment as a site.
pub struct FederationSiteServiceImpl {
    site: Arc<FederationSite>,
    tokens: Arc<TokenVerifier>,
    revocation: Arc<RevocationCache>,
}

impl FederationSiteServiceImpl {
    pub fn new(
        site: Arc<FederationSite>,
        tokens: Arc<TokenVerifier>,
        revocation: Arc<RevocationCache>,
    ) -> Self {
        Self {
            site,
            tokens,
            revocation,
        }
    }

    /// The authenticated administrator.
    async fn admin<T>(&self, request: &Request<T>) -> Result<Caller, Status> {
        let caller = authenticate(request, &self.tokens, &self.revocation).await?;
        caller.require_admin().map_err(|e| e.into_status())?;
        Ok(caller)
    }
}

#[tonic::async_trait]
impl FederationSiteService for FederationSiteServiceImpl {
    async fn prepare_site_enrollment(
        &self,
        request: Request<wire::PrepareSiteEnrollmentRequest>,
    ) -> Result<Response<wire::SiteEnrollmentRequest>, Status> {
        let caller = self.admin(&request).await?;
        let prepared = self
            .site
            .enrollment_request(&caller)
            .await
            .map_err(refusal)?;
        Ok(Response::new(wire::SiteEnrollmentRequest {
            public_key: prepared.public_key,
            key_record: prepared.key_record,
            mounts: prepared.mounts.iter().map(Mount::to_string).collect(),
        }))
    }

    async fn hold_site_certificate(
        &self,
        request: Request<wire::HoldSiteCertificateRequest>,
    ) -> Result<Response<wire::FederationSite>, Status> {
        let caller = self.admin(&request).await?;
        let held = request.into_inner();
        let held_site = match held.admission_reference {
            None => self.site.hold(&caller, held.certificate, held.chain).await,
            Some(reference) => {
                let recorded = recorded_admissions(reference)
                    .map_err(|reason| invalid_field("admission_reference", reason))?;
                self.site
                    .hold_with_platform_record(&caller, held.certificate, held.chain, recorded)
                    .await
            }
        };
        held_site
            .map(|site| Response::new(view(site)))
            .map_err(refusal)
    }

    async fn get_federation_site(
        &self,
        request: Request<wire::GetFederationSiteRequest>,
    ) -> Result<Response<wire::FederationSiteState>, Status> {
        let caller = self.admin(&request).await?;
        self.site
            .enrolled(&caller)
            .await
            .map(|site| {
                Response::new(wire::FederationSiteState {
                    site: site.map(view),
                })
            })
            .map_err(refusal)
    }

    async fn sign_site_admission(
        &self,
        request: Request<wire::SignSiteAdmissionRequest>,
    ) -> Result<Response<wire::SiteAdmission>, Status> {
        let caller = self.admin(&request).await?;
        let mount = Mount::parse(&request.get_ref().mount)
            .ok_or_else(|| invalid_field("mount", "an https address without query or fragment"))?;
        self.site
            .admission(&caller, &mount)
            .await
            .map(|statement| Response::new(wire::SiteAdmission { statement }))
            .map_err(refusal)
    }
}
