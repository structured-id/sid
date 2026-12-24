// SPDX-License-Identifier: AGPL-3.0-only
//! Another installation asks whether the fields it was given of one of this
//! installation's own Profiles still hold.
//!
//! In plain words: a user signed in elsewhere with the account they have
//! here, and allowed that installation to receive their name. It now asks
//! whether the name it keeps is still right. Before anything is compared,
//! this module decides whether it may ask: the question is signed by an
//! enrolled site, the client it names is registered here now for exactly
//! that site, the account is known there under the identifier it names, and
//! the user's consent to that client still stands. The owner of the
//! account's evidence then compares ([`OwnPresentations::freshness_of`]).
//!
//! Every refusal reads alike to the caller: which check failed would tell of
//! accounts, consents or clients it does not know.

use std::time::SystemTime;

use sid_core::models::consent::ClaimRequest;
use sid_core::models::{BindingId, OrgId, ProfileId};
use sid_fed::claim_freshness::{CopyFreshness, FreshnessRequest};

use super::{OAuth, OAuthError, PresentationRefused, SiteDisclosure};

/// An admitted question about the copy a recipient holds, asked of the owner
/// of the Profile's evidence.
#[derive(Debug, Clone, Copy)]
pub struct FreshnessQuery<'a> {
    /// The Profile whose Binding the question names.
    pub profile: ProfileId,
    /// The organization that asks.
    pub recipient: OrgId,
    /// What the holder's consent to the asking client gives for exactly the
    /// claims asked about, as it stands now.
    pub disclosure: &'a SiteDisclosure,
    /// The verified question, naming the copy by its digest.
    pub request: &'a FreshnessRequest,
    /// The time the copy is checked at.
    pub at: SystemTime,
}

/// Why a question is not answered.
#[derive(Debug, thiserror::Error)]
pub enum FreshnessRefused {
    /// The caller may not ask this. What failed goes to the log only.
    #[error("the question is not permitted")]
    NotPermitted,
    /// It cannot be decided now: what the caller holds is neither confirmed
    /// nor stale.
    #[error("{what} unavailable: {cause}")]
    Unavailable { what: &'static str, cause: String },
}

fn refused(check: &'static str) -> FreshnessRefused {
    tracing::info!(check, "a claim freshness question is refused");
    FreshnessRefused::NotPermitted
}

fn unavailable(what: &'static str, cause: impl std::fmt::Display) -> FreshnessRefused {
    FreshnessRefused::Unavailable {
        what,
        cause: cause.to_string(),
    }
}

impl OAuth {
    /// Whether this installation answers for its own Profiles' fields at
    /// other organizations at all.
    pub fn answers_claim_freshness(&self) -> bool {
        self.presentations.is_some() && self.site_evidence.is_some()
    }

    /// What the signed question `jws`, sent to the issuer `issuer_handle`
    /// names, is answered. Nothing is stored or changed.
    pub async fn claim_freshness(
        &self,
        issuer_handle: &str,
        jws: &[u8],
        at: SystemTime,
    ) -> Result<CopyFreshness, FreshnessRefused> {
        let (Some(presentations), Some(identities)) = (&self.presentations, &self.site_evidence)
        else {
            return Err(refused("this installation answers no questions"));
        };
        let store = |e: sid_core::Error| unavailable("claim freshness evidence", e);
        let policy = crate::login_settings::in_force(self.storage.as_ref())
            .await
            .map_err(store)?
            .status_policy;
        let verified = identities
            .accept_freshness_request(jws, &policy, at)
            .await
            .map_err(|e| {
                if e.undecided() {
                    unavailable("site certificate status", e)
                } else {
                    tracing::info!(error = %e, "a claim freshness question is not authentic");
                    FreshnessRefused::NotPermitted
                }
            })?;
        let (request, participant) = (&verified.request, &verified.participant);

        // The client is this issuer's, registered now for exactly the site
        // that signed: a site keeps its key after its client is withdrawn.
        let client = self
            .storage
            .get_oauth2_client(&request.client_id)
            .await
            .map_err(store)?
            .ok_or_else(|| refused("client"))?;
        let issuer = self
            .routed_issuer(issuer_handle)
            .await
            .map_err(store)?
            .filter(|issuer| issuer.serves(client.org_id) && issuer.canonical_url == request.issuer)
            .ok_or_else(|| refused("issuer"))?;
        if !client.active || issuer.recipient_org == self.installation_org {
            return Err(refused("client"));
        }
        super::authorization::site_admission(&client)
            .filter(|admission| {
                admission.recipient_org == participant.organization
                    && admission.site == participant.site
            })
            .ok_or_else(|| refused("site"))?;
        self.check_site_evidence(&client)
            .await
            .map_err(|e| match e {
                OAuthError::ClientRefused => refused("site admission"),
                other => unavailable("site certificate status", other),
            })?;

        // The Binding is the one allocated for that organization.
        let scope = sid_authn::subject::binding_scope(&client).map_err(store)?;
        let id = BindingId::from_uuid(request.binding).map_err(|_| refused("binding"))?;
        let binding = self
            .storage
            .service_binding_by_id(id)
            .await
            .map_err(store)?
            .filter(|binding| binding.scope == scope)
            .ok_or_else(|| refused("binding"))?;
        let profile = binding.profile_id;
        if self
            .held_back_abroad(issuer.recipient_org, profile)
            .await
            .map_err(store)?
        {
            return Err(refused("account"));
        }

        // The holder's consent to this very client, as it stands now, for no
        // more than it covers.
        let consent = self
            .storage
            .get_consent_by_client(profile, &client.client_id)
            .await
            .map_err(store)?
            .filter(|consent| consent.status.is_active())
            .ok_or_else(|| refused("consent"))?;
        let claims: Vec<ClaimRequest> = request.claims.iter().map(Into::into).collect();
        let disclosure = Self::site_disclosure(Some(&consent), &client.client_id, &claims, true)
            .ok()
            .flatten()
            .ok_or_else(|| refused("claims"))?;

        presentations
            .freshness_of(FreshnessQuery {
                profile,
                recipient: issuer.recipient_org,
                disclosure: &disclosure,
                request,
                at,
            })
            .await
            .map_err(|e| match e {
                PresentationRefused::Denied(reason) => {
                    tracing::info!(%reason, "a claim freshness question is refused");
                    FreshnessRefused::NotPermitted
                }
                PresentationRefused::Unavailable(cause) => {
                    unavailable("claim freshness evidence", cause)
                }
            })
    }
}
