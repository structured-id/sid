// SPDX-License-Identifier: AGPL-3.0-only
//! The organization's own use of its applications: whether an application is
//! one the installation's organization operates itself, and what a session
//! authorized on that ground is released.
//!
//! In plain words: signing in to an application of the user's own
//! organization asks for no consent to the profile fields the application
//! needs. An administrator states which applications those are; a client never
//! says it of itself. The statement is read again whenever tokens are issued
//! or a field is released, so withdrawing it takes effect at the next one,
//! and what the user decided on their own stays valid without it.

use sid_authn::target::Target;
use sid_core::Error as SidError;
use sid_core::models::consent::ReleasedClaim;
use sid_core::models::own_use::OwnUse;
use sid_core::models::{ClaimGrant, OAuth2Client, OidcIssuer, ProfileId, ResourceId};

use super::OAuth;

/// The use of `client`'s sign-in for `resource`, as an outside identity's
/// kept decisions name it.
pub(super) fn use_of(client_id: &str, resource: ResourceId) -> [u8; 32] {
    crate::federated_admission::use_scope(client_id, Some(&resource.to_string()))
}

impl OAuth {
    /// Whether this installation's organization operates both `client`'s
    /// application and the one `target` belongs to. `issuer`'s own UserInfo
    /// endpoint needs no application (OIDC Core 1.0 §5.3); any other
    /// resource without one does not qualify.
    pub(super) async fn organization_operates(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
        target: &Target,
    ) -> Result<bool, SidError> {
        let own_target = target.operated_by_organization()
            || target.audience().as_str()
                == sid_authn::issuer::userinfo_endpoint(&issuer.canonical_url);
        Ok(own_target && self.organization_operates_client(issuer, client).await?)
    }

    /// Whether this installation's organization operates `client`'s
    /// application, `issuer` being its own issuer. Another organization's
    /// federation site never qualifies, whatever its application states.
    pub(super) async fn organization_operates_client(
        &self,
        issuer: &OidcIssuer,
        client: &OAuth2Client,
    ) -> Result<bool, SidError> {
        if client.participant_admission.is_some() || issuer.recipient_org != self.installation_org {
            return Ok(false);
        }
        Ok(self
            .storage
            .get_application(client.application_id)
            .await?
            .is_some_and(|app| app.operated_by_organization))
    }

    /// What `profile` releases to `client_id` now. With `own`, an
    /// authorization of the organization's own use that still stands and the
    /// resource it is for: the fields it covers, as they are now. Otherwise
    /// the holder's consent alone: its approved values (a subscribed one as
    /// last delivered), never the current Profile.
    pub(super) async fn released_claims(
        &self,
        profile: ProfileId,
        client_id: &str,
        own: Option<(OwnUse, ResourceId)>,
    ) -> Result<Vec<ReleasedClaim>, SidError> {
        if let Some((own, resource)) = own {
            let values = self.current_values(profile).await?;
            return Ok(own.released(&values, use_of(client_id, resource)));
        }
        Ok(self
            .held_disclosure(profile, client_id)
            .await?
            .filter(|consent| consent.status.is_active())
            .map(|consent| consent.grants)
            .unwrap_or_default()
            .into_iter()
            .filter_map(ClaimGrant::released)
            .collect())
    }
}
