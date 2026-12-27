// SPDX-License-Identifier: AGPL-3.0-only
//! The transport of a site's registration invitations to the platform this
//! build was made for: `sid.v1.federation.RegistrationInvitationService`.
//!
//! An admission's address must be the platform's own: the site sends its
//! visitor nowhere else.

use sid_plugin::registration_invitation::{InvitationError, InvitationTransport};
use sid_proto::sid::v1::federation::AdmitRegistrationInvitationRequest;
use sid_proto::sid::v1::federation::registration_invitation_service_client::RegistrationInvitationServiceClient;

use super::{PublicationError, build_platform};
use crate::peer::{CallFailure, MAX_ANSWER, Peers, failure};

/// The platform this build names, taking invitations.
pub struct PlatformInvitations {
    peers: Peers,
    platform: url::Url,
}

impl PlatformInvitations {
    /// The platform this build was made for, called over `peers`; `None`
    /// for a build made for none, which invites nobody.
    pub fn of_build(peers: &Peers) -> Result<Option<Self>, PublicationError> {
        Ok(build_platform()?.map(|platform| Self::at(platform, peers)))
    }

    /// The platform whose public origin is `platform`.
    pub fn at(platform: url::Url, peers: &Peers) -> Self {
        Self {
            peers: peers.clone(),
            platform,
        }
    }
}

/// The address the platform at `platform` answered to send the visitor to:
/// one on its own origin, whose scheme is part of it.
fn continuation(platform: &url::Url, answered: &str) -> Result<url::Url, InvitationError> {
    let address = url::Url::parse(answered)
        .map_err(|_| InvitationError::Unavailable("an answer without its address".into()))?;
    if address.origin() != platform.origin() {
        return Err(InvitationError::Refused(
            "the answer names an address outside the platform".into(),
        ));
    }
    Ok(address)
}

/// How an invitation that `failed` reads. The platform decides one
/// invitation once, so one whose answer was lost may be handed over again.
fn refusal(failed: CallFailure) -> InvitationError {
    match failed {
        CallFailure::Refused { reason } => InvitationError::Refused(reason),
        away @ (CallFailure::NotSent(_) | CallFailure::Uncertain(_)) => {
            InvitationError::Unavailable(away.to_string())
        }
    }
}

#[async_trait::async_trait]
impl InvitationTransport for PlatformInvitations {
    async fn admit(&self, invitation: &[u8]) -> Result<url::Url, InvitationError> {
        let peer = self
            .peers
            .at(self.platform.as_str())
            .map_err(|e| InvitationError::Unavailable(e.to_string()))?;
        let admitted =
            RegistrationInvitationServiceClient::with_origin(peer.channel(), peer.origin())
                .max_decoding_message_size(MAX_ANSWER)
                .admit_registration_invitation(AdmitRegistrationInvitationRequest {
                    invitation: invitation.to_vec(),
                })
                .await
                .map_err(|status| refusal(failure(&status)))?;
        continuation(&self.platform, &admitted.into_inner().continue_at)
    }
}

#[cfg(test)]
mod tests;
