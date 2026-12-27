// SPDX-License-Identifier: AGPL-3.0-only
//! The transport of a site's invitation requests to the platform this build
//! was made for: `sid.v1.federation.RegistrationInvitationService`.
//!
//! An invitation's link must be the platform's own: the site sends its
//! visitor nowhere else.

use sid_plugin::registration_invitation::{InvitationError, InvitationTransport, IssuedInvitation};
use sid_proto::sid::v1::federation::registration_invitation_service_client::RegistrationInvitationServiceClient;
use sid_proto::sid::v1::federation::{
    IssueRegistrationInvitationRequest, IssuedRegistrationInvitation,
};
use tonic::Status;

use super::{PublicationError, build_platform};
use crate::grpc_error::{ErrorReason, extract_error_info};
use crate::peer::{CallFailure, MAX_ANSWER, Peers, failure};

/// The platform this build names, issuing invitations.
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

/// The invitation the platform at `platform` answered: a link on its own
/// origin, whose scheme is part of it, and its end.
fn issued(
    platform: &url::Url,
    answered: IssuedRegistrationInvitation,
) -> Result<IssuedInvitation, InvitationError> {
    let link = url::Url::parse(&answered.link)
        .map_err(|_| InvitationError::Unavailable("an answer without its link".into()))?;
    if link.origin() != platform.origin() {
        return Err(InvitationError::Refused(
            "the answer names an address outside the platform".into(),
        ));
    }
    let expires_at = answered
        .expires_at
        .as_ref()
        .and_then(sid_proto::time::from_proto)
        .ok_or_else(|| InvitationError::Unavailable("an answer without the link's end".into()))?;
    Ok(IssuedInvitation { link, expires_at })
}

/// How the refused call `status` reads. An exhausted allowance and an ended
/// invitation are the platform's decisions, each with its own reason; an
/// overloaded platform states neither. The platform issues one invitation per
/// request reference, so a request whose answer was lost may be handed over
/// again.
fn refusal(status: &Status) -> InvitationError {
    let reason = extract_error_info(status).map(|(reason, _, _)| reason);
    match reason.as_deref() {
        Some(reason) if reason == ErrorReason::QuotaExceeded.as_str() => InvitationError::Exhausted,
        Some(reason) if reason == ErrorReason::InvalidState.as_str() => InvitationError::Ended,
        _ => match failure(status) {
            CallFailure::Refused { reason } => InvitationError::Refused(reason),
            away @ (CallFailure::NotSent(_) | CallFailure::Uncertain(_)) => {
                InvitationError::Unavailable(away.to_string())
            }
        },
    }
}

#[async_trait::async_trait]
impl InvitationTransport for PlatformInvitations {
    async fn issue(&self, request: &[u8]) -> Result<IssuedInvitation, InvitationError> {
        let peer = self
            .peers
            .at(self.platform.as_str())
            .map_err(|e| InvitationError::Unavailable(e.to_string()))?;
        let answered =
            RegistrationInvitationServiceClient::with_origin(peer.channel(), peer.origin())
                .max_decoding_message_size(MAX_ANSWER)
                .issue_registration_invitation(IssueRegistrationInvitationRequest {
                    request: request.to_vec(),
                })
                .await
                .map_err(|status| refusal(&status))?;
        issued(&self.platform, answered.into_inner())
    }
}

#[cfg(test)]
mod tests;
