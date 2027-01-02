// SPDX-License-Identifier: AGPL-3.0-only
//! The transport of a site's invitation notices to the platform this build
//! was made for, the authority of global usernames:
//! `sid.v1.federation.InvitationNoticeService`.

use sid_plugin::invitation_notice::{NoticeError, NoticeTransport};
use sid_proto::sid::v1::federation::NotifyInvitationRequest;
use sid_proto::sid::v1::federation::invitation_notice_service_client::InvitationNoticeServiceClient;

use super::{PublicationError, build_platform};
use crate::peer::{CallFailure, MAX_ANSWER, Peers, failure};

/// The platform this build names, taking invitation notices.
pub struct PlatformNotices {
    peers: Peers,
    platform: url::Url,
}

impl PlatformNotices {
    /// The platform this build was made for, called over `peers`; `None`
    /// for a build made for none, which reaches no global username.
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

#[async_trait::async_trait]
impl NoticeTransport for PlatformNotices {
    async fn notify(&self, notice: &[u8]) -> Result<Vec<u8>, NoticeError> {
        hand_over(&self.peers, self.platform.as_str(), notice).await
    }
}

/// Hand `notice` to the installation at `address`; the receipt it answered.
pub(super) async fn hand_over(
    peers: &Peers,
    address: &str,
    notice: &[u8],
) -> Result<Vec<u8>, NoticeError> {
    let peer = peers
        .at(address)
        .map_err(|e| NoticeError::Unavailable(e.to_string()))?;
    InvitationNoticeServiceClient::with_origin(peer.channel(), peer.origin())
        .max_decoding_message_size(MAX_ANSWER)
        .notify_invitation(NotifyInvitationRequest {
            issuer_handle: peer.issuer_handle(),
            notice: notice.to_vec(),
        })
        .await
        .map(|answered| answered.into_inner().receipt)
        .map_err(|status| match failure(&status) {
            CallFailure::Refused { reason } => NoticeError::Refused(reason),
            away @ (CallFailure::NotSent(_) | CallFailure::Uncertain(_)) => {
                NoticeError::Unavailable(away.to_string())
            }
        })
}

#[cfg(test)]
mod tests;
