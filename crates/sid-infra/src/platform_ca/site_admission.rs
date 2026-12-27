// SPDX-License-Identifier: AGPL-3.0-only
//! The transport of a site's admission statements to the platform this
//! build was made for: `sid.v1.federation.SiteAdmissionService`.

use sid_plugin::site_admission::{AdmissionPublisher, PublishError, Published};
use sid_proto::sid::v1::federation::PublishSiteAdmissionRequest;
use sid_proto::sid::v1::federation::site_admission_service_client::SiteAdmissionServiceClient;

use super::{PublicationError, build_platform};
use crate::grpc_error::ErrorReason;
use crate::peer::{CallFailure, MAX_ANSWER, Peers, failure};

/// The platform this build names, taking statements.
pub struct PlatformAdmissions {
    peers: Peers,
    platform: url::Url,
}

impl PlatformAdmissions {
    /// The platform this build was made for, called over `peers`; `None`
    /// for a build made for none, which has nobody to tell.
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

    /// The origin of the platform the statements go to.
    pub fn platform(&self) -> &url::Url {
        &self.platform
    }
}

/// How a publication that `failed` reads. Another statement standing in this
/// one's place is an outcome, not a failure.
fn outcome(failed: CallFailure) -> Result<Published, PublishError> {
    match failed {
        CallFailure::Refused { reason }
            if reason == ErrorReason::SiteAdmissionSuperseded.as_str() =>
        {
            Ok(Published::Superseded)
        }
        CallFailure::Refused { reason }
            if reason == ErrorReason::SiteAdmissionRevisionConflict.as_str() =>
        {
            Ok(Published::RevisionConflict)
        }
        CallFailure::Refused { reason } => Err(PublishError::Refused(reason)),
        // Publishing the same statement again changes nothing, so one whose
        // answer was lost is asked again as one never sent.
        away @ (CallFailure::NotSent(_) | CallFailure::Uncertain(_)) => {
            Err(PublishError::Unavailable(away.to_string()))
        }
    }
}

#[async_trait::async_trait]
impl AdmissionPublisher for PlatformAdmissions {
    async fn publish(&self, statement: &[u8]) -> Result<Published, PublishError> {
        let peer = self
            .peers
            .at(self.platform.as_str())
            .map_err(|e| PublishError::Unavailable(e.to_string()))?;
        SiteAdmissionServiceClient::with_origin(peer.channel(), peer.origin())
            .max_decoding_message_size(MAX_ANSWER)
            .publish_site_admission(PublishSiteAdmissionRequest {
                statement: statement.to_vec(),
            })
            .await
            .map(|_| Published::Held)
            .or_else(|status| outcome(failure(&status)))
    }
}

#[cfg(test)]
mod tests;
