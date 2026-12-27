// SPDX-License-Identifier: AGPL-3.0-only
//! The transport of an installation's claim freshness questions to an
//! issuer, `sid.v1.federation.ClaimFreshnessService`, at the issuer's own
//! path; and the same answers as an issuer sends them.

use sid_plugin::claim_freshness::{
    ClaimFact, ClaimFreshnessTransport, FreshnessAnswer, FreshnessCheckError, FreshnessRefused,
    SignedFreshness,
};
use sid_proto::sid::v1::federation as wire;
use sid_proto::sid::v1::federation::check_claim_freshness_response::Answer;
use sid_proto::sid::v1::federation::claim_freshness_service_client::ClaimFreshnessServiceClient;
use sid_proto::sid::v1::federation::{CheckClaimFreshnessRequest, CheckClaimFreshnessResponse};

use crate::grpc_error::refuse::dependency_unavailable;
use crate::grpc_error::{ApiError, ErrorReason};
use crate::peer::{CallFailure, MAX_ANSWER, PeerError, Peers, failure};

/// Issuers asked over native gRPC.
pub struct IssuerClaimFreshness {
    peers: Peers,
}

impl IssuerClaimFreshness {
    pub fn new(peers: &Peers) -> Self {
        Self {
            peers: peers.clone(),
        }
    }
}

/// The answer `response` states; none when it states none.
fn read(response: CheckClaimFreshnessResponse) -> Option<FreshnessAnswer> {
    Some(match response.answer? {
        Answer::Facts(facts) => FreshnessAnswer::Facts(
            facts
                .claims
                .into_iter()
                .map(|fact| ClaimFact {
                    name: fact.name,
                    value_current: fact.value_current,
                    confirmation_current: fact.confirmation_current,
                })
                .collect(),
        ),
        Answer::NotTheApprovedCopy(_) => FreshnessAnswer::NotTheApprovedCopy,
        Answer::Signed(signed) => FreshnessAnswer::Signed(SignedFreshness {
            statement: signed.statement,
            signer: signed.signer,
            source_site: signed.source_site,
        }),
    })
}

/// `answer` as an issuer sends it: the inverse of what
/// [`IssuerClaimFreshness`] reads.
pub fn response(answer: FreshnessAnswer) -> CheckClaimFreshnessResponse {
    let answer = match answer {
        FreshnessAnswer::NotTheApprovedCopy => Answer::NotTheApprovedCopy(()),
        FreshnessAnswer::Facts(facts) => Answer::Facts(wire::ClaimFacts {
            claims: facts
                .into_iter()
                .map(|fact| wire::ClaimFact {
                    name: fact.name,
                    value_current: fact.value_current,
                    confirmation_current: fact.confirmation_current,
                })
                .collect(),
        }),
        FreshnessAnswer::Signed(signed) => Answer::Signed(wire::SignedClaimFreshness {
            statement: signed.statement,
            signer: signed.signer,
            source_site: signed.source_site,
        }),
    };
    CheckClaimFreshnessResponse {
        answer: Some(answer),
    }
}

/// The status an issuer, or a source a question is relayed to, refuses it
/// with; what failed is never told.
pub fn refusal(refused: FreshnessRefused) -> tonic::Status {
    match refused {
        FreshnessRefused::NotPermitted => {
            ApiError::new(ErrorReason::ClaimFreshnessNotPermitted, refused.to_string()).into()
        }
        FreshnessRefused::Unavailable { what, cause } => dependency_unavailable(what, cause),
    }
}

#[async_trait::async_trait]
impl ClaimFreshnessTransport for IssuerClaimFreshness {
    async fn check(
        &self,
        issuer: &url::Url,
        request: &[u8],
    ) -> Result<FreshnessAnswer, FreshnessCheckError> {
        let peer = self.peers.at(issuer.as_str()).map_err(|e| match e {
            PeerError::Address(_) => FreshnessCheckError::Refused(e.to_string()),
            PeerError::ProviderNotSelected | PeerError::Channel(_) => {
                FreshnessCheckError::Unavailable(e.to_string())
            }
        })?;
        let answered = ClaimFreshnessServiceClient::with_origin(peer.channel(), peer.origin())
            .max_decoding_message_size(MAX_ANSWER)
            .check_claim_freshness(CheckClaimFreshnessRequest {
                issuer_handle: peer.issuer_handle(),
                request: request.to_vec(),
            })
            .await;
        match answered {
            Ok(response) => read(response.into_inner())
                .ok_or_else(|| FreshnessCheckError::Unavailable("an answer that is none".into())),
            Err(status) => Err(match failure(&status) {
                CallFailure::Refused { reason } => FreshnessCheckError::Refused(reason),
                // The question only reads: it may be asked again whether or
                // not the issuer saw it.
                away @ (CallFailure::NotSent(_) | CallFailure::Uncertain(_)) => {
                    FreshnessCheckError::Unavailable(away.to_string())
                }
            }),
        }
    }
}

#[cfg(test)]
mod tests;
