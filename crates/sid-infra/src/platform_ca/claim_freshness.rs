// SPDX-License-Identifier: AGPL-3.0-only
//! The transport of an installation's claim freshness questions to an
//! issuer: `POST {issuer}/federation/claim-freshness`
//! (`sid.v1.federation.ClaimFreshnessService.CheckClaimFreshness`, its
//! proto3 JSON mapping), below the issuer's own path.
//!
//! It follows no redirect and bounds the time and the size of an answer.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use prost::Message;
use sid_plugin::claim_freshness::{
    ClaimFact, ClaimFreshnessTransport, FreshnessAnswer, FreshnessCheckError, SignedFreshness,
};
use sid_proto::sid::v1::federation as wire;
use sid_proto::sid::v1::federation::CheckClaimFreshnessResponse;
use sid_proto::sid::v1::federation::check_claim_freshness_response::Answer;

use super::site_admission::refusal_reason;
use super::{CONNECT_TIMEOUT, MAX_BODY, PublicationError, TIMEOUT, below_issuer};

/// Where below an issuer its questions are answered.
const CHECK_PATH: &str = "federation/claim-freshness";
/// The proto file the answer is defined in, and the answer's message.
const FILE: &str = "sid/v1/federation/claim_freshness.proto";
const MESSAGE: &str = "sid.v1.federation.CheckClaimFreshnessResponse";

/// Issuers asked over HTTPS.
pub struct IssuerClaimFreshness {
    client: reqwest::Client,
    message: prost_reflect::MessageDescriptor,
}

impl IssuerClaimFreshness {
    pub fn new() -> Result<Self, PublicationError> {
        let client = sid_plugin::client_builder()
            .map_err(|e| PublicationError::Client(e.to_string()))?
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TIMEOUT)
            .build()
            .map_err(|e| PublicationError::Client(e.to_string()))?;
        Ok(Self {
            client,
            message: answer_message()?,
        })
    }
}

/// The descriptor of the answer's message.
fn answer_message() -> Result<prost_reflect::MessageDescriptor, PublicationError> {
    prost_reflect::DescriptorPool::decode(
        sid_proto::descriptor_set_of(|file| file == FILE).as_slice(),
    )
    .map_err(|e| PublicationError::Malformed(e.to_string()))?
    .get_message_by_name(MESSAGE)
    .ok_or_else(|| PublicationError::Malformed(format!("no {MESSAGE} descriptor")))
}

/// The answer the JSON `body` states; none when it is not one.
fn read(message: &prost_reflect::MessageDescriptor, body: &[u8]) -> Option<FreshnessAnswer> {
    let mut json = serde_json::Deserializer::from_slice(body);
    let read = prost_reflect::DynamicMessage::deserialize(message.clone(), &mut json).ok()?;
    json.end().ok()?;
    let wire = CheckClaimFreshnessResponse::decode(read.encode_to_vec().as_slice()).ok()?;
    Some(match wire.answer? {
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
#[cfg(feature = "grpc")]
pub fn refusal(refused: sid_plugin::claim_freshness::FreshnessRefused) -> tonic::Status {
    use crate::grpc_error::refuse::dependency_unavailable;
    use crate::grpc_error::{ApiError, ErrorReason};
    use sid_plugin::claim_freshness::FreshnessRefused;
    match refused {
        FreshnessRefused::NotPermitted => {
            ApiError::new(ErrorReason::ClaimFreshnessNotPermitted, refused.to_string()).into()
        }
        FreshnessRefused::Unavailable { what, cause } => dependency_unavailable(what, cause),
    }
}

/// How the issuer's answer of `status` with `body` reads.
fn answer(
    message: &prost_reflect::MessageDescriptor,
    status: reqwest::StatusCode,
    body: &[u8],
) -> Result<FreshnessAnswer, FreshnessCheckError> {
    if status.is_success() {
        return read(message, body)
            .ok_or_else(|| FreshnessCheckError::Unavailable("an answer that is none".into()));
    }
    let described = format!(
        "{} {}",
        status.as_u16(),
        refusal_reason(body)
            .as_deref()
            .unwrap_or("without a reason")
    );
    // An issuer that does not answer, is overloaded or does not serve the
    // route may be asked again; a refusal of the question is final.
    if status.is_server_error()
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::NOT_FOUND
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
    {
        Err(FreshnessCheckError::Unavailable(described))
    } else {
        Err(FreshnessCheckError::Refused(described))
    }
}

#[async_trait::async_trait]
impl ClaimFreshnessTransport for IssuerClaimFreshness {
    async fn check(
        &self,
        issuer: &url::Url,
        request: &[u8],
    ) -> Result<FreshnessAnswer, FreshnessCheckError> {
        let endpoint = below_issuer(issuer, CHECK_PATH)
            .map_err(|e| FreshnessCheckError::Refused(e.to_string()))?;
        let unavailable = |e: reqwest::Error| FreshnessCheckError::Unavailable(e.to_string());
        let mut response = self
            .client
            .post(endpoint)
            .json(&serde_json::json!({ "request": STANDARD.encode(request) }))
            .send()
            .await
            .map_err(unavailable)?;
        let status = response.status();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(unavailable)? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(FreshnessCheckError::Unavailable(format!(
                    "an answer larger than {MAX_BODY} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        answer(&self.message, status, &body)
    }
}

#[cfg(test)]
mod tests;
