// SPDX-License-Identifier: AGPL-3.0-only
//! Asking the issuer of a federated identity whether the fields received
//! from it still hold
//! (`sid.v1.federation.ClaimFreshnessService.CheckClaimFreshness`): the
//! host's transport to the issuer an entry connection names.
//!
//! The question authenticates itself; the transport carries it and reports
//! what the issuer answered. What that answer may be relied on for is
//! decided by whoever asked.

use async_trait::async_trait;

/// What the asked issuer says of one disclosed claim; a fact that was not
/// disclosed has no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimFact {
    pub name: String,
    /// The disclosed value is still the field's.
    pub value_current: Option<bool>,
    /// The disclosed confirmation still stands.
    pub confirmation_current: Option<bool>,
}

/// How the asked issuer answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreshnessAnswer {
    /// It answers as the source of the fields: the copy is the approved
    /// answer, and this stands of each claim it discloses.
    Facts(Vec<ClaimFact>),
    /// The copy named is not the approved answer.
    NotTheApprovedCopy,
    /// Another installation's own signed answer, as received: nothing of it
    /// is verified.
    Signed(SignedFreshness),
}

/// A source's signed answer with the certificates that come beside it (DER).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFreshness {
    /// The `sid-claim-freshness-result+jws`.
    pub statement: Vec<u8>,
    /// The signer's certificate, then those above it.
    pub signer: Vec<Vec<u8>>,
    /// The source installation's participant certificate, then those above
    /// it; empty when it holds none.
    pub source_site: Vec<Vec<u8>>,
}

/// Why there is no answer: what is held is then neither confirmed nor stale.
#[derive(Debug, thiserror::Error)]
pub enum FreshnessCheckError {
    /// The issuer did not answer or cannot decide now.
    #[error("the issuer is unavailable: {0}")]
    Unavailable(String),
    /// The issuer refused the question.
    #[error("the issuer refused the question: {0}")]
    Refused(String),
}

/// The transport of an installation's questions to an issuer.
#[async_trait]
pub trait ClaimFreshnessTransport: Send + Sync {
    /// Ask the issuer whose exact identifier is `issuer` the question
    /// `request` (a `sid-claim-freshness-request+jws`, as signed).
    async fn check(
        &self,
        issuer: &url::Url,
        request: &[u8],
    ) -> Result<FreshnessAnswer, FreshnessCheckError>;
}
