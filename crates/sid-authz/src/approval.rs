// SPDX-License-Identifier: AGPL-3.0-only
//! CE Approval Engine — unified threshold-based approval.
//!
//! CE supports 1-step approval with three strategies:
//! - Single: exactly 1 approval from any approver.
//! - Threshold: m-of-n approvers must approve.
//! - Unanimous: all approvers must approve.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use sid_core::models::ProfileId;

/// Unique identifier for an approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApprovalId(pub Uuid);

impl ApprovalId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for ApprovalId {
    fn default() -> Self {
        Self::new()
    }
}

/// Policy type — what kind of action requires approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPolicyType {
    /// Role or permission access request.
    AccessRequest,
    /// Grant a role with TTL.
    TemporaryRole,
}

impl ApprovalPolicyType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AccessRequest => "access_request",
            Self::TemporaryRole => "temporary_role",
        }
    }
}

impl std::fmt::Display for ApprovalPolicyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Approval strategy — how many approvals are needed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStrategy {
    /// Exactly 1 approval from any designated approver.
    Single,
    /// m-of-n: at least `required` approvals needed.
    Threshold { required: u32 },
    /// All designated approvers must approve.
    Unanimous,
}

impl ApprovalStrategy {
    /// Calculate how many approvals are needed given the total number of approvers.
    pub fn required_count(&self, total_approvers: u32) -> u32 {
        match self {
            Self::Single => 1,
            Self::Threshold { required } => *required,
            Self::Unanimous => total_approvers,
        }
    }
}

/// Status of an approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalStatus {
    /// Awaiting approvals.
    Pending,
    /// Enough approvals received — action authorized.
    Approved,
    /// Denied by an approver (CE: any denial = denied).
    Denied,
    /// Timed out without enough approvals.
    Expired,
}

impl ApprovalStatus {
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// An individual vote (approval or denial) from one approver.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalVote {
    /// Who voted.
    pub approver_id: ProfileId,
    /// Approve or deny.
    pub decision: VoteDecision,
    /// Optional comment.
    pub comment: Option<String>,
    /// When the vote was cast.
    pub voted_at: Timestamp,
}

/// Individual vote decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VoteDecision {
    Approve,
    Deny,
}

/// CE approval request — tracks votes and computes outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: ApprovalId,
    /// What kind of action requires approval.
    pub policy_type: ApprovalPolicyType,
    /// How many approvals are needed.
    pub strategy: ApprovalStrategy,
    /// Who can approve (profile IDs).
    pub designated_approvers: Vec<ProfileId>,
    /// Who initiated the request.
    pub requester_id: ProfileId,
    /// Votes cast so far.
    pub votes: Vec<ApprovalVote>,
    /// Current status (computed from votes + strategy).
    pub status: ApprovalStatus,
    /// Created timestamp.
    pub created_at: Timestamp,
    /// Request timeout.
    pub expires_at: Option<Timestamp>,
}

impl ApprovalRequest {
    /// Create a new approval request.
    pub fn new(
        policy_type: ApprovalPolicyType,
        strategy: ApprovalStrategy,
        designated_approvers: Vec<ProfileId>,
        requester_id: ProfileId,
    ) -> Self {
        Self {
            id: ApprovalId::new(),
            policy_type,
            strategy,
            designated_approvers,
            requester_id,
            votes: Vec::new(),
            status: ApprovalStatus::Pending,
            created_at: Timestamp::now(),
            expires_at: None,
        }
    }

    /// Cast a vote on this approval request.
    ///
    /// Returns the updated status. Errors if:
    /// - Request is not pending.
    /// - Approver is not in the designated list.
    /// - Approver has already voted.
    pub fn vote(
        &mut self,
        approver_id: ProfileId,
        decision: VoteDecision,
        comment: Option<String>,
    ) -> Result<ApprovalStatus, ApprovalError> {
        if self.status != ApprovalStatus::Pending {
            return Err(ApprovalError::NotPending);
        }

        if !self.designated_approvers.contains(&approver_id) {
            return Err(ApprovalError::NotDesignatedApprover);
        }

        if self.votes.iter().any(|v| v.approver_id == approver_id) {
            return Err(ApprovalError::AlreadyVoted);
        }

        self.votes.push(ApprovalVote {
            approver_id,
            decision,
            comment,
            voted_at: Timestamp::now(),
        });

        self.evaluate();
        Ok(self.status)
    }

    /// Re-evaluate status based on current votes and strategy.
    fn evaluate(&mut self) {
        let approvals = self
            .votes
            .iter()
            .filter(|v| v.decision == VoteDecision::Approve)
            .count() as u32;
        let denials = self
            .votes
            .iter()
            .filter(|v| v.decision == VoteDecision::Deny)
            .count() as u32;
        let total = self.designated_approvers.len() as u32;
        let required = self.strategy.required_count(total);

        // CE policy: any denial → denied.
        if denials > 0 {
            self.status = ApprovalStatus::Denied;
            return;
        }

        if approvals >= required {
            self.status = ApprovalStatus::Approved;
        }
    }

    /// Check if the request has expired.
    pub fn check_expired(&mut self) -> bool {
        if self.status == ApprovalStatus::Pending
            && let Some(exp) = self.expires_at
            && Timestamp::now() > exp
        {
            self.status = ApprovalStatus::Expired;
            return true;
        }
        false
    }

    /// How many more approvals are needed (0 if already decided).
    pub fn remaining_approvals(&self) -> u32 {
        if self.status.is_terminal() {
            return 0;
        }
        let approvals = self
            .votes
            .iter()
            .filter(|v| v.decision == VoteDecision::Approve)
            .count() as u32;
        let total = self.designated_approvers.len() as u32;
        let required = self.strategy.required_count(total);
        required.saturating_sub(approvals)
    }
}

/// Approval engine errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalError {
    /// Request is not in pending status.
    NotPending,
    /// Approver is not in the designated list.
    NotDesignatedApprover,
    /// Approver has already voted.
    AlreadyVoted,
    /// Strategy requires more approvers than designated.
    InsufficientApprovers,
}

impl std::fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPending => write!(f, "approval request is not pending"),
            Self::NotDesignatedApprover => write!(f, "not a designated approver"),
            Self::AlreadyVoted => write!(f, "approver has already voted"),
            Self::InsufficientApprovers => {
                write!(f, "strategy requires more approvers than designated")
            }
        }
    }
}

impl std::error::Error for ApprovalError {}

/// CE Approval Engine — evaluates approval policies.
///
/// Stateless: takes an ApprovalRequest and processes votes.
/// Storage/persistence is handled by the caller (StorageBackend).
pub struct ApprovalEngine;

impl ApprovalEngine {
    /// Create a new approval request, validating the strategy against approvers.
    pub fn create_request(
        policy_type: ApprovalPolicyType,
        strategy: ApprovalStrategy,
        designated_approvers: Vec<ProfileId>,
        requester_id: ProfileId,
    ) -> Result<ApprovalRequest, ApprovalError> {
        let total = designated_approvers.len() as u32;
        let required = strategy.required_count(total);

        if required > total || (total == 0 && required > 0) {
            return Err(ApprovalError::InsufficientApprovers);
        }

        Ok(ApprovalRequest::new(
            policy_type,
            strategy,
            designated_approvers,
            requester_id,
        ))
    }
}

#[cfg(test)]
mod tests;
