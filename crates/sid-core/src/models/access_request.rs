// SPDX-License-Identifier: AGPL-3.0-only
//! CE access request model — profile requests role access, admin approves/denies.
//!
//! 1-step approval. Optional temporary duration with auto-expiry.

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use super::profile::ProfileId;
use super::project::ProjectId;

/// Validated UUIDv7 identifier of an access request; construction and decoding
/// go through `sid_ids`.
pub use sid_ids::AccessRequestId;

/// Access request status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessRequestStatus {
    Pending,
    Approved,
    Denied,
    Cancelled,
    Expired,
}

impl AccessRequestStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
        }
    }

    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Pending)
    }

    /// Parse from string (case-insensitive).
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            "cancelled" => Some(Self::Cancelled),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

impl std::fmt::Display for AccessRequestStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CE access request — profile requests a role within a project.
///
/// 1-step approval: submitted → pending → approved/denied.
/// Optional duration → creates temporary role assignment on approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    pub id: AccessRequestId,
    pub requester_id: ProfileId,
    pub project_id: ProjectId,
    pub role_key: String,
    pub justification: Option<String>,
    /// Requested duration in hours (None = permanent).
    pub requested_duration_hours: Option<u32>,
    pub status: AccessRequestStatus,
    pub reviewed_by: Option<ProfileId>,
    pub review_comment: Option<String>,
    pub created_at: Timestamp,
    pub reviewed_at: Option<Timestamp>,
    /// Request auto-expires if admin doesn't act.
    pub expires_at: Option<Timestamp>,
}

impl AccessRequest {
    pub fn new(
        requester_id: ProfileId,
        project_id: ProjectId,
        role_key: impl Into<String>,
    ) -> Self {
        Self {
            id: AccessRequestId::generate(),
            requester_id,
            project_id,
            role_key: role_key.into(),
            justification: None,
            requested_duration_hours: None,
            status: AccessRequestStatus::Pending,
            reviewed_by: None,
            review_comment: None,
            created_at: Timestamp::now(),
            reviewed_at: None,
            expires_at: None,
        }
    }

    /// This request as a decision recorded without a role: an approval is
    /// recorded only together with the role it grants.
    pub fn check_plain_decision(&self) -> crate::Result<()> {
        if self.status == AccessRequestStatus::Approved {
            return Err(crate::Error::Validation(format!(
                "access request {} is approved only with its role assignment",
                self.id
            )));
        }
        Ok(())
    }

    /// `grant` as the assignment this approved request makes: the request is
    /// approved and the assignment is the requester's.
    pub fn check_approval(&self, grant: &super::RoleAssignment) -> crate::Result<()> {
        if self.status != AccessRequestStatus::Approved {
            return Err(crate::Error::Validation(format!(
                "access request {} is not approved",
                self.id
            )));
        }
        if grant.principal != super::RoleAssignmentPrincipal::Profile(self.requester_id) {
            return Err(crate::Error::Validation(format!(
                "the assignment of access request {} is not its requester's",
                self.id
            )));
        }
        Ok(())
    }

    /// Approve this request. Errors if not pending.
    pub fn approve(
        &mut self,
        reviewer_id: ProfileId,
        comment: Option<String>,
    ) -> Result<(), &'static str> {
        if self.status != AccessRequestStatus::Pending {
            return Err("can only approve pending requests");
        }
        self.status = AccessRequestStatus::Approved;
        self.reviewed_by = Some(reviewer_id);
        self.review_comment = comment;
        self.reviewed_at = Some(Timestamp::now());
        Ok(())
    }

    /// Deny this request. Errors if not pending.
    pub fn deny(
        &mut self,
        reviewer_id: ProfileId,
        comment: Option<String>,
    ) -> Result<(), &'static str> {
        if self.status != AccessRequestStatus::Pending {
            return Err("can only deny pending requests");
        }
        self.status = AccessRequestStatus::Denied;
        self.reviewed_by = Some(reviewer_id);
        self.review_comment = comment;
        self.reviewed_at = Some(Timestamp::now());
        Ok(())
    }

    /// Cancel this request (by the requester). Errors if not pending.
    pub fn cancel(&mut self) -> Result<(), &'static str> {
        if self.status != AccessRequestStatus::Pending {
            return Err("can only cancel pending requests");
        }
        self.status = AccessRequestStatus::Cancelled;
        Ok(())
    }

    /// Check if this request has expired. Returns true if status changed to Expired.
    pub fn check_expired(&mut self) -> bool {
        if self.status == AccessRequestStatus::Pending
            && let Some(exp) = self.expires_at
            && Timestamp::now() > exp
        {
            self.status = AccessRequestStatus::Expired;
            return true;
        }
        false
    }

    /// Calculate role expiry based on requested duration. None for permanent.
    pub fn role_expires_at(&self) -> Option<Timestamp> {
        self.requested_duration_hours
            .map(|hours| Timestamp::now() + SignedDuration::from_hours(hours as i64))
    }
}

#[cfg(test)]
mod tests;
