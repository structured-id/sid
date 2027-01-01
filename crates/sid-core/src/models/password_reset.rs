// SPDX-License-Identifier: AGPL-3.0-only
//! Password reset session model.
//!
//! Reset sessions are separate from regular sessions — shorter TTL (30m),
//! limited capabilities (only password reset operations), single-use token.

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{BoundPage, ProfileId};

/// Password reset session TTL: 30 minutes.
pub const RESET_SESSION_TTL_SECS: i64 = 1800;

/// The work that emails a requested reset link; its payload is the session id.
pub const PASSWORD_RESET_EMAIL_KIND: &str = "auth.password_reset.email";

/// The sealing context of reset session `id`'s token: sealed for one
/// session, it is never opened as another's.
pub fn password_reset_sealing_context(id: ResetSessionId) -> String {
    format!("password_reset:{}", id.0)
}

/// Unique identifier for a password reset session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResetSessionId(pub Uuid);

impl ResetSessionId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for ResetSessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for ResetSessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Password reset session status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetSessionStatus {
    /// Token sent via email, not yet verified.
    Pending,
    /// Token verified, reset in progress.
    Verified,
    /// Reset completed (new OPAQUE credential set).
    Completed,
    /// Token consumed but reset not completed (expired or abandoned).
    Expired,
}

impl ResetSessionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verified => "verified",
            Self::Completed => "completed",
            Self::Expired => "expired",
        }
    }
}

impl std::str::FromStr for ResetSessionStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "verified" => Ok(Self::Verified),
            "completed" => Ok(Self::Completed),
            "expired" => Ok(Self::Expired),
            other => Err(format!("unknown reset session status: {other}")),
        }
    }
}

impl std::fmt::Display for ResetSessionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Password reset session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordResetSession {
    pub id: ResetSessionId,
    pub profile_id: ProfileId,
    /// The email resolution key the reset was requested by.
    pub email: String,
    /// The mailbox the link is sent to, bound at the request: the address as
    /// the account bound `email`, never another spelling of it.
    pub destination: String,
    /// The page the link opens.
    pub page: BoundPage,
    /// SHA-256 of the link's token.
    pub token_hash: [u8; 32],
    /// The token sealed to this session, kept only for its email delivery
    /// and its retries: emptied when the link is verified, gone with the
    /// session.
    pub sealed_token: Vec<u8>,
    pub status: ResetSessionStatus,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub verified_at: Option<Timestamp>,
    pub completed_at: Option<Timestamp>,
}

impl PasswordResetSession {
    /// A reset of `profile_id` requested by the key `email`, mailed to
    /// `destination`, its link opening `page`. Its deadline has the precision
    /// every store keeps, so the link and the work mailing it expire at the
    /// same instant.
    pub fn new(
        profile_id: ProfileId,
        email: String,
        destination: String,
        page: BoundPage,
        token_hash: [u8; 32],
    ) -> Self {
        let now = Timestamp::now()
            .round(
                jiff::TimestampRound::new()
                    .smallest(jiff::Unit::Microsecond)
                    .mode(jiff::RoundMode::Trunc),
            )
            .expect("truncating the present instant stays representable");
        Self {
            id: ResetSessionId::new(),
            profile_id,
            email,
            destination,
            page,
            token_hash,
            sealed_token: Vec::new(),
            status: ResetSessionStatus::Pending,
            created_at: now,
            expires_at: now + SignedDuration::from_secs(RESET_SESSION_TTL_SECS),
            verified_at: None,
            completed_at: None,
        }
    }

    pub fn is_expired(&self) -> bool {
        Timestamp::now() >= self.expires_at
    }
}

#[cfg(test)]
mod tests;
