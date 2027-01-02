// SPDX-License-Identifier: AGPL-3.0-only
//! Revocation cascade domain model.
//!
//! Tracks revocation requests and their cascading effects across entities.
//! Used for audit trail and ensuring complete revocation of dependent resources.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What one profile revocation ended in storage, in the transition that
/// revoked it.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileRevocation {
    /// The sessions it ended; each owed its client what the end names.
    pub sessions: Vec<super::Session>,
    /// Personal access tokens it revoked.
    pub pats: u64,
    /// Credentials it revoked.
    pub credentials: u64,
    /// Consents it revoked; their claim grants ended with them.
    pub consents: u64,
}

/// What one profile revocation ended, counted: the outcome a keyed
/// revocation records, and what its `sid.revocation.executed.v1` event
/// names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationCounts {
    pub sessions: u64,
    pub pats: u64,
    pub credentials: u64,
    pub consents: u64,
}

impl RevocationCounts {
    /// Every entity the revocation ended.
    pub fn total(&self) -> u64 {
        self.sessions + self.pats + self.credentials + self.consents
    }
}

impl ProfileRevocation {
    /// What it ended, counted.
    pub fn counts(&self) -> RevocationCounts {
        RevocationCounts {
            sessions: self.sessions.len() as u64,
            pats: self.pats,
            credentials: self.credentials,
            consents: self.consents,
        }
    }

    /// Record this revocation of `profile` under `end` in `ctx`, the
    /// transaction that commits it: its `sid.revocation.executed.v1` event
    /// as owed work, the same revocation (its id, reason and what it ended)
    /// in the audit entry the transaction writes beside the actor's own
    /// metadata, and, for a keyed command, its counts as the command's
    /// result. A retry of that command answers with these counts and owes
    /// no second event or audit record.
    pub fn record(
        &self,
        profile: super::ProfileId,
        end: &super::SessionEnd,
        ctx: &mut super::MutationContext,
    ) -> crate::Result<()> {
        let counts = self.counts();
        let event = executed_event(profile, end, counts);
        let mut metadata = match core::mem::take(&mut ctx.audit.metadata) {
            serde_json::Value::Object(fields) => fields,
            serde_json::Value::Null => serde_json::Map::new(),
            other => {
                return Err(crate::Error::Internal(format!(
                    "revocation audit metadata is not an object: {other}"
                )));
            }
        };
        for field in ["revocation_id", "reason", "cascade"] {
            metadata.insert(field.to_owned(), event.data[field].clone());
        }
        ctx.audit.metadata = serde_json::Value::Object(metadata);
        ctx.work.push(event.relay());
        ctx.record_effect(&counts)
    }
}

/// The `sid.revocation.executed.v1` fact of one profile revocation: the
/// profile, the reason and actor, and what the cascade ended. Hard is the
/// only mode a profile revocation has.
fn executed_event(
    profile: super::ProfileId,
    end: &super::SessionEnd,
    counts: RevocationCounts,
) -> super::event::Event {
    let mut event = super::event::Event::new(
        "sid-revocation",
        super::event::event_types::REVOCATION_EXECUTED,
    )
    .with_subject(format!("profile/{profile}"));
    let revocation_id = event.id.clone();
    event = event.with_data(serde_json::json!({
        "revocation_id": revocation_id,
        "entity_type": "profile",
        "entity_id": profile.to_string(),
        "mode": "hard",
        "reason": end.reason.as_str(),
        "by": end.by,
        "cascade": {
            "sessions_killed": counts.sessions,
            "pats_revoked": counts.pats,
            "credentials_revoked": counts.credentials,
            "consents_revoked": counts.consents,
        },
    }));
    event
}

/// Unique identifier for a revocation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RevocationId(pub Uuid);

impl core::fmt::Display for RevocationId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl RevocationId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for RevocationId {
    fn default() -> Self {
        Self::new()
    }
}

/// What kind of entity is being revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationTarget {
    /// User profile (account closure).
    Profile,
    /// Active session.
    Session,
    /// Authentication credential.
    Credential,
    /// Personal access token.
    Pat,
    /// Machine user (service account).
    MachineUser,
    /// Device trust.
    Device,
    /// Consent / claim grant.
    Consent,
    /// OAuth2 refresh token.
    RefreshToken,
    /// Role assignment / profile grant.
    ProfileGrant,
    /// OIDC application (triggers back-channel logout).
    Application,
}

impl RevocationTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Session => "session",
            Self::Credential => "credential",
            Self::Pat => "pat",
            Self::MachineUser => "machine_user",
            Self::Device => "device",
            Self::Consent => "consent",
            Self::RefreshToken => "refresh_token",
            Self::ProfileGrant => "profile_grant",
            Self::Application => "application",
        }
    }
}

impl std::fmt::Display for RevocationTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why revocation was triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReason {
    /// User requested (voluntary).
    UserRequested,
    /// Admin action (suspension, termination).
    Admin,
    /// Anomaly detected (suspicious activity, impossible travel).
    AnomalyDetected,
    /// Emergency response (breach, compromise).
    Emergency,
    /// Expiration (TTL exceeded).
    Expired,
    /// Cascade from parent entity revocation.
    Cascade,
    /// GDPR erasure request.
    GdprErasure,
    /// Regulatory order (court, government).
    RegulatoryOrder,
    /// A newer session of the profile took its place under the
    /// concurrent-session limit.
    SessionLimit,
    /// A sign-in's pending second-factor context, ended by the completion
    /// of that sign-in into its session.
    SignInCompleted,
}

impl RevocationReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UserRequested => "user_requested",
            Self::Admin => "admin",
            Self::AnomalyDetected => "anomaly_detected",
            Self::Emergency => "emergency",
            Self::Expired => "expired",
            Self::Cascade => "cascade",
            Self::GdprErasure => "gdpr_erasure",
            Self::RegulatoryOrder => "regulatory_order",
            Self::SessionLimit => "session_limit",
            Self::SignInCompleted => "sign_in_completed",
        }
    }

    /// Whether a session ended for this reason takes its browser away from
    /// the profile's notifications. A session that only ran out, or gave its
    /// place to a newer one, leaves them: they reach a user not signed in.
    pub fn ends_notifications(&self) -> bool {
        !matches!(
            self,
            Self::Expired | Self::SessionLimit | Self::SignInCompleted
        )
    }

    /// Whether this reason requires immediate revocation (no grace period).
    pub fn is_immediate(&self) -> bool {
        matches!(
            self,
            Self::Emergency | Self::AnomalyDetected | Self::RegulatoryOrder
        )
    }
}

impl std::fmt::Display for RevocationReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Revocation mode — how aggressively to revoke.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationMode {
    /// Immediate and complete. No grace period. All dependent entities revoked.
    #[default]
    Hard,
    /// Allow grace period for dependent entities to wind down.
    Graceful,
    /// Mark as revoked but don't cascade — entity-level only.
    Soft,
}

impl RevocationMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hard => "hard",
            Self::Graceful => "graceful",
            Self::Soft => "soft",
        }
    }
}

impl std::fmt::Display for RevocationMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Cascade propagation tier — how fast the revocation propagates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CascadeTier {
    /// Tier 1: Immediate (sessions, active tokens) — sub-second.
    Immediate,
    /// Tier 2: Fast (credentials, PATs, devices) — seconds.
    Fast,
    /// Tier 3: CRL/OCSP (certificates, federated assertions) — minutes.
    Crl,
    /// Tier 4: Federated (downstream IdPs, SCIM deprovisioning) — hours.
    Federated,
}

impl CascadeTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::Fast => "fast",
            Self::Crl => "crl",
            Self::Federated => "federated",
        }
    }
}

impl std::fmt::Display for CascadeTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single entity affected by cascade revocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CascadeEntry {
    /// What was revoked.
    pub target: RevocationTarget,
    /// ID of the revoked entity.
    pub entity_id: String,
    /// Which tier this revocation falls into.
    pub tier: CascadeTier,
    /// When this entity was revoked.
    pub revoked_at: Timestamp,
}

/// Revocation request — tracks a revocation and its cascade.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationRequest {
    pub id: RevocationId,

    /// Primary entity being revoked.
    pub target: RevocationTarget,
    /// ID of the primary entity.
    pub entity_id: String,

    pub reason: RevocationReason,
    pub mode: RevocationMode,

    /// Who initiated the revocation (profile ID, admin ID, or "system").
    pub initiated_by: String,

    /// Entities revoked as part of the cascade.
    pub cascade_entries: Vec<CascadeEntry>,

    pub created_at: Timestamp,
    /// When all cascade tiers completed.
    pub completed_at: Option<Timestamp>,
}

impl RevocationRequest {
    pub fn new(
        target: RevocationTarget,
        entity_id: impl Into<String>,
        reason: RevocationReason,
        initiated_by: impl Into<String>,
    ) -> Self {
        Self {
            id: RevocationId::new(),
            target,
            entity_id: entity_id.into(),
            reason,
            mode: if reason.is_immediate() {
                RevocationMode::Hard
            } else {
                RevocationMode::Graceful
            },
            initiated_by: initiated_by.into(),
            cascade_entries: vec![],
            created_at: Timestamp::now(),
            completed_at: None,
        }
    }

    /// Record a cascaded revocation.
    pub fn add_cascade(
        &mut self,
        target: RevocationTarget,
        entity_id: impl Into<String>,
        tier: CascadeTier,
    ) {
        self.cascade_entries.push(CascadeEntry {
            target,
            entity_id: entity_id.into(),
            tier,
            revoked_at: Timestamp::now(),
        });
    }

    /// Mark the cascade as fully completed.
    pub fn complete(&mut self) {
        self.completed_at = Some(Timestamp::now());
    }

    /// Total number of entities revoked (primary + cascade).
    pub fn total_revoked(&self) -> usize {
        1 + self.cascade_entries.len()
    }

    /// Whether all tiers have completed.
    pub fn is_complete(&self) -> bool {
        self.completed_at.is_some()
    }
}

#[cfg(test)]
mod tests;
