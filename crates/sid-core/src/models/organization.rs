// SPDX-License-Identifier: AGPL-3.0-only
//! Organizations: every structural formation, as opposed to an individual
//! user.
//!
//! Every deployment has at least one. A CE installation is a single implicit
//! Community organization created at first boot.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Validated UUIDv7 identifiers of an organization and of one of its sites.
pub use sid_ids::{OrgId, SiteId};

/// Kind of organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgType {
    /// Personal relationships with guardian semantics (SaaS only).
    Family,
    /// Non-commercial: communities, personal sites, a CE installation.
    Community,
    /// A business.
    Commercial,
    /// Commercial with regulated capabilities.
    Government,
}

impl OrgType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Family => "family",
            Self::Community => "community",
            Self::Commercial => "commercial",
            Self::Government => "government",
        }
    }
}

parse_stored!(
    OrgType,
    "organization type",
    [Family, Community, Commercial, Government]
);

/// Lifecycle state of an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgStatus {
    /// Waiting for domain verification.
    PendingDns,
    /// Government stub waiting for its official claim.
    PendingClaim,
    /// Commercial 30-day trial after DNS verification.
    ActiveTrial,
    Active,
    Suspended,
    /// Data deletion in progress.
    Deprovisioning,
    /// Record kept for audit.
    Deleted,
}

impl OrgStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingDns => "pending_dns",
            Self::PendingClaim => "pending_claim",
            Self::ActiveTrial => "active_trial",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Deprovisioning => "deprovisioning",
            Self::Deleted => "deleted",
        }
    }
}

parse_stored!(
    OrgStatus,
    "organization status",
    [
        PendingDns,
        PendingClaim,
        ActiveTrial,
        Active,
        Suspended,
        Deprovisioning,
        Deleted
    ]
);

/// An organization. `id` never changes; domains, including the canonical
/// one, may.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub id: OrgId,
    /// Absent at an installation set up as a site of an existing
    /// organization: its site certificate names the organization, not its
    /// kind, and running the installation here makes it no other kind.
    pub org_type: Option<OrgType>,
    pub status: OrgStatus,
    /// The domain shown in binding certificates; never part of identity.
    /// Absent until the organization proves one: no host it is served from
    /// stands in for that proof.
    pub canonical_domain: Option<String>,
    pub created_at: Timestamp,
}

impl Organization {
    /// The implicit Community organization of a CE installation, active from
    /// first boot. It has proved no domain.
    pub fn implicit_community() -> Self {
        Self {
            id: OrgId::generate(),
            org_type: Some(OrgType::Community),
            status: OrgStatus::Active,
            canonical_domain: None,
            created_at: Timestamp::now(),
        }
    }
}

/// Another organization this installation issues to: its identity alone.
/// It holds no lifecycle, domain or local management, and is never the
/// installation's own organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationReference {
    pub id: OrgId,
    /// When this installation first held it.
    pub created_at: Timestamp,
}

impl OrganizationReference {
    /// A reference to `id`, held from now.
    pub fn new(id: OrgId) -> Self {
        Self {
            id,
            created_at: Timestamp::now(),
        }
    }
}

#[cfg(test)]
mod tests;
