// SPDX-License-Identifier: AGPL-3.0-only
//! Enterprise registration model for Level 2 federation.
//!
//! Enterprises register via direct certificate exchange (no DNS required).
//! After verification, they receive a Scoped CA for issuing binding certificates.

use jiff::Timestamp;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::CertificateId;

/// Unique identifier for an enterprise registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EnterpriseId(pub Uuid);

impl EnterpriseId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for EnterpriseId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for EnterpriseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Enrollment status for enterprise federation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentStatus {
    /// CSR submitted, awaiting verification and Scoped CA issuance.
    Pending,
    /// Scoped CA issued, enterprise can create corporate profiles.
    Verified,
    /// Enterprise is actively issuing binding certificates.
    Active,
    /// Enterprise enrollment suspended (e.g., contract issues).
    Suspended,
    /// Enterprise enrollment revoked, all certs invalidated.
    Revoked,
}

impl std::fmt::Display for EnrollmentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => f.write_str("pending"),
            Self::Verified => f.write_str("verified"),
            Self::Active => f.write_str("active"),
            Self::Suspended => f.write_str("suspended"),
            Self::Revoked => f.write_str("revoked"),
        }
    }
}

/// Enterprise registration record for Level 2 federation.
///
/// Enterprises exchange certificates directly (no DNS TXT needed).
/// After verification, they receive a Scoped CA to issue binding certs.
#[derive(Debug)]
pub struct EnterpriseRegistration {
    pub id: EnterpriseId,

    /// Organization name.
    pub org_name: String,

    /// Organization identifier (e.g., domain or tax ID).
    pub org_id: String,

    /// Current enrollment status.
    pub enrollment_status: EnrollmentStatus,

    /// Scoped CA certificate ID (issued after verification).
    pub scoped_ca_cert_id: Option<CertificateId>,

    /// Domains the enterprise is allowed to bind services for.
    pub allowed_domains: Vec<String>,

    /// DER-encoded public key from initial CSR exchange.
    pub public_key_der: Vec<u8>,

    /// Enrollment request token for CSR handshake: a bearer secret, shown
    /// nowhere and zeroized when dropped.
    pub enrollment_token: SecretString,

    /// When the enterprise was verified.
    pub verified_at: Option<Timestamp>,

    /// When the enrollment was revoked.
    pub revoked_at: Option<Timestamp>,

    pub created_at: Timestamp,
}

impl EnterpriseRegistration {
    /// Create a new pending enterprise registration.
    pub fn new(
        org_name: String,
        org_id: String,
        allowed_domains: Vec<String>,
        public_key_der: Vec<u8>,
        enrollment_token: SecretString,
    ) -> Self {
        Self {
            id: EnterpriseId::new(),
            org_name,
            org_id,
            enrollment_status: EnrollmentStatus::Pending,
            scoped_ca_cert_id: None,
            allowed_domains,
            public_key_der,
            enrollment_token,
            verified_at: None,
            revoked_at: None,
            created_at: Timestamp::now(),
        }
    }

    /// Whether this enterprise can issue binding certificates.
    pub fn can_issue_bindings(&self) -> bool {
        matches!(
            self.enrollment_status,
            EnrollmentStatus::Verified | EnrollmentStatus::Active
        )
    }

    /// Whether a domain is in the enterprise's allowed list.
    pub fn is_domain_allowed(&self, domain: &str) -> bool {
        self.allowed_domains.iter().any(|d| d == domain)
    }

    /// Mark as verified after Scoped CA issuance.
    pub fn mark_verified(&mut self, scoped_ca_cert_id: CertificateId) {
        self.enrollment_status = EnrollmentStatus::Verified;
        self.scoped_ca_cert_id = Some(scoped_ca_cert_id);
        self.verified_at = Some(Timestamp::now());
    }

    /// Activate (after first binding cert issued).
    pub fn mark_active(&mut self) {
        self.enrollment_status = EnrollmentStatus::Active;
    }

    /// Suspend enrollment.
    pub fn mark_suspended(&mut self) {
        self.enrollment_status = EnrollmentStatus::Suspended;
    }

    /// Revoke enrollment.
    pub fn mark_revoked(&mut self) {
        self.enrollment_status = EnrollmentStatus::Revoked;
        self.revoked_at = Some(Timestamp::now());
    }
}

#[cfg(test)]
mod tests;
