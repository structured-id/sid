// SPDX-License-Identifier: AGPL-3.0-only
//! Policy enforcement decision model.
//!
//! Runtime result of evaluating a security policy against the current
//! session/profile state. Produced at login time and on step-up requests.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::device::DeviceAssurance;
use super::mfa::MfaMethod;
use super::principal::PrincipalType;
use super::session::AuthLevel;

/// Enforcement action — what to do with the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementAction {
    /// User meets all policy requirements. Proceed normally.
    Allow,
    /// User must complete additional authentication (MFA, re-auth).
    StepUp,
    /// Grace period active — allow access with compliance banner.
    Grace,
    /// Block access — hard enforcement or grace period expired.
    Block,
}

impl EnforcementAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::StepUp => "step_up",
            Self::Grace => "grace",
            Self::Block => "block",
        }
    }

    /// Whether the user is granted access (possibly with conditions).
    pub fn is_access_granted(&self) -> bool {
        matches!(self, Self::Allow | Self::Grace)
    }
}

impl std::fmt::Display for EnforcementAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the user must do to become compliant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum RequiredAction {
    /// Enroll in MFA with one of the allowed methods.
    EnrollMfa { allowed_methods: Vec<MfaMethod> },
    /// Complete step-up authentication to reach target ACR.
    StepUpAuth { target_acr: AuthLevel },
    /// Register a device meeting minimum assurance.
    RegisterDevice { min_assurance: DeviceAssurance },
    /// Change password (expired or does not meet policy).
    ChangePassword,
    /// Verify a principal (email or phone).
    VerifyPrincipal { principal_type: PrincipalType },
}

/// A specific policy violation — what requirement was not met.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyViolation {
    /// Policy requirement key (e.g., "mfa_required", "min_acr", "device_assurance").
    pub requirement: String,

    /// Current state (e.g., "mfa: not_enrolled", "acr: aal1").
    pub current: String,

    /// Required state (e.g., "mfa: enrolled", "acr: aal2").
    pub required: String,

    /// Action the user must take to resolve this violation.
    pub action: RequiredAction,
}

/// Result of evaluating a security policy against the current session.
///
/// Produced by the enforcement engine at login and on sensitive operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcementDecision {
    /// Overall action: allow, step-up, grace, or block.
    pub action: EnforcementAction,

    /// List of policy violations (empty if action is Allow).
    pub violations: Vec<PolicyViolation>,

    /// When the grace period expires (only set if action is Grace).
    pub grace_deadline: Option<Timestamp>,

    /// Days remaining until grace expiry.
    pub days_remaining: Option<u32>,

    /// Ordered list of actions the user should take to become compliant.
    pub required_actions: Vec<RequiredAction>,
}

impl EnforcementDecision {
    /// Create an "allow" decision with no violations.
    pub fn allow() -> Self {
        Self {
            action: EnforcementAction::Allow,
            violations: Vec::new(),
            grace_deadline: None,
            days_remaining: None,
            required_actions: Vec::new(),
        }
    }

    /// Create a "block" decision with violations.
    pub fn block(violations: Vec<PolicyViolation>) -> Self {
        let required_actions: Vec<RequiredAction> =
            violations.iter().map(|v| v.action.clone()).collect();
        Self {
            action: EnforcementAction::Block,
            violations,
            grace_deadline: None,
            days_remaining: None,
            required_actions,
        }
    }

    /// Whether the user is granted access.
    pub fn is_access_granted(&self) -> bool {
        self.action.is_access_granted()
    }

    /// Whether there are any violations.
    pub fn has_violations(&self) -> bool {
        !self.violations.is_empty()
    }
}

#[cfg(test)]
mod tests;
