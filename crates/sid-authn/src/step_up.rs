// SPDX-License-Identifier: AGPL-3.0-only
//! Step-up authentication orchestration.
//!
//! Evaluates whether a session's current assurance level meets requirements
//! and determines what MFA methods to offer for elevation.
//!
//! CE built-in: evaluates session ACR vs target ACR, selects from available
//! MFA methods based on phishing resistance and session decay.

use sid_core::models::{
    AuthLevel, FactorProperties, MfaMethod, PhishingResistance, session::SessionDecayLevel,
};

/// Result of evaluating whether step-up is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepUpDecision {
    /// Current session satisfies the requirement.
    Satisfied,
    /// Step-up needed — MFA challenge required.
    StepUpRequired {
        /// Current session assurance level.
        current_acr: AuthLevel,
        /// Required assurance level.
        target_acr: AuthLevel,
        /// MFA methods available for step-up (ordered by preference).
        available_methods: Vec<MfaMethod>,
        /// Whether phishing-resistant method is required.
        require_phishing_resistant: bool,
    },
    /// Full re-authentication required (session too decayed).
    ReauthRequired,
    /// No enrolled method reaches the required strength. The operation needs
    /// enrollment of a sufficient factor or recovery, never a weaker proof.
    NoSufficientMethod {
        /// Current session assurance level.
        current_acr: AuthLevel,
        /// Required assurance level.
        target_acr: AuthLevel,
    },
}

/// Configuration for step-up evaluation.
#[derive(Debug, Clone)]
pub struct StepUpConfig {
    /// Whether phishing-resistant methods are required for elevated+ ACR.
    pub require_phishing_resistant_for_elevated: bool,
    /// Maximum decay level that allows step-up (vs requiring full re-auth).
    pub max_decay_for_step_up: SessionDecayLevel,
}

impl Default for StepUpConfig {
    fn default() -> Self {
        Self {
            require_phishing_resistant_for_elevated: true,
            max_decay_for_step_up: SessionDecayLevel::Medium,
        }
    }
}

/// Evaluate whether a step-up is required and what methods to offer.
///
/// # Arguments
/// * `current_acr` — Session's current assurance level.
/// * `target_acr` — Required assurance level for the operation.
/// * `decay_level` — Session's current decay level (time since authentication).
/// * `enrolled_methods` — MFA methods the user has enrolled.
/// * `config` — Step-up configuration.
pub fn evaluate_step_up(
    current_acr: AuthLevel,
    target_acr: AuthLevel,
    decay_level: SessionDecayLevel,
    enrolled_methods: &[MfaMethod],
    config: &StepUpConfig,
) -> StepUpDecision {
    // If current level already satisfies requirement, no step-up needed.
    if current_acr >= target_acr {
        return StepUpDecision::Satisfied;
    }

    // If session is too decayed, require full re-authentication.
    if decay_level > config.max_decay_for_step_up {
        return StepUpDecision::ReauthRequired;
    }

    // Determine if phishing-resistant is required for this target.
    let require_phishing_resistant =
        config.require_phishing_resistant_for_elevated && target_acr >= AuthLevel::Elevated;

    let available_methods = select_methods(enrolled_methods, require_phishing_resistant);
    // A required strength is never lowered to what happens to be enrolled,
    // and a challenge no method can answer is no challenge.
    if available_methods.is_empty() {
        return StepUpDecision::NoSufficientMethod {
            current_acr,
            target_acr,
        };
    }

    StepUpDecision::StepUpRequired {
        current_acr,
        target_acr,
        available_methods,
        require_phishing_resistant,
    }
}

/// Select and order MFA methods for step-up.
///
/// Ordering priority:
/// 1. Phishing-resistant methods first (WebAuthn, HardwareKey)
/// 2. Standard methods (TOTP)
/// 3. Fallback methods (Recovery) — only if no other option
///
/// SMS OTP is excluded per `offer_only_as_fallback` unless it's the only option.
fn select_methods(enrolled: &[MfaMethod], require_phishing_resistant: bool) -> Vec<MfaMethod> {
    let fallback_only = !enrolled
        .iter()
        .any(|m| *m != MfaMethod::Recovery && !m.offer_only_as_fallback());
    let mut methods: Vec<(MfaMethod, FactorProperties)> = enrolled
        .iter()
        .copied()
        .filter(|m| {
            // Skip recovery codes (emergency fallback, not for step-up).
            if *m == MfaMethod::Recovery {
                return false;
            }
            // If phishing-resistant required, only include those.
            if require_phishing_resistant {
                return m.factor_properties().resistance == PhishingResistance::PhishingResistant;
            }
            // Skip SMS OTP unless it's the only option.
            !m.offer_only_as_fallback() || fallback_only
        })
        .map(|m| {
            let props = m.factor_properties();
            (m, props)
        })
        .collect();

    // Sort: phishing-resistant first, then by method priority.
    methods.sort_by(|a, b| {
        let a_pr = a.1.resistance == PhishingResistance::PhishingResistant;
        let b_pr = b.1.resistance == PhishingResistance::PhishingResistant;
        b_pr.cmp(&a_pr)
    });

    methods.into_iter().map(|(m, _)| m).collect()
}

#[cfg(test)]
mod tests;
