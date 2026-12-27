// SPDX-License-Identifier: AGPL-3.0-only
//! Policy Simulation Engine.
//!
//! Dry-run evaluation: applies proposed Cedar policy changes in-memory
//! and compares authorization decisions against the current state.
//!
//! Cedar policy dry-run over an EXPLICIT caller-provided check set
//! (subjects × actions): add/update/delete policies, compare current vs proposed.
//! The simulation stays limited to the explicit check set; it never scans the
//! population.

use std::sync::Arc;

use crate::cedar::CedarService;
use crate::decision::{AuthzCheckRequest, AuthzCheckResponse};
use crate::engine::{ApplicablePolicies, CeAuthzEngine};
use sid_core::models::{CedarPolicy, CedarPolicyId, PolicyEffect, PolicyScope, ProjectId};
use sid_plugin::StorageBackend;

/// A proposed Cedar policy change to simulate.
#[derive(Debug, Clone)]
pub enum ProposedChange {
    /// Add a new Cedar policy.
    CreatePolicy {
        name: String,
        policy_text: String,
        /// The effect stated beside the text; one it does not have is an
        /// error of the proposal, as it is when the policy is stored.
        effect: Option<PolicyEffect>,
    },
    /// Update an existing Cedar policy (by ID).
    UpdatePolicy {
        id: CedarPolicyId,
        policy_text: Option<String>,
        /// As in `CreatePolicy`, checked against the text the update leaves.
        effect: Option<PolicyEffect>,
        enabled: Option<bool>,
    },
    /// Delete a Cedar policy (by ID).
    DeletePolicy { id: CedarPolicyId },
}

/// Impact type for a single evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpactType {
    /// Access gained (deny → allow).
    Gained,
    /// Access lost (allow → deny).
    Lost,
    /// No change.
    Unchanged,
}

/// Single impact entry — one (subject, action, resource) triple.
#[derive(Debug, Clone)]
pub struct SimulationImpact {
    pub subject: String,
    pub action: String,
    pub resource: String,
    pub current_allowed: bool,
    pub proposed_allowed: bool,
    pub impact_type: ImpactType,
    pub current_reason: String,
    pub proposed_reason: String,
}

/// Simulation result.
#[derive(Debug, Clone)]
pub struct SimulationResult {
    pub impacts: Vec<SimulationImpact>,
    pub total_checked: usize,
    pub total_gained: usize,
    pub total_lost: usize,
    pub total_unchanged: usize,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

/// Simulation error.
#[derive(Debug)]
pub enum SimulationError {
    Storage(String),
}

impl std::fmt::Display for SimulationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for SimulationError {}

/// Policy Simulator.
///
/// Evaluates Cedar authorization under current and proposed policy sets,
/// producing a diff of impacts without persisting any changes.
///
/// Caller provides the subjects × actions × resources to check.
/// Use `SimulatePolicy` gRPC with `subject`/`action`/`resource` fields,
/// or omit them to get default checks.
pub struct PolicySimulator<S: StorageBackend + ?Sized> {
    engine: CeAuthzEngine<S>,
    cedar: CedarService,
}

impl<S: StorageBackend + ?Sized + 'static> PolicySimulator<S> {
    pub fn new(storage: Arc<S>) -> Self {
        Self {
            engine: CeAuthzEngine::new(storage),
            cedar: CedarService::new(),
        }
    }

    /// Run simulation: compare current vs proposed Cedar policies.
    ///
    /// Steps:
    /// 1. Load current Cedar policies for the project.
    /// 2. Apply proposed changes in-memory (no DB writes).
    /// 3. For each subject × action × resource: evaluate both states.
    /// 4. Return diff of impacts.
    pub async fn simulate(
        &self,
        project_id: ProjectId,
        changes: &[ProposedChange],
        subjects: &[String],
        actions: &[String],
        resource: &str,
    ) -> Result<SimulationResult, SimulationError> {
        let mut errors = Vec::new();

        // 1. Load the policies that apply to the target, as enforcement
        // selects them: the installation's, the project's and, for a
        // protected resource, its own.
        let applicable = self
            .engine
            .applicable_policies(resource)
            .await
            .map_err(|e| SimulationError::Storage(e.to_string()))?;

        // 2. Apply proposed changes in-memory; a proposed policy is the
        // project's, and is refused where that scope does not apply to the
        // target.
        let proposed_policies =
            self.apply_changes(project_id, resource, &applicable, changes, &mut errors);

        // 3. Build policy pairs for Cedar evaluation.
        let proposed_pairs = Self::to_policy_pairs(&proposed_policies);

        // 4. Evaluate each combination.
        let mut impacts = Vec::new();
        let mut total_gained = 0;
        let mut total_lost = 0;
        let mut total_unchanged = 0;

        for subject in subjects {
            for action in actions {
                let request = AuthzCheckRequest {
                    subject: subject.clone(),
                    action: action.clone(),
                    resource: resource.to_string(),
                    context: Default::default(),
                };
                // Both states by the engine itself, the proposed one under
                // the changed policy set: the same roles, the same
                // precedence of forbid, role grant and permit.
                let decided = |result: Result<AuthzCheckResponse, _>| match result {
                    Ok(AuthzCheckResponse::Allow { reason }) => Ok((true, reason)),
                    Ok(AuthzCheckResponse::Deny { reason }) => Ok((false, reason)),
                    Err(e) => Err(format!("eval error for {subject}: {e}")),
                };
                let current = decided(self.engine.check(&request).await);
                let proposed = decided(self.engine.check_under(&request, &proposed_pairs).await);
                let ((current_allowed, current_reason), (proposed_allowed, proposed_reason)) =
                    match (current, proposed) {
                        (Ok(current), Ok(proposed)) => (current, proposed),
                        (Err(e), _) | (_, Err(e)) => {
                            errors.push(e);
                            continue;
                        }
                    };

                let impact_type = match (current_allowed, proposed_allowed) {
                    (false, true) => {
                        total_gained += 1;
                        ImpactType::Gained
                    }
                    (true, false) => {
                        total_lost += 1;
                        ImpactType::Lost
                    }
                    _ => {
                        total_unchanged += 1;
                        ImpactType::Unchanged
                    }
                };

                // Only report changed impacts.
                if impact_type != ImpactType::Unchanged {
                    impacts.push(SimulationImpact {
                        subject: subject.clone(),
                        action: action.clone(),
                        resource: resource.to_string(),
                        current_allowed,
                        proposed_allowed,
                        impact_type,
                        current_reason,
                        proposed_reason,
                    });
                }
            }
        }

        let total_checked = subjects.len() * actions.len();

        Ok(SimulationResult {
            impacts,
            total_checked,
            total_gained,
            total_lost,
            total_unchanged,
            warnings: Vec::new(),
            errors,
        })
    }

    /// Apply Cedar policy changes in-memory.
    fn apply_changes(
        &self,
        project_id: ProjectId,
        resource: &str,
        applicable: &ApplicablePolicies,
        changes: &[ProposedChange],
        errors: &mut Vec<String>,
    ) -> Vec<CedarPolicy> {
        let mut policies: Vec<CedarPolicy> = applicable.policies.clone();
        let scope = PolicyScope::Project(project_id);

        for change in changes {
            match change {
                ProposedChange::CreatePolicy {
                    name,
                    policy_text,
                    effect,
                } => {
                    if !applicable.scopes.contains(&scope) {
                        errors.push(format!(
                            "proposed policy '{name}' belongs to project {project_id} and does not apply to {resource}"
                        ));
                        continue;
                    }
                    match self.cedar.policy_effect(policy_text, *effect) {
                        Ok(effect) => {
                            let mut p = CedarPolicy::new(scope, name, policy_text, effect);
                            p.enabled = true;
                            policies.push(p);
                        }
                        Err(e) => errors.push(format!("proposed policy '{name}': {e}")),
                    }
                }
                ProposedChange::UpdatePolicy {
                    id,
                    policy_text,
                    effect,
                    enabled,
                } => {
                    if let Some(p) = policies.iter_mut().find(|p| p.id == *id) {
                        if policy_text.is_some() || effect.is_some() {
                            let text = policy_text.as_ref().unwrap_or(&p.policy_text);
                            match self.cedar.policy_effect(text, *effect) {
                                Ok(effect) => p.effect = effect,
                                Err(e) => {
                                    errors.push(format!("proposed update for '{}': {e}", p.name));
                                    continue;
                                }
                            }
                        }
                        if let Some(text) = policy_text {
                            p.policy_text.clone_from(text);
                        }
                        if let Some(en) = enabled {
                            p.enabled = *en;
                        }
                    } else {
                        errors.push(format!("policy {id} not found for update"));
                    }
                }
                ProposedChange::DeletePolicy { id } => {
                    let before = policies.len();
                    policies.retain(|p| p.id != *id);
                    if policies.len() == before {
                        errors.push(format!("policy {id} not found for deletion"));
                    }
                }
            }
        }

        policies
    }

    /// Convert Cedar policies to (id, text) pairs for evaluation.
    fn to_policy_pairs(policies: &[CedarPolicy]) -> Vec<(String, String)> {
        policies
            .iter()
            .filter(|p| p.enabled)
            .map(|p| (p.id.to_string(), p.policy_text.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests;
