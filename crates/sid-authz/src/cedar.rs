// SPDX-License-Identifier: AGPL-3.0-only
//! Cedar Policy Engine integration.
//!
//! CE: hardcoded Cedar evaluator. ABAC conditions via context map.
//! Policies stored in PostgreSQL, loaded on evaluation.

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, Policy, PolicyId, PolicySet, Request,
};
use std::collections::BTreeMap;
use std::str::FromStr;

use sid_core::models::PolicyEffect;

/// Result of Cedar policy evaluation.
#[derive(Debug, Clone)]
pub struct CedarEvalResult {
    /// Whether access is allowed.
    pub allowed: bool,
    /// Policies that contributed to the decision (ID + effect).
    pub matches: Vec<CedarPolicyMatch>,
    /// Diagnostics / errors from evaluation.
    pub errors: Vec<String>,
}

impl CedarEvalResult {
    /// Whether an explicit `forbid` decided: a prohibition, as opposed to a
    /// denial for want of a `permit`.
    pub fn forbidden(&self) -> bool {
        self.matches.iter().any(|m| m.effect == CedarEffect::Forbid)
    }
}

/// A policy that matched during evaluation.
#[derive(Debug, Clone)]
pub struct CedarPolicyMatch {
    pub policy_id: String,
    pub effect: CedarEffect,
}

/// Policy effect (Permit or Forbid).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CedarEffect {
    Permit,
    Forbid,
}

/// Result of Cedar policy validation.
#[derive(Debug, Clone)]
pub struct CedarValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
}

/// Cedar policy evaluation errors.
#[derive(Debug, Clone)]
pub enum CedarError {
    /// Policy text failed to parse.
    InvalidPolicy(String),
    /// The entity UID of request field `field` failed to parse.
    InvalidEntity { field: &'static str, error: String },
    /// Context construction failed.
    InvalidContext(String),
}

impl std::fmt::Display for CedarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPolicy(e) => write!(f, "invalid policy: {e}"),
            Self::InvalidEntity { field, error } => write!(f, "invalid entity {field}: {error}"),
            Self::InvalidContext(e) => write!(f, "invalid context: {e}"),
        }
    }
}

impl std::error::Error for CedarError {}

/// Why a policy has no effect to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyEffectError {
    /// The text failed to parse.
    InvalidPolicy(String),
    /// The effect stated beside the text is not the text's own, named here.
    Contradicts(PolicyEffect),
}

impl std::fmt::Display for PolicyEffectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPolicy(e) => f.write_str(e),
            Self::Contradicts(own) => write!(f, "the policy text is a {}", own.as_str()),
        }
    }
}

impl std::error::Error for PolicyEffectError {}

/// CE Cedar Policy Service.
///
/// Stateless evaluator. Policies and entities are provided per-request.
pub struct CedarService {
    authorizer: Authorizer,
}

impl CedarService {
    pub fn new() -> Self {
        Self {
            authorizer: Authorizer::new(),
        }
    }

    /// Validate Cedar policy text (syntax check).
    ///
    /// Returns validation result with any parse errors.
    pub fn validate_policy(&self, policy_text: &str) -> CedarValidationResult {
        match Policy::parse(None, policy_text) {
            Ok(_) => CedarValidationResult {
                valid: true,
                errors: Vec::new(),
            },
            Err(e) => CedarValidationResult {
                valid: false,
                errors: vec![e.to_string()],
            },
        }
    }

    /// The effect `policy_text` has, which is the one decisions apply. An
    /// effect `stated` beside it must be the same.
    pub fn policy_effect(
        &self,
        policy_text: &str,
        stated: Option<PolicyEffect>,
    ) -> Result<PolicyEffect, PolicyEffectError> {
        let policy = Policy::parse(None, policy_text)
            .map_err(|e| PolicyEffectError::InvalidPolicy(e.to_string()))?;
        let own = match policy.effect() {
            cedar_policy::Effect::Permit => PolicyEffect::Permit,
            cedar_policy::Effect::Forbid => PolicyEffect::Forbid,
        };
        if stated.is_some_and(|stated| stated != own) {
            return Err(PolicyEffectError::Contradicts(own));
        }
        Ok(own)
    }

    /// Evaluate Cedar policies against a request.
    ///
    /// - `policies`: Cedar policy texts (ID → text).
    /// - `subject`: principal entity UID (e.g., `User::"alice"`, `Role::"admin"`).
    /// - `action`: action entity UID (e.g., `Action::"read"`).
    /// - `resource`: resource entity UID (e.g., `Resource::"doc_123"`).
    /// - `context`: ABAC context attributes (key-value pairs).
    pub fn evaluate(
        &self,
        policies: &[(String, String)],
        subject: &str,
        action: &str,
        resource: &str,
        context: &BTreeMap<String, String>,
    ) -> Result<CedarEvalResult, CedarError> {
        let entity = |field: &'static str, uid: &str| {
            EntityUid::from_str(uid).map_err(|e| CedarError::InvalidEntity {
                field,
                error: e.to_string(),
            })
        };
        self.evaluate_entities(
            policies,
            entity("subject", subject)?,
            entity("action", action)?,
            entity("resource", resource)?,
            context,
        )
    }

    /// The UID of the entity of type `type_name` with the identifier `id`,
    /// taken as is: quotes and backslashes in it are part of the identifier,
    /// never Cedar syntax.
    pub fn entity(type_name: &str, id: &str) -> Result<EntityUid, CedarError> {
        let name = cedar_policy::EntityTypeName::from_str(type_name).map_err(|e| {
            CedarError::InvalidEntity {
                field: "type",
                error: e.to_string(),
            }
        })?;
        Ok(EntityUid::from_type_name_and_id(
            name,
            cedar_policy::EntityId::new(id),
        ))
    }

    /// [`Self::evaluate`] over entity UIDs already built.
    pub fn evaluate_entities(
        &self,
        policies: &[(String, String)],
        principal: EntityUid,
        action_uid: EntityUid,
        resource_uid: EntityUid,
        context: &BTreeMap<String, String>,
    ) -> Result<CedarEvalResult, CedarError> {
        self.evaluate_compiled(
            &Self::compile(policies)?,
            principal,
            action_uid,
            resource_uid,
            context,
        )
    }

    /// `policies` (id, text) as one policy set; any policy that does not
    /// parse, or a repeated id, fails the whole set.
    pub fn compile(policies: &[(String, String)]) -> Result<PolicySet, CedarError> {
        let mut policy_set = PolicySet::new();
        for (id, text) in policies {
            let policy_id = PolicyId::new(id);
            let policy = Policy::parse(Some(policy_id), text)
                .map_err(|e| CedarError::InvalidPolicy(format!("{id}: {e}")))?;
            policy_set
                .add(policy)
                .map_err(|e| CedarError::InvalidPolicy(format!("duplicate policy {id}: {e}")))?;
        }
        Ok(policy_set)
    }

    /// [`Self::evaluate_entities`] under a policy set already compiled.
    pub fn evaluate_compiled(
        &self,
        policy_set: &PolicySet,
        principal: EntityUid,
        action_uid: EntityUid,
        resource_uid: EntityUid,
        context: &BTreeMap<String, String>,
    ) -> Result<CedarEvalResult, CedarError> {
        // Build context from key-value pairs.
        let context_pairs: Vec<(String, cedar_policy::RestrictedExpression)> = context
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    cedar_policy::RestrictedExpression::new_string(v.clone()),
                )
            })
            .collect();

        let ctx = Context::from_pairs(context_pairs)
            .map_err(|e| CedarError::InvalidContext(e.to_string()))?;

        // Build request.
        let request = Request::new(principal, action_uid, resource_uid, ctx, None)
            .map_err(|e| CedarError::InvalidContext(format!("request: {e}")))?;

        // Empty entities for CE (no entity hierarchy).
        let entities = Entities::empty();

        // Evaluate.
        let response = self
            .authorizer
            .is_authorized(&request, policy_set, &entities);

        let allowed = response.decision() == Decision::Allow;

        // The determining policies: the satisfied permits of an allow, the
        // satisfied forbids of a deny (none when nothing permitted).
        let matches = response
            .diagnostics()
            .reason()
            .map(|id| CedarPolicyMatch {
                policy_id: id.to_string(),
                effect: match policy_set.policy(id).map(Policy::effect) {
                    Some(cedar_policy::Effect::Forbid) => CedarEffect::Forbid,
                    _ => CedarEffect::Permit,
                },
            })
            .collect();

        let errors: Vec<String> = response
            .diagnostics()
            .errors()
            .map(|e| e.to_string())
            .collect();

        Ok(CedarEvalResult {
            allowed,
            matches,
            errors,
        })
    }
}

impl Default for CedarService {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
