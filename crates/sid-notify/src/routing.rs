// SPDX-License-Identifier: AGPL-3.0-only
//! Event-to-channel routing rules.
//!
//! Determines which notification channels handle which event types,
//! with priority filtering and recipient resolution.

use serde::{Deserialize, Serialize};
use sid_core::models::event::Event;
use sid_plugin::notification::NotificationPriority;

/// A routing rule mapping event patterns to notification channels.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRule {
    /// Human-readable rule name.
    pub name: String,

    /// Event type patterns to match (e.g., "sid.security.*", "sid.session.created.v1").
    /// Uses the same wildcard syntax as EventFilter.
    pub event_patterns: Vec<String>,

    /// Target channel IDs to route matched events to.
    pub channels: Vec<String>,

    /// Notification priority for matched events.
    pub priority: NotificationPriority,

    /// Template name to use for rendering.
    pub template: String,

    /// Whether this rule is enabled.
    pub enabled: bool,
}

impl RoutingRule {
    /// Check if this rule matches an event.
    pub fn matches(&self, event: &Event) -> bool {
        if !self.enabled {
            return false;
        }

        self.event_patterns.iter().any(|pattern| {
            if pattern.ends_with(".*") || pattern.ends_with(".>") {
                let prefix = &pattern[..pattern.len() - 2];
                event.event_type.starts_with(prefix)
            } else {
                event.event_type == *pattern
            }
        })
    }
}

/// Table of routing rules evaluated in order.
///
/// First matching rule wins. Events with no matching rule are dropped
/// (not all events need notifications).
#[derive(Debug, Clone, Default)]
pub struct RoutingTable {
    rules: Vec<RoutingRule>,
}

impl RoutingTable {
    /// Create a new empty routing table.
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Add a routing rule.
    pub fn add_rule(&mut self, rule: RoutingRule) {
        self.rules.push(rule);
    }

    /// Find the first matching rule for an event.
    pub fn route(&self, event: &Event) -> Option<&RoutingRule> {
        self.rules.iter().find(|rule| rule.matches(event))
    }

    /// Get all matching rules for an event (for fan-out to multiple channels).
    pub fn route_all(&self, event: &Event) -> Vec<&RoutingRule> {
        self.rules
            .iter()
            .filter(|rule| rule.matches(event))
            .collect()
    }

    /// Get the number of rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Check if the table is empty.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Create a default CE routing table with standard security notifications.
    pub fn default_ce_rules() -> Self {
        let mut table = Self::new();

        table.add_rule(RoutingRule {
            name: "security_alerts".into(),
            event_patterns: vec!["sid.security.*".into()],
            channels: vec!["email".into(), "webhook".into()],
            priority: NotificationPriority::Critical,
            template: "security_alert".into(),
            enabled: true,
        });

        table.add_rule(RoutingRule {
            name: "session_notifications".into(),
            event_patterns: vec!["sid.session.created.v1".into()],
            channels: vec!["email".into()],
            priority: NotificationPriority::Informational,
            template: "new_session".into(),
            enabled: true,
        });

        table.add_rule(RoutingRule {
            name: "credential_events".into(),
            event_patterns: vec![
                "sid.credential.revoked.v1".into(),
                "sid.security.credential_rotated.v1".into(),
            ],
            channels: vec!["email".into()],
            priority: NotificationPriority::Transactional,
            template: "credential_change".into(),
            enabled: true,
        });

        table.add_rule(RoutingRule {
            name: "mfa_events".into(),
            event_patterns: vec!["sid.mfa.*".into()],
            channels: vec!["email".into()],
            priority: NotificationPriority::Transactional,
            template: "mfa_change".into(),
            enabled: true,
        });

        table.add_rule(RoutingRule {
            name: "cert_expiry".into(),
            event_patterns: vec!["sid.cert.expiring.v1".into()],
            channels: vec!["email".into(), "webhook".into()],
            priority: NotificationPriority::Critical,
            template: "cert_expiry".into(),
            enabled: true,
        });

        table.add_rule(RoutingRule {
            name: "role_expiry".into(),
            event_patterns: vec![
                "sid.governance.role_expiring.v1".into(),
                "sid.governance.role_expired.v1".into(),
            ],
            channels: vec!["email".into(), "webhook".into()],
            priority: NotificationPriority::Transactional,
            template: "role_expiry".into(),
            enabled: true,
        });

        table.add_rule(RoutingRule {
            name: "scim_outbound_failure".into(),
            event_patterns: vec!["sid.scim.outbound_failed.v1".into()],
            channels: vec!["email".into(), "webhook".into()],
            priority: NotificationPriority::Critical,
            template: "scim_outbound_failure".into(),
            enabled: true,
        });

        table.add_rule(RoutingRule {
            name: "principal_contested".into(),
            event_patterns: vec!["sid.principal.contested.v1".into()],
            // Email is safe — recipient is the existing holder, not the contesting party.
            channels: vec!["email".into(), "push".into()],
            priority: NotificationPriority::Transactional,
            template: "principal_contested".into(),
            enabled: true,
        });

        table.add_rule(RoutingRule {
            name: "principal_lost".into(),
            event_patterns: vec!["sid.principal.lost.v1".into()],
            // Push only — contested address cannot reliably reach the losing profile.
            channels: vec!["push".into()],
            priority: NotificationPriority::Transactional,
            template: "principal_lost".into(),
            enabled: true,
        });

        table.add_rule(RoutingRule {
            name: "principal_ownership_superseded".into(),
            event_patterns: vec!["sid.principal.ownership_superseded.v1".into()],
            // Push only — old verified owner should be notified via device push.
            channels: vec!["push".into()],
            priority: NotificationPriority::Transactional,
            template: "principal_ownership_superseded".into(),
            enabled: true,
        });

        table
    }
}

#[cfg(test)]
mod tests;
