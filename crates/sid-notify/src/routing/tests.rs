use super::*;
use sid_core::models::event::{Event, event_types};

#[test]
fn test_routing_rule_matches_exact() {
    let rule = RoutingRule {
        name: "test".into(),
        event_patterns: vec!["sid.user.created.v1".into()],
        channels: vec!["email".into()],
        priority: NotificationPriority::Transactional,
        template: "welcome".into(),
        enabled: true,
    };

    assert!(rule.matches(&Event::new("src", event_types::USER_CREATED)));
    assert!(!rule.matches(&Event::new("src", event_types::USER_DELETED)));
}

#[test]
fn test_routing_rule_matches_wildcard() {
    let rule = RoutingRule {
        name: "test".into(),
        event_patterns: vec!["sid.security.*".into()],
        channels: vec!["email".into()],
        priority: NotificationPriority::Critical,
        template: "alert".into(),
        enabled: true,
    };

    assert!(rule.matches(&Event::new("src", event_types::SECURITY_BRUTE_FORCE)));
    assert!(rule.matches(&Event::new("src", event_types::SECURITY_SUSPICIOUS_LOGIN)));
    assert!(!rule.matches(&Event::new("src", event_types::USER_CREATED)));
}

#[test]
fn test_routing_rule_disabled() {
    let rule = RoutingRule {
        name: "test".into(),
        event_patterns: vec!["sid.user.*".into()],
        channels: vec!["email".into()],
        priority: NotificationPriority::Informational,
        template: "test".into(),
        enabled: false,
    };

    assert!(!rule.matches(&Event::new("src", event_types::USER_CREATED)));
}

#[test]
fn test_routing_table_first_match() {
    let mut table = RoutingTable::new();
    table.add_rule(RoutingRule {
        name: "specific".into(),
        event_patterns: vec!["sid.user.created.v1".into()],
        channels: vec!["email".into()],
        priority: NotificationPriority::Transactional,
        template: "welcome".into(),
        enabled: true,
    });
    table.add_rule(RoutingRule {
        name: "generic".into(),
        event_patterns: vec!["sid.user.*".into()],
        channels: vec!["webhook".into()],
        priority: NotificationPriority::Informational,
        template: "user_event".into(),
        enabled: true,
    });

    let event = Event::new("src", event_types::USER_CREATED);
    let matched = table.route(&event).unwrap();
    assert_eq!(matched.name, "specific");
}

#[test]
fn test_routing_table_route_all() {
    let mut table = RoutingTable::new();
    table.add_rule(RoutingRule {
        name: "email".into(),
        event_patterns: vec!["sid.security.*".into()],
        channels: vec!["email".into()],
        priority: NotificationPriority::Critical,
        template: "alert".into(),
        enabled: true,
    });
    table.add_rule(RoutingRule {
        name: "webhook".into(),
        event_patterns: vec!["sid.security.*".into()],
        channels: vec!["webhook".into()],
        priority: NotificationPriority::Critical,
        template: "alert_webhook".into(),
        enabled: true,
    });

    let event = Event::new("src", event_types::SECURITY_BRUTE_FORCE);
    let matches = table.route_all(&event);
    assert_eq!(matches.len(), 2);
}

#[test]
fn test_routing_table_no_match() {
    let table = RoutingTable::new();
    let event = Event::new("src", event_types::USER_CREATED);
    assert!(table.route(&event).is_none());
}

#[test]
fn test_default_ce_rules() {
    let table = RoutingTable::default_ce_rules();
    assert!(!table.is_empty());

    // Security events should match
    let security_event = Event::new("src", event_types::SECURITY_BRUTE_FORCE);
    let rule = table.route(&security_event).unwrap();
    assert_eq!(rule.priority, NotificationPriority::Critical);
    assert!(rule.channels.contains(&"email".to_string()));

    // Session events should match
    let session_event = Event::new("src", event_types::SESSION_CREATED);
    assert!(table.route(&session_event).is_some());

    // Role expiry events should match
    let role_expiring = Event::new("src", event_types::GOVERNANCE_ROLE_EXPIRING);
    let role_rule = table.route(&role_expiring).unwrap();
    assert_eq!(role_rule.name, "role_expiry");
    assert_eq!(role_rule.priority, NotificationPriority::Transactional);
    assert!(role_rule.channels.contains(&"email".to_string()));
    assert!(role_rule.channels.contains(&"webhook".to_string()));

    let role_expired = Event::new("src", event_types::GOVERNANCE_ROLE_EXPIRED);
    assert!(table.route(&role_expired).is_some());

    // SCIM outbound failure events should match
    let scim_event = Event::new("src", "sid.scim.outbound_failed.v1");
    let scim_rule = table.route(&scim_event).unwrap();
    assert_eq!(scim_rule.name, "scim_outbound_failure");
    assert_eq!(scim_rule.priority, NotificationPriority::Critical);
    assert!(scim_rule.channels.contains(&"email".to_string()));
    assert!(scim_rule.channels.contains(&"webhook".to_string()));

    // A trial's mail belongs to the hosted service that sends it: the
    // shared defaults route no trial activation.
    let trial_event = Event::new("sid-server", event_types::ORG_TRIAL_ACTIVATED);
    assert!(table.route(&trial_event).is_none());

    // Random federation events should not match
    let fed_event = Event::new("src", event_types::FEDERATION_SYNC_COMPLETED);
    assert!(table.route(&fed_event).is_none());
}

#[test]
fn test_routing_rule_serde() {
    let rule = RoutingRule {
        name: "test".into(),
        event_patterns: vec!["sid.security.*".into()],
        channels: vec!["email".into()],
        priority: NotificationPriority::Critical,
        template: "alert".into(),
        enabled: true,
    };

    let json = serde_json::to_string(&rule).unwrap();
    let deserialized: RoutingRule = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.name, "test");
    assert_eq!(deserialized.priority, NotificationPriority::Critical);
}

#[test]
fn test_routing_table_len() {
    let mut table = RoutingTable::new();
    assert_eq!(table.len(), 0);
    assert!(table.is_empty());

    table.add_rule(RoutingRule {
        name: "test".into(),
        event_patterns: vec!["sid.*".into()],
        channels: vec!["email".into()],
        priority: NotificationPriority::Informational,
        template: "test".into(),
        enabled: true,
    });
    assert_eq!(table.len(), 1);
    assert!(!table.is_empty());
}

#[test]
fn test_default_ce_rules_contestation_events() {
    let table = RoutingTable::default_ce_rules();

    // PRINCIPAL_CONTESTED → email + push
    let contested = Event::new("sid-identity", event_types::PRINCIPAL_CONTESTED);
    let rule = table.route(&contested).unwrap();
    assert_eq!(rule.name, "principal_contested");
    assert!(rule.channels.contains(&"email".to_string()));
    assert!(rule.channels.contains(&"push".to_string()));
    assert_eq!(rule.priority, NotificationPriority::Transactional);
    assert_eq!(rule.template, "principal_contested");

    // PRINCIPAL_LOST → push only
    let lost = Event::new("sid-identity", event_types::PRINCIPAL_LOST);
    let rule = table.route(&lost).unwrap();
    assert_eq!(rule.name, "principal_lost");
    assert!(rule.channels.contains(&"push".to_string()));
    assert!(!rule.channels.contains(&"email".to_string()));
    assert_eq!(rule.priority, NotificationPriority::Transactional);
    assert_eq!(rule.template, "principal_lost");

    // PRINCIPAL_OWNERSHIP_SUPERSEDED → push only
    let superseded = Event::new("sid-identity", event_types::PRINCIPAL_OWNERSHIP_SUPERSEDED);
    let rule = table.route(&superseded).unwrap();
    assert_eq!(rule.name, "principal_ownership_superseded");
    assert!(rule.channels.contains(&"push".to_string()));
    assert!(!rule.channels.contains(&"email".to_string()));
    assert_eq!(rule.priority, NotificationPriority::Transactional);
    assert_eq!(rule.template, "principal_ownership_superseded");
}
