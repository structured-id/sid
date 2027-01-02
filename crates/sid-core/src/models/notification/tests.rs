use super::*;

fn make_notification() -> NotificationRequest {
    NotificationRequest::new(
        ProfileId::generate(),
        "mfa_code",
        NotificationChannel::Email,
    )
}

#[test]
fn test_notification_new() {
    let n = make_notification();
    assert_eq!(n.notification_type, "mfa_code");
    assert_eq!(n.channel, NotificationChannel::Email);
    assert_eq!(n.priority, NotificationPriority::Normal);
    assert!(n.params.is_empty());
    assert!(n.delivery_address.is_none());
    assert!(n.expires_at.is_none());
    assert!(!n.is_expired());
}

#[test]
fn test_notification_builder() {
    let n = NotificationRequest::new(
        ProfileId::generate(),
        "security_alert",
        NotificationChannel::AppPush,
    )
    .with_priority(NotificationPriority::Critical)
    .with_param("device", "iPhone 15")
    .with_param("location", "Kyiv, UA")
    .with_ttl(3600);

    assert_eq!(n.priority, NotificationPriority::Critical);
    assert_eq!(n.params.get("device").unwrap(), "iPhone 15");
    assert_eq!(n.params.get("location").unwrap(), "Kyiv, UA");
    assert!(n.expires_at.is_some());
    assert!(!n.is_expired());
}

#[test]
fn test_notification_expired() {
    let n = make_notification().with_ttl(-1);
    assert!(n.is_expired());
}

#[test]
fn test_notification_delivery_address() {
    let n = make_notification().with_delivery_address("unverified@sid.example.com");
    assert_eq!(
        n.delivery_address.as_deref(),
        Some("unverified@sid.example.com")
    );
}

#[test]
fn test_delivery_result_pending() {
    let r = DeliveryResult::pending(NotificationId::new());
    assert_eq!(r.status, DeliveryStatus::Pending);
    assert_eq!(r.attempt_count, 0);
    assert!(r.provider_id.is_none());
}

#[test]
fn test_delivery_result_delivered() {
    let r = DeliveryResult::delivered(NotificationId::new(), "smtp-msg-123");
    assert_eq!(r.status, DeliveryStatus::Delivered);
    assert_eq!(r.provider_id.as_deref(), Some("smtp-msg-123"));
    assert!(r.delivered_at.is_some());
}

#[test]
fn test_delivery_result_failed() {
    let r = DeliveryResult::failed(NotificationId::new(), "SMTP timeout", 3);
    assert_eq!(r.status, DeliveryStatus::Failed);
    assert_eq!(r.attempt_count, 3);
    assert_eq!(r.error.as_deref(), Some("SMTP timeout"));
}

#[test]
fn test_delivery_status_terminal() {
    assert!(!DeliveryStatus::Pending.is_terminal());
    assert!(!DeliveryStatus::Sent.is_terminal());
    assert!(DeliveryStatus::Delivered.is_terminal());
    assert!(DeliveryStatus::Failed.is_terminal());
    assert!(DeliveryStatus::Skipped.is_terminal());
}

#[test]
fn test_channel_serde() {
    let c = NotificationChannel::WebPush;
    let json = serde_json::to_string(&c).unwrap();
    assert_eq!(json, "\"web_push\"");
    let parsed: NotificationChannel = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, NotificationChannel::WebPush);
}

#[test]
fn test_priority_serde() {
    let p = NotificationPriority::Critical;
    let json = serde_json::to_string(&p).unwrap();
    assert_eq!(json, "\"critical\"");
    let parsed: NotificationPriority = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, NotificationPriority::Critical);
}

#[test]
fn test_notification_serde_roundtrip() {
    let n = make_notification()
        .with_param("code", "123456")
        .with_priority(NotificationPriority::High);

    let json = serde_json::to_string(&n).unwrap();
    let parsed: NotificationRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.notification_type, "mfa_code");
    assert_eq!(parsed.priority, NotificationPriority::High);
    assert_eq!(parsed.params.get("code").unwrap(), "123456");
}

#[test]
fn test_notification_id_unique() {
    let id1 = NotificationId::new();
    let id2 = NotificationId::new();
    assert_ne!(id1, id2);
}

#[test]
fn test_constants() {
    assert_eq!(MAX_RETRY_ATTEMPTS, 7);
    assert_eq!(MFA_CODE_TTL_SECONDS, 600);
}

// ── Delivery Preferences tests ──

#[test]
fn test_security_alerts_is_mandatory() {
    assert!(NotificationCategory::SecurityAlerts.is_mandatory());
    assert!(!NotificationCategory::LoginNotifications.is_mandatory());
    assert!(!NotificationCategory::Marketing.is_mandatory());
}

/// Every category and channel is read back from the name it is written as.
/// Bug prevented: a stored or requested choice refused under its own name.
#[test]
fn test_names_are_read_back() {
    for category in NotificationCategory::all() {
        assert_eq!(
            NotificationCategory::parse(category.as_str()),
            Some(category)
        );
    }
    assert_eq!(NotificationCategory::parse("Marketing"), None);
    for channel in [
        NotificationChannel::Email,
        NotificationChannel::Sms,
        NotificationChannel::WebPush,
        NotificationChannel::AppPush,
        NotificationChannel::Webhook,
    ] {
        assert_eq!(NotificationChannel::parse(channel.as_str()), Some(channel));
    }
    assert_eq!(NotificationChannel::parse(""), None);
}

/// Choices stored before a category existed keep what they say and take the
/// default for it.
/// Bug prevented: an account that once changed a setting silently getting no
/// notification of a category added later.
#[test]
fn test_a_missing_choice_takes_the_default() {
    let profile = ProfileId::generate();
    let mut stored = NotificationPreferences::defaults(profile);
    stored
        .categories
        .retain(|c| c.category == NotificationCategory::LoginNotifications);
    stored.categories[0].enabled = false;
    let applied = NotificationPreferences::in_force(profile, Some(stored));
    assert_eq!(applied.categories.len(), NotificationCategory::all().len());
    assert!(!applied.should_deliver(
        &NotificationCategory::LoginNotifications,
        NotificationChannel::WebPush
    ));
    for channel in [NotificationChannel::WebPush, NotificationChannel::Email] {
        assert!(applied.should_deliver(&NotificationCategory::Invitations, channel));
    }
}

#[test]
fn test_default_preferences() {
    let prefs = NotificationPreferences::defaults(ProfileId::generate());
    // One choice for every category.
    for category in NotificationCategory::all() {
        let chosen = prefs.categories.iter().filter(|c| c.category == category);
        assert_eq!(chosen.count(), 1, "{category}");
    }

    // Security alerts: email + push, mandatory
    let security = prefs
        .categories
        .iter()
        .find(|c| c.category == NotificationCategory::SecurityAlerts)
        .unwrap();
    assert!(security.channels.contains(&NotificationChannel::Email));
    assert!(security.channels.contains(&NotificationChannel::WebPush));

    // Marketing: disabled by default
    let marketing = prefs
        .categories
        .iter()
        .find(|c| c.category == NotificationCategory::Marketing)
        .unwrap();
    assert!(!marketing.enabled);
}

#[test]
fn test_should_deliver_mandatory_always() {
    let mut prefs = NotificationPreferences::defaults(ProfileId::generate());
    // Even if user sets enabled=false for security_alerts, it should still deliver.
    if let Some(cat) = prefs
        .categories
        .iter_mut()
        .find(|c| c.category == NotificationCategory::SecurityAlerts)
    {
        cat.enabled = false;
    }
    assert!(prefs.should_deliver(
        &NotificationCategory::SecurityAlerts,
        NotificationChannel::Email
    ));
}

#[test]
fn test_should_deliver_disabled_category() {
    let prefs = NotificationPreferences::defaults(ProfileId::generate());
    // Marketing is disabled by default.
    assert!(!prefs.should_deliver(&NotificationCategory::Marketing, NotificationChannel::Email));
}

#[test]
fn test_should_deliver_channel_not_configured() {
    let prefs = NotificationPreferences::defaults(ProfileId::generate());
    // Login notifications default to push only — email not configured.
    assert!(!prefs.should_deliver(
        &NotificationCategory::LoginNotifications,
        NotificationChannel::Email
    ));
    assert!(prefs.should_deliver(
        &NotificationCategory::LoginNotifications,
        NotificationChannel::WebPush
    ));
}

#[test]
fn test_category_preference_serde_roundtrip() {
    let pref = CategoryPreference {
        category: NotificationCategory::SecurityAlerts,
        enabled: true,
        channels: vec![NotificationChannel::Email, NotificationChannel::Sms],
    };
    let json = serde_json::to_string(&pref).unwrap();
    let parsed: CategoryPreference = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.category, NotificationCategory::SecurityAlerts);
    assert_eq!(parsed.channels.len(), 2);
}

#[test]
fn test_preferences_serde_roundtrip() {
    let prefs = NotificationPreferences::defaults(ProfileId::generate());
    let json = serde_json::to_string(&prefs).unwrap();
    let parsed: NotificationPreferences = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.categories.len(), prefs.categories.len());
    assert_eq!(parsed.profile_id, prefs.profile_id);
}

#[test]
fn test_category_display() {
    assert_eq!(
        NotificationCategory::SecurityAlerts.as_str(),
        "security_alerts"
    );
    assert_eq!(NotificationCategory::Marketing.as_str(), "marketing");
}
