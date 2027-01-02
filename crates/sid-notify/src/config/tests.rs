use super::*;

// Config tests construct NotifyConfig directly to avoid env var race conditions
// (env vars are process-global, tests run in parallel).

/// A receiver configuration; nothing connects to it here.
fn test_api() -> sid_auth::config::ReceiverConfig {
    sid_auth::config::ReceiverConfig {
        upstream: "http://127.0.0.1:1".into(),
        resource: "https://sid.example.com/api".into(),
        origin: "https://sid.example.com".into(),
        checker: sid_infra::client_credential::ClientCredentialConfig {
            issuer: "https://sid.example.com/i/test".into(),
            client_id: "sid-notify".into(),
            authentication: sid_infra::client_credential::ClientAuthentication::ClientSecretBasic {
                secret_file: "/nonexistent".into(),
            },
        },
    }
}

#[test]
fn test_config_struct_defaults() {
    let config = NotifyConfig {
        nats_url: "nats://127.0.0.1:4222".into(),
        platform_nats_url: None,
        grpc_bind: "0.0.0.0:9040".parse().unwrap(),
        receiver: WorkRecipient::new(DEFAULT_RECEIVER).unwrap(),
        event_receivers: Vec::new(),
        email: None,
        webhook_enabled: true,
        vapid: None,
        web_push_reach: PushReach::Public,
        database_url: "postgres://sid:sid_dev@localhost:54399/sid".into(),
        identity_grpc_address: None,
        api: test_api(),
    };

    assert_eq!(config.nats_url, "nats://127.0.0.1:4222");
    assert_eq!(config.grpc_bind.port(), 9040);
    assert_eq!(config.receiver.as_str(), "sid-notify");
    assert!(config.webhook_enabled);
    assert!(config.vapid.is_none());
}

#[test]
fn test_config_with_vapid() {
    let config = NotifyConfig {
        nats_url: "nats://127.0.0.1:4222".into(),
        platform_nats_url: None,
        grpc_bind: "0.0.0.0:9040".parse().unwrap(),
        receiver: WorkRecipient::new(DEFAULT_RECEIVER).unwrap(),
        event_receivers: Vec::new(),
        email: None,
        webhook_enabled: true,
        vapid: Some(VapidConfig {
            subject: "mailto:admin@sid.example.com".into(),
            public_key: "BEl62iUYgUivxIkv69yViEuiBIa".into(),
            private_key: "Dt1CLgQlkiaA-tmCkATyKZeoF1".into(),
        }),
        web_push_reach: PushReach::Public,
        database_url: "postgres://sid:sid_dev@localhost:54399/sid".into(),
        identity_grpc_address: None,
        api: test_api(),
    };

    assert!(config.vapid.is_some());
    let vapid = config.vapid.unwrap();
    assert_eq!(vapid.subject, "mailto:admin@sid.example.com");
}

/// Web Push is off with none of its settings and refused with only some.
/// Bug prevented: a forgotten key leaving pushes silently off.
#[test]
fn test_vapid_is_whole_or_absent() {
    let all = [
        "SID_VAPID_SUBJECT",
        "SID_VAPID_PUBLIC_KEY",
        "SID_VAPID_PRIVATE_KEY",
    ];
    let given = |set: Vec<&'static str>| {
        vapid(move |name| {
            Ok::<_, ConfigError>(Some(if set.contains(&name) { "x" } else { "" }.to_owned()))
        })
    };
    assert!(given(Vec::new()).unwrap().is_none());
    assert!(given(all.to_vec()).unwrap().is_some());
    for missing in all {
        let some = all.into_iter().filter(|name| *name != missing).collect();
        assert!(
            matches!(given(some), Err(ConfigError::Missing(name)) if name == missing),
            "{missing}"
        );
    }
}

/// Push endpoints reach public hosts unless the installation names its own
/// network; anything else is refused rather than read as either.
/// Bug prevented: a misspelt setting silently opening the installation's
/// network to browsers' endpoints.
#[test]
fn test_web_push_reach() {
    assert_eq!(web_push_reach(None).unwrap(), PushReach::Public);
    assert_eq!(web_push_reach(Some("")).unwrap(), PushReach::Public);
    assert_eq!(web_push_reach(Some("public")).unwrap(), PushReach::Public);
    assert_eq!(web_push_reach(Some("network")).unwrap(), PushReach::Network);
    assert!(web_push_reach(Some("Network")).is_err());
}

/// Bug prevented: a setting that was no text (not valid Unicode) read as
/// unset, so a damaged password or mode fell back to its default; and a
/// misspelt switch read as on. Each is refused, named, without the value.
#[test]
fn test_settings_refuse_unreadable_and_misspelt_values() {
    use std::env::VarError;
    assert_eq!(
        setting("SID_SMTP_PASSWORD", Err(VarError::NotPresent)).unwrap(),
        None
    );
    assert_eq!(
        setting("SID_SMTP_HOST", Ok("smtp.sid.example.com".into())).unwrap(),
        Some("smtp.sid.example.com".into())
    );
    let refused = setting(
        "SID_SMTP_PASSWORD",
        Err(VarError::NotUnicode("se\u{fffd}cret".into())),
    )
    .unwrap_err()
    .to_string();
    assert!(refused.contains("SID_SMTP_PASSWORD"), "{refused}");
    assert!(!refused.contains("cret"), "the value was shown: {refused}");

    assert!(enabled("SID_WEBHOOK_ENABLED", None).unwrap());
    assert!(!enabled("SID_WEBHOOK_ENABLED", Some("false")).unwrap());
    assert!(enabled("SID_WEBHOOK_ENABLED", Some("flase")).is_err());
}

/// This service's facts are owed to every listed receiver but itself;
/// `none` lists none, and an invalid name is refused.
#[test]
fn test_other_receivers_exclude_this_service() {
    let own = WorkRecipient::new(DEFAULT_RECEIVER).unwrap();
    let names = |list| {
        other_receivers(&own, list)
            .unwrap()
            .into_iter()
            .map(|r| r.recipient.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(names("sid-notify, audit-sink"), ["audit-sink"]);
    assert_eq!(names("sid-notify"), Vec::<String>::new());
    assert_eq!(names("none"), Vec::<String>::new());
    assert!(other_receivers(&own, "a.b").is_err());
}

#[test]
fn test_config_error_display() {
    let err = ConfigError::Missing("SID_NATS_URL");
    assert!(err.to_string().contains("SID_NATS_URL"));

    let err = ConfigError::Invalid("SID_NOTIFY_BIND", "bad address".into());
    assert!(err.to_string().contains("SID_NOTIFY_BIND"));
    assert!(err.to_string().contains("bad address"));
}

#[test]
fn test_config_disabled_channels() {
    let config = NotifyConfig {
        nats_url: "nats://127.0.0.1:4222".into(),
        platform_nats_url: None,
        grpc_bind: "0.0.0.0:9040".parse().unwrap(),
        receiver: WorkRecipient::new(DEFAULT_RECEIVER).unwrap(),
        event_receivers: Vec::new(),
        email: None,
        webhook_enabled: false,
        vapid: None,
        web_push_reach: PushReach::Public,
        database_url: "postgres://sid:sid_dev@localhost:54399/sid".into(),
        identity_grpc_address: None,
        api: test_api(),
    };

    assert!(config.email.is_none());
    assert!(!config.webhook_enabled);
    assert!(config.vapid.is_none());
}
