use super::*;

#[test]
fn test_flow_type_roundtrip() {
    for ft in FlowType::all() {
        let s = ft.as_str();
        let parsed: FlowType = s.parse().unwrap();
        assert_eq!(&parsed, ft);
    }
}

#[test]
fn test_flow_type_unknown() {
    assert!("unknown".parse::<FlowType>().is_err());
}

#[test]
fn test_action_point_roundtrip() {
    for ap in ActionPoint::all() {
        let s = ap.as_str();
        let parsed: ActionPoint = s.parse().unwrap();
        assert_eq!(&parsed, ap);
    }
}

#[test]
fn test_action_point_unknown() {
    assert!("unknown".parse::<ActionPoint>().is_err());
}

#[test]
fn test_flow_config_serde() {
    let mut steps = HashMap::new();
    steps.insert(
        "identification".to_string(),
        StepConfig {
            enabled: true,
            params: serde_json::json!({
                "fields": ["username", "email"],
                "passkey_autofill": true
            }),
        },
    );
    steps.insert(
        "password".to_string(),
        StepConfig {
            enabled: true,
            params: serde_json::json!({"method": "opaque"}),
        },
    );

    let config = FlowConfig {
        project_id: ProjectId::generate(),
        flow_type: FlowType::Authentication,
        steps,
        timeout_seconds: 300,
        updated_at: jiff::Timestamp::now(),
    };

    let json = serde_json::to_string(&config).unwrap();
    let parsed: FlowConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.flow_type, FlowType::Authentication);
    assert_eq!(parsed.steps.len(), 2);
    assert!(parsed.steps.contains_key("identification"));
}

#[test]
fn test_step_config_default() {
    let step = StepConfig::default();
    assert!(step.enabled);
    assert!(step.params.is_null());
}

#[test]
fn test_flow_action_serde() {
    let action = FlowAction {
        id: FlowActionId::generate(),
        project_id: ProjectId::generate(),
        flow_type: FlowType::Authentication,
        action_point: ActionPoint::PostAuthentication,
        name: "Enrich context".into(),
        action_type: ActionType::Webhook,
        config: ActionConfig::Webhook {
            url: "https://risk.example.com/evaluate".into(),
            timeout_seconds: 3,
            retry_count: 1,
            headers: BTreeMap::new(),
        },
        order: 1,
        on_error: ActionOnError::Continue,
        enabled: true,
        revision: 0,
        created_at: jiff::Timestamp::now(),
        updated_at: jiff::Timestamp::now(),
    };

    let json = serde_json::to_string(&action).unwrap();
    let parsed: FlowAction = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.name, "Enrich context");
    assert_eq!(parsed.action_point, ActionPoint::PostAuthentication);
    assert_eq!(parsed.order, 1);
}

#[test]
fn test_action_config_validate_valid() {
    let config = ActionConfig::Webhook {
        url: "https://example.com/hook".into(),
        timeout_seconds: 5,
        retry_count: 1,
        headers: BTreeMap::new(),
    };
    assert!(config.validate().is_ok());
}

#[test]
fn test_action_config_validate_empty_url() {
    let config = ActionConfig::Webhook {
        url: "".into(),
        timeout_seconds: 5,
        retry_count: 0,
        headers: BTreeMap::new(),
    };
    assert!(config.validate().is_err());
}

#[test]
fn test_action_config_validate_invalid_scheme() {
    let config = ActionConfig::Webhook {
        url: "ftp://example.com".into(),
        timeout_seconds: 5,
        retry_count: 0,
        headers: BTreeMap::new(),
    };
    assert!(config.validate().unwrap_err().contains("http"));
}

#[test]
fn test_action_config_validate_timeout_zero() {
    let config = ActionConfig::Webhook {
        url: "https://example.com".into(),
        timeout_seconds: 0,
        retry_count: 0,
        headers: BTreeMap::new(),
    };
    assert!(config.validate().is_err());
}

#[test]
fn test_action_config_validate_timeout_too_high() {
    let config = ActionConfig::Webhook {
        url: "https://example.com".into(),
        timeout_seconds: 31,
        retry_count: 0,
        headers: BTreeMap::new(),
    };
    assert!(config.validate().is_err());
}

#[test]
fn test_action_config_validate_retry_too_high() {
    let config = ActionConfig::Webhook {
        url: "https://example.com".into(),
        timeout_seconds: 5,
        retry_count: 4,
        headers: BTreeMap::new(),
    };
    assert!(config.validate().is_err());
}

#[test]
fn test_action_on_error_default() {
    assert_eq!(ActionOnError::default(), ActionOnError::Continue);
}

#[test]
fn test_action_id_unique() {
    let id1 = FlowActionId::generate();
    let id2 = FlowActionId::generate();
    assert_ne!(id1, id2);
}

#[test]
fn test_flow_config_default_timeout() {
    let json = r#"{"project_id":"0192f3a4-7c1e-7b2a-9d4e-3f5a6b7c8d9e","flow_type":"authentication","steps":{},"updated_at":"2026-03-10T00:00:00Z"}"#;
    let config: FlowConfig = serde_json::from_str(json).unwrap();
    assert_eq!(config.timeout_seconds, 300);
}
