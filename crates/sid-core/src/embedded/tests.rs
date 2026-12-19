use super::*;

#[test]
fn test_default_storage_config() {
    let config = EmbeddedStorageConfig::default();
    assert_eq!(config.backend, EmbeddedBackendType::Sqlite);
    assert!(config.wal_mode);
    assert_eq!(config.max_size_mb, 512);
}

#[test]
fn test_default_upstream_sync_config() {
    let config = UpstreamSyncConfig::default();
    assert_eq!(config.offline_grace_period_secs, 259200); // 72h
    assert_eq!(config.sync_interval_secs, 300);
}

#[test]
fn test_default_device_fleet_config() {
    let config = DeviceFleetConfig::default();
    assert_eq!(config.max_devices, 1000);
    assert!(!config.auto_enroll);
}

#[test]
fn test_upstream_cache_entry() {
    let entry = UpstreamCacheEntry::new("crl", "{}", 3600);
    assert!(!entry.is_expired());
    assert!(entry.is_within_grace(3600));
}

#[test]
fn test_upstream_cache_expired() {
    let mut entry = UpstreamCacheEntry::new("crl", "{}", 3600);
    // Simulate expiry
    entry.expires_at = Timestamp::now() - SignedDuration::from_secs(1);
    assert!(entry.is_expired());
    // But within grace
    assert!(entry.is_within_grace(3600));
}

#[test]
fn test_hub_sync_state_new() {
    let state = HubSyncState::new();
    assert_eq!(state.status, OfflineStatus::OfflineExpired);
    assert!(state.last_sync.is_none());
    assert!(state.should_block_new_enrollments());
}

#[test]
fn test_hub_sync_success() {
    let mut state = HubSyncState::new();
    state.record_sync_success();
    assert_eq!(state.status, OfflineStatus::Online);
    assert!(state.last_sync.is_some());
    assert!(!state.should_block_new_enrollments());
}

#[test]
fn test_hub_sync_failure_within_grace() {
    let mut state = HubSyncState::new();
    state.record_sync_success();
    state.record_sync_failure(259200); // 72h grace
    assert_eq!(state.status, OfflineStatus::OfflineGrace);
    assert!(!state.should_block_new_enrollments());
}

#[test]
fn test_device_registration() {
    let device = DeviceRegistration::new(
        "sensor-001",
        HubProfileType::Device,
        EmbeddedCredentialType::ClientCert,
    );
    assert!(device.active);
    assert!(!device.is_credential_expired());
}

#[test]
fn test_device_deactivation() {
    let mut device = DeviceRegistration::new(
        "sensor-002",
        HubProfileType::Device,
        EmbeddedCredentialType::Psk,
    );
    device.deactivate();
    assert!(!device.active);
}

#[test]
fn test_device_credential_expiry() {
    let mut device = DeviceRegistration::new(
        "sensor-003",
        HubProfileType::Device,
        EmbeddedCredentialType::Token,
    );
    device.credential_expires_at = Some(Timestamp::now() - SignedDuration::from_hours(1));
    assert!(device.is_credential_expired());
}

#[test]
fn test_device_needs_rotation() {
    let mut device = DeviceRegistration::new(
        "sensor-004",
        HubProfileType::Device,
        EmbeddedCredentialType::ClientCert,
    );
    // Expires in 3 days, rotation window is 7 days → needs rotation
    device.credential_expires_at = Some(Timestamp::now() + SignedDuration::from_hours(72));
    assert!(device.needs_rotation(7 * 86400));
}

#[test]
fn test_local_audit_entry() {
    let entry = LocalAuditEntry::new(1, "admin", "device.enroll")
        .with_target("sensor-001")
        .with_detail("ip", "192.168.1.100");
    assert_eq!(entry.action, "device.enroll");
    assert_eq!(entry.target.as_deref(), Some("sensor-001"));
    assert!(entry.detail.unwrap().contains_key("ip"));
}

#[test]
fn test_config_serde_roundtrip() {
    let config = EmbeddedConfig {
        storage: EmbeddedStorageConfig::default(),
        upstream: UpstreamSyncConfig::default(),
        local_rbac: LocalRbacConfig {
            roles: vec![RoleDefinition {
                name: "operator".to_string(),
                permissions: vec!["device:read".to_string(), "device:control".to_string()],
            }],
        },
        device_fleet: DeviceFleetConfig::default(),
    };
    let json = serde_json::to_string(&config).unwrap();
    let parsed: EmbeddedConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.local_rbac.roles.len(), 1);
    assert_eq!(parsed.local_rbac.roles[0].permissions.len(), 2);
}

#[test]
fn test_offline_status_serde() {
    let statuses = vec![
        OfflineStatus::Online,
        OfflineStatus::OfflineGrace,
        OfflineStatus::OfflineExpired,
    ];
    for s in statuses {
        let json = serde_json::to_string(&s).unwrap();
        let parsed: OfflineStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, s);
    }
}

#[test]
fn test_hub_profile_type_serde() {
    let types = vec![
        HubProfileType::Device,
        HubProfileType::Operator,
        HubProfileType::Admin,
    ];
    for t in types {
        let json = serde_json::to_string(&t).unwrap();
        let parsed: HubProfileType = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, t);
    }
}

#[test]
fn test_credential_type_serde() {
    let types = vec![
        EmbeddedCredentialType::ClientCert,
        EmbeddedCredentialType::Token,
        EmbeddedCredentialType::Psk,
    ];
    for t in types {
        let json = serde_json::to_string(&t).unwrap();
        let parsed: EmbeddedCredentialType = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, t);
    }
}
