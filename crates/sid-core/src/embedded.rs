// SPDX-License-Identifier: AGPL-3.0-only
//! Embedded hub and device configuration types.
//!
//! Supports two deployment profiles:
//! - `embedded-hub`: SQLite-backed hub with RBAC and upstream sync (~5-8 MB)
//! - `device-auth`: Minimal token validation only (~1-2 MB)
//!
//! Feature flags control compile-time exclusion of unused code.

use std::collections::HashMap;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ────────────────── Configuration ──────────────────

/// Top-level embedded hub configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedConfig {
    /// Storage backend settings.
    pub storage: EmbeddedStorageConfig,
    /// Upstream sync settings.
    pub upstream: UpstreamSyncConfig,
    /// Local RBAC configuration.
    pub local_rbac: LocalRbacConfig,
    /// Device fleet management.
    pub device_fleet: DeviceFleetConfig,
}

/// Embedded storage configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedStorageConfig {
    /// Storage backend type.
    pub backend: EmbeddedBackendType,
    /// Database file path (SQLite).
    pub path: String,
    /// Enable WAL mode for concurrent reads.
    pub wal_mode: bool,
    /// Maximum database size in MB (alert threshold).
    pub max_size_mb: u64,
}

impl Default for EmbeddedStorageConfig {
    fn default() -> Self {
        Self {
            backend: EmbeddedBackendType::Sqlite,
            path: "/var/lib/sid/hub.db".to_string(),
            wal_mode: true,
            max_size_mb: 512,
        }
    }
}

/// Embedded storage backend type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddedBackendType {
    Sqlite,
}

/// Upstream synchronization configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamSyncConfig {
    /// Upstream SID instance URL.
    pub url: String,
    /// Sync interval in seconds.
    pub sync_interval_secs: u64,
    /// Offline grace period in seconds (default: 72h = 259200).
    pub offline_grace_period_secs: u64,
}

impl Default for UpstreamSyncConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            sync_interval_secs: 300,           // 5 minutes
            offline_grace_period_secs: 259200, // 72 hours
        }
    }
}

impl UpstreamSyncConfig {
    /// Default offline grace period (72 hours).
    pub const DEFAULT_GRACE_PERIOD_SECS: u64 = 259200;
}

/// Local RBAC configuration (hub-specific roles, not synced from upstream).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalRbacConfig {
    /// Role definitions.
    pub roles: Vec<RoleDefinition>,
}

/// A role definition for local RBAC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleDefinition {
    /// Role name.
    pub name: String,
    /// Permissions granted by this role.
    pub permissions: Vec<String>,
}

/// Device fleet management configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceFleetConfig {
    /// Maximum number of managed devices.
    pub max_devices: u32,
    /// Auto-enroll new devices on first connection.
    pub auto_enroll: bool,
    /// Credential TTL in seconds.
    pub credential_ttl_secs: u64,
    /// Credential rotation window in seconds.
    pub rotation_window_secs: u64,
}

impl Default for DeviceFleetConfig {
    fn default() -> Self {
        Self {
            max_devices: 1000,
            auto_enroll: false,
            credential_ttl_secs: 86400 * 30, // 30 days
            rotation_window_secs: 86400 * 7, // 7 days before expiry
        }
    }
}

// ────────────────── Profile Types ──────────────────

/// Embedded hub profile type (simplified from full SID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubProfileType {
    /// IoT device.
    Device,
    /// Human operator.
    Operator,
    /// Hub administrator.
    Admin,
}

/// Embedded credential type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddedCredentialType {
    /// X.509 client certificate.
    ClientCert,
    /// Bearer token (JWT or opaque).
    Token,
    /// Pre-shared key.
    Psk,
}

// ────────────────── Upstream Cache ──────────────────

/// Cached data from upstream SID instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamCacheEntry {
    /// Cache key (e.g., "crl", "ca_pubkeys", "policies").
    pub key: String,
    /// Cached value (JSON-encoded).
    pub value: String,
    /// When this entry was fetched from upstream.
    pub fetched_at: Timestamp,
    /// When this entry expires.
    pub expires_at: Timestamp,
}

impl UpstreamCacheEntry {
    pub fn new(key: impl Into<String>, value: impl Into<String>, ttl_secs: u64) -> Self {
        let now = Timestamp::now();
        Self {
            key: key.into(),
            value: value.into(),
            fetched_at: now,
            expires_at: now + SignedDuration::from_secs(ttl_secs as i64),
        }
    }

    /// Whether this cache entry has expired.
    pub fn is_expired(&self) -> bool {
        Timestamp::now() > self.expires_at
    }

    /// Whether this entry is within the grace period.
    pub fn is_within_grace(&self, grace_secs: u64) -> bool {
        let grace_deadline = self.expires_at + SignedDuration::from_secs(grace_secs as i64);
        Timestamp::now() <= grace_deadline
    }
}

// ────────────────── Offline Status ──────────────────

/// Offline status of the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfflineStatus {
    /// Connected to upstream, operating normally.
    Online,
    /// Disconnected but within grace period.
    OfflineGrace,
    /// Disconnected and grace period expired.
    OfflineExpired,
}

/// Hub connectivity and sync state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubSyncState {
    /// Current offline status.
    pub status: OfflineStatus,
    /// Last successful sync time.
    pub last_sync: Option<Timestamp>,
    /// Number of consecutive sync failures.
    pub consecutive_failures: u32,
    /// Pending changes to push to upstream.
    pub pending_changes: u64,
}

impl HubSyncState {
    /// Create initial sync state (not yet synced).
    pub fn new() -> Self {
        Self {
            status: OfflineStatus::OfflineExpired,
            last_sync: None,
            consecutive_failures: 0,
            pending_changes: 0,
        }
    }

    /// Record a successful sync.
    pub fn record_sync_success(&mut self) {
        self.status = OfflineStatus::Online;
        self.last_sync = Some(Timestamp::now());
        self.consecutive_failures = 0;
    }

    /// Record a sync failure.
    pub fn record_sync_failure(&mut self, grace_period_secs: u64) {
        self.consecutive_failures += 1;
        self.status = match self.last_sync {
            Some(last) => {
                let elapsed = Timestamp::now().duration_since(last).as_secs() as u64;
                if elapsed <= grace_period_secs {
                    OfflineStatus::OfflineGrace
                } else {
                    OfflineStatus::OfflineExpired
                }
            }
            None => OfflineStatus::OfflineExpired,
        };
    }

    /// Whether new device enrollments should be blocked.
    pub fn should_block_new_enrollments(&self) -> bool {
        self.status == OfflineStatus::OfflineExpired
    }
}

impl Default for HubSyncState {
    fn default() -> Self {
        Self::new()
    }
}

// ────────────────── Local Audit ──────────────────

/// Local audit entry (simplified, no tamper-evidence).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAuditEntry {
    /// Sequential ID.
    pub id: u64,
    /// When the event occurred.
    pub timestamp: Timestamp,
    /// Actor who performed the action.
    pub actor_id: String,
    /// Action performed.
    pub action: String,
    /// Target of the action.
    pub target: Option<String>,
    /// Additional detail (JSON).
    pub detail: Option<HashMap<String, String>>,
}

impl LocalAuditEntry {
    pub fn new(id: u64, actor_id: impl Into<String>, action: impl Into<String>) -> Self {
        Self {
            id,
            timestamp: Timestamp::now(),
            actor_id: actor_id.into(),
            action: action.into(),
            target: None,
            detail: None,
        }
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.detail
            .get_or_insert_with(HashMap::new)
            .insert(key.into(), value.into());
        self
    }
}

// ────────────────── Device Registration ──────────────────

/// Device registration record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRegistration {
    /// Unique device ID.
    pub device_id: Uuid,
    /// Device name/label.
    pub name: String,
    /// Profile type.
    pub profile_type: HubProfileType,
    /// Credential type used.
    pub credential_type: EmbeddedCredentialType,
    /// When the device was enrolled.
    pub enrolled_at: Timestamp,
    /// When the credential expires.
    pub credential_expires_at: Option<Timestamp>,
    /// Whether the device is active.
    pub active: bool,
}

impl DeviceRegistration {
    pub fn new(
        name: impl Into<String>,
        profile_type: HubProfileType,
        credential_type: EmbeddedCredentialType,
    ) -> Self {
        Self {
            device_id: Uuid::new_v4(),
            name: name.into(),
            profile_type,
            credential_type,
            enrolled_at: Timestamp::now(),
            credential_expires_at: None,
            active: true,
        }
    }

    /// Whether the credential has expired.
    pub fn is_credential_expired(&self) -> bool {
        self.credential_expires_at
            .is_some_and(|exp| Timestamp::now() > exp)
    }

    /// Whether this device needs credential rotation.
    pub fn needs_rotation(&self, rotation_window_secs: u64) -> bool {
        match self.credential_expires_at {
            Some(exp) => {
                let rotate_at = exp - SignedDuration::from_secs(rotation_window_secs as i64);
                Timestamp::now() >= rotate_at
            }
            None => false,
        }
    }

    /// Deactivate the device.
    pub fn deactivate(&mut self) {
        self.active = false;
    }
}

#[cfg(test)]
mod tests;
