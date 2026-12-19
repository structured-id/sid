// SPDX-License-Identifier: AGPL-3.0-only
//! Device domain model.
//!
//! Tracks known devices per profile for trust management,
//! anomaly detection, and session scoping.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::ProfileId;

/// Validated UUIDv7 identifier of a device; construction and decoding go through `sid_ids`.
pub use sid_ids::DeviceId;

/// Device type classification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    /// Desktop or laptop browser.
    #[default]
    Desktop,
    /// Mobile phone or tablet.
    Mobile,
    /// Headless browser or API client.
    Browser,
    /// IoT device (smart lock, terminal).
    Iot,
    /// Embedded system (POS terminal, kiosk).
    Embedded,
}

impl DeviceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Mobile => "mobile",
            Self::Browser => "browser",
            Self::Iot => "iot",
            Self::Embedded => "embedded",
        }
    }
}

impl std::fmt::Display for DeviceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Device assurance level — how much the system trusts this device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceAssurance {
    /// Never seen before or unverified.
    #[default]
    Unknown,
    /// Seen before, device fingerprint matches.
    Recognized,
    /// User explicitly trusted this device.
    Trusted,
    /// Managed by organization (MDM-enrolled).
    Managed,
}

impl DeviceAssurance {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Recognized => "recognized",
            Self::Trusted => "trusted",
            Self::Managed => "managed",
        }
    }

    /// Minimum assurance for skipping step-up on sensitive operations.
    pub fn satisfies_step_up(&self) -> bool {
        matches!(self, Self::Trusted | Self::Managed)
    }
}

parse_stored!(
    DeviceType,
    "device type",
    [Desktop, Mobile, Browser, Iot, Embedded]
);
parse_stored!(
    DeviceAssurance,
    "device assurance",
    [Unknown, Recognized, Trusted, Managed]
);

impl std::fmt::Display for DeviceAssurance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Known device associated with a profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub profile_id: ProfileId,

    /// User-provided label (e.g., "iPhone 15 Pro", "Work Laptop").
    pub display_name: Option<String>,

    pub device_type: DeviceType,

    /// Operating system (e.g., "macOS 15", "iOS 18", "Windows 11").
    pub os_info: Option<String>,

    /// Device assurance level.
    pub assurance: DeviceAssurance,

    /// Whether the user explicitly trusted this device
    /// (e.g., "remember this device" checkbox).
    pub trusted: bool,

    /// Whether hardware attestation was verified.
    pub hardware_attested: bool,

    /// Opaque fingerprint for device recognition.
    /// Not stored in plaintext — hashed or encrypted.
    pub fingerprint_hash: Option<String>,

    /// Last known geographic location (country/region).
    /// NOT the exact IP — used for anomaly detection.
    pub last_ip_geo: Option<String>,

    pub first_seen_at: Timestamp,
    pub last_seen_at: Timestamp,
}

impl Device {
    pub fn new(profile_id: ProfileId, device_type: DeviceType) -> Self {
        let now = Timestamp::now();
        Self {
            id: DeviceId::generate(),
            profile_id,
            display_name: None,
            device_type,
            os_info: None,
            assurance: DeviceAssurance::Unknown,
            trusted: false,
            hardware_attested: false,
            fingerprint_hash: None,
            last_ip_geo: None,
            first_seen_at: now,
            last_seen_at: now,
        }
    }

    /// Record activity — update last seen timestamp.
    pub fn touch(&mut self) {
        self.last_seen_at = Timestamp::now();
    }

    /// Mark as trusted by user.
    pub fn trust(&mut self) {
        self.trusted = true;
        if self.assurance == DeviceAssurance::Unknown
            || self.assurance == DeviceAssurance::Recognized
        {
            self.assurance = DeviceAssurance::Trusted;
        }
        self.last_seen_at = Timestamp::now();
    }

    /// Revoke trust.
    pub fn revoke_trust(&mut self) {
        self.trusted = false;
        if self.assurance == DeviceAssurance::Trusted {
            self.assurance = DeviceAssurance::Recognized;
        }
        self.last_seen_at = Timestamp::now();
    }

    /// Days since last activity.
    pub fn days_inactive(&self) -> i64 {
        Timestamp::now().duration_since(self.last_seen_at).as_secs() / 86_400
    }
}

/// CE hardcoded device policy.
pub const MAX_TRUSTED_DEVICES: usize = 10;
pub const DEVICE_INACTIVITY_DAYS: u32 = 90;

/// The outcome of trusting or distrusting a stored device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTrustChange {
    /// The device's trust changed.
    Changed,
    /// The device already had the requested trust.
    Unchanged,
    /// No such device.
    NotFound,
    /// Its profile already trusts the maximum number of devices.
    LimitReached,
}

#[cfg(test)]
mod tests;
