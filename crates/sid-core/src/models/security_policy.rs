// SPDX-License-Identifier: AGPL-3.0-only
//! Security Policy domain model.
//!
//! Defines the organizational security policy with sub-policies for
//! authentication, identifiers, passwords, devices, sessions, and enforcement.
//!
//! The policy is hardcoded via constants.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::device::DeviceAssurance;
use super::mfa::MfaMethod;
use super::session::AuthLevel;

// ── CE hardcoded security policy constants ──────────────────────

/// CE: Minimum authentication context class.
pub const CE_MIN_ACR: AuthLevel = AuthLevel::Basic;

/// CE: MFA is optional (user can enable voluntarily).
pub const CE_MFA_ENFORCEMENT: MfaEnforcement = MfaEnforcement::Optional;

/// CE: Phishing-resistant MFA not required.
pub const CE_REQUIRE_PHISHING_RESISTANT: bool = false;

/// CE: Single passkey with user verification satisfies MFA (NIST-aligned default).
/// When true: passkey login → standard assurance (no second factor needed).
/// When false: passkey login → basic, then require TOTP/second passkey for standard.
pub const CE_PASSKEY_SATISFIES_MFA: bool = true;

/// CE: Verified email required for access.
pub const CE_REQUIRE_VERIFIED_EMAIL: bool = true;

/// CE: Verified phone not required.
pub const CE_REQUIRE_VERIFIED_PHONE: bool = false;

/// CE: Phone verification expires after 180 days.
pub const CE_PHONE_VERIFICATION_TTL_DAYS: u32 = 180;

/// CE: Email verification never expires (0 = no expiry).
pub const CE_EMAIL_VERIFICATION_TTL_DAYS: u32 = 0;

/// CE: Accept federated OTP prolongation for identifier verification.
pub const CE_ACCEPT_FEDERATED_PROLONGATION: bool = true;

/// CE: Minimum password length.
pub const CE_PASSWORD_MIN_LENGTH: u32 = 8;

/// CE: Minimum uppercase characters.
pub const CE_PASSWORD_MIN_UPPERCASE: u32 = 1;

/// CE: Minimum lowercase characters.
pub const CE_PASSWORD_MIN_LOWERCASE: u32 = 1;

/// CE: Minimum digit characters.
pub const CE_PASSWORD_MIN_DIGITS: u32 = 1;

/// CE: Minimum symbol characters.
pub const CE_PASSWORD_MIN_SYMBOLS: u32 = 0;

/// CE: No forced password rotation (0 = disabled).
pub const CE_PASSWORD_MAX_AGE_DAYS: u32 = 0;

/// CE: Retained password history does not expire by age (0 = no limit).
pub const CE_PASSWORD_HISTORY_MAX_AGE_DAYS: u32 = 0;

/// CE: Every password change proves the current password (OWASP ASVS V6.2.3).
pub const CE_PASSWORD_CHANGE_CURRENT_PASSWORD: CurrentPasswordRule = CurrentPasswordRule::Always;

/// CE: No session lifetime limit (0 = unlimited).
pub const CE_SESSION_MAX_LIFETIME_HOURS: u32 = 0;

/// CE: No idle timeout (0 = unlimited).
pub const CE_SESSION_IDLE_TIMEOUT_HOURS: u32 = 0;

/// CE: No concurrent session limit (0 = unlimited).
pub const CE_SESSION_MAX_CONCURRENT: u32 = 0;

/// CE: two refresh credentials per native generation: the one a refresh
/// presents and a spare for its retry after a lost response.
pub const CE_NATIVE_REFRESH_GENERATION_SIZE: u32 = 2;

/// CE: a retry of a committed native refresh receives its result for 30
/// seconds, the OAuth refresh grace window's length.
pub const CE_NATIVE_REDELIVERY_WINDOW_SECONDS: u32 = 30;

/// CE: Session decay — full trust for 1 hour.
pub const CE_SESSION_DECAY_FULL_TRUST_HOURS: u32 = 1;

/// CE: Session decay — high trust for 4 hours.
pub const CE_SESSION_DECAY_HIGH_TRUST_HOURS: u32 = 4;

/// CE: Session decay — medium trust for 12 hours.
pub const CE_SESSION_DECAY_MEDIUM_TRUST_HOURS: u32 = 12;

/// CE: Passkey prompt mode (encouraged = allow skip).
pub const CE_PASSKEY_PROMPT_MODE: PasskeyPromptMode = PasskeyPromptMode::Encouraged;

/// CE: Max skip count before prompts stop (5 skips).
pub const CE_PASSKEY_PROMPT_SKIP_LIMIT: u32 = 5;

/// CE: Skip counter resets after 14 days of inactivity.
pub const CE_PASSKEY_PROMPT_SKIP_COOLDOWN_DAYS: u32 = 14;

/// CE: Open enrollment — anyone can register.
pub const CE_ENROLLMENT_MODE: EnrollmentMode = EnrollmentMode::Open;

/// CE: Default invite max uses (1 = single-use).
pub const CE_INVITE_DEFAULT_MAX_USES: u32 = 1;

/// CE: Default invite expiry (72 hours = 3 days).
pub const CE_INVITE_DEFAULT_EXPIRY_HOURS: u32 = 72;

/// CE: Track registration source metadata.
pub const CE_ENROLLMENT_TRACK_SOURCE: bool = true;

// ── ID type ─────────────────────────────────────────────────────

/// Unique identifier for a security policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecurityPolicyId(pub Uuid);

impl core::fmt::Display for SecurityPolicyId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl SecurityPolicyId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for SecurityPolicyId {
    fn default() -> Self {
        Self::new()
    }
}

// ── Enums ───────────────────────────────────────────────────────

/// Security policy enforcement mode.
///
/// Determines how policy violations are handled.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    /// Don't enforce — log violations only (monitoring mode).
    #[default]
    Audit,
    /// Soft enforcement — allow with grace period, notify user to comply.
    Soft,
    /// Hard enforcement — block immediately if policy not met.
    Hard,
}

impl EnforcementMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Soft => "soft",
            Self::Hard => "hard",
        }
    }
}

parse_stored!(EnforcementMode, "enforcement mode", [Audit, Soft, Hard]);

impl std::fmt::Display for EnforcementMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// MFA enforcement level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaEnforcement {
    /// User can enable MFA voluntarily.
    #[default]
    Optional,
    /// MFA is mandatory for all users.
    Required,
    /// Risk-based: MFA required when risk signals are elevated.
    Adaptive,
}

impl MfaEnforcement {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Optional => "optional",
            Self::Required => "required",
            Self::Adaptive => "adaptive",
        }
    }
}

impl std::fmt::Display for MfaEnforcement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Action taken when a soft-enforcement grace period expires.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraceExpiryAction {
    /// Block access until policy is met.
    #[default]
    Block,
    /// Suspend the profile.
    Suspend,
    /// Restrict to read-only access.
    ReadOnly,
}

impl GraceExpiryAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Suspend => "suspend",
            Self::ReadOnly => "read_only",
        }
    }
}

impl std::fmt::Display for GraceExpiryAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Passkey registration prompt mode.
///
/// Controls whether and how users are prompted to register a passkey.
/// The default is `Encouraged` (allow skip, escalate).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyPromptMode {
    /// Show prompt, allow skip (max N times with escalation).
    #[default]
    Encouraged,
    /// Must register passkey for full session (password = limited scope).
    Required,
    /// No prompts (voluntary only).
    None,
}

impl PasskeyPromptMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Encouraged => "encouraged",
            Self::Required => "required",
            Self::None => "none",
        }
    }
}

impl std::fmt::Display for PasskeyPromptMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// After which sign-in the passkey prompt is shown (site passkey policy
/// `show_after`); `Password` when the policy names none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyPromptShowAfter {
    /// A session whose sign-in used a password (`amr` `pwd`).
    #[default]
    Password,
    /// A session signed in by a mailed code or link and no password: its
    /// mailbox proved over a second channel (`amr` `mca`, RFC 8176 §2)
    /// without `pwd`, which a password's recovery code would carry with it.
    Otp,
    /// Any session.
    Any,
}

impl PasskeyPromptShowAfter {
    /// Whether a session whose sign-in recorded `amr` (RFC 8176) is one
    /// the prompt is shown after.
    pub fn admits(self, amr: &[String]) -> bool {
        let has = |method: &str| amr.iter().any(|m| m == method);
        match self {
            Self::Password => has("pwd"),
            Self::Otp => has("mca") && !has("pwd"),
            Self::Any => true,
        }
    }
}

/// Passkey prompt configuration.
///
/// Defines how the system prompts users to register passkeys
/// after password-based authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyPromptConfig {
    /// Prompt mode.
    pub mode: PasskeyPromptMode,

    /// Maximum times user can dismiss prompt before escalation stops.
    pub skip_limit: u32,

    /// Days after last skip before counter resets.
    pub skip_cooldown_days: u32,

    /// After which sign-in the prompt is shown; the documented default
    /// `password` when a stored policy names none.
    #[serde(default)]
    pub show_after: PasskeyPromptShowAfter,
}

/// Configuration for the invite system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteConfig {
    /// Default max uses for new invite codes. 1 = single-use.
    pub default_max_uses: u32,

    /// Default expiration duration in hours. 0 = no expiry.
    pub default_expiry_hours: u32,
}

/// Enrollment (registration) policy.
///
/// Controls who can create profiles and how registration is tracked.
/// Sub-policy of `SecurityPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentPolicy {
    /// Registration gating mode.
    pub mode: EnrollmentMode,

    /// Invite configuration (used when mode = InviteOnly).
    pub invite: InviteConfig,

    /// Allowed email domains (used when mode = DomainRestricted).
    pub allowed_domains: Vec<String>,

    /// Whether to track registration source metadata on profiles.
    pub track_source: bool,
}

// ── Network policy ──────────────────────────────────────────────

/// Network access restrictions.
///
/// Controls which IPs/locations can authenticate.
/// Sub-policy of `SecurityPolicy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Country restriction mode.
    pub country_mode: CountryMode,

    /// ISO 3166-1 alpha-2 country codes (used with AllowList/BlockList modes).
    pub countries: Vec<String>,

    /// Block logins from known Tor exit nodes.
    pub block_tor: bool,

    /// Block logins from datacenter/hosting provider IPs (ASN-based).
    pub block_datacenter_ips: bool,

    /// Reaction when a network policy violation is detected.
    pub violation_reaction: NetworkViolationReaction,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            country_mode: CountryMode::None,
            countries: Vec::new(),
            block_tor: false,
            block_datacenter_ips: false,
            violation_reaction: NetworkViolationReaction::Block,
        }
    }
}

/// Country restriction mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CountryMode {
    /// No country restrictions (default).
    #[default]
    None,
    /// Only listed countries are allowed.
    AllowList,
    /// Listed countries are blocked.
    BlockList,
}

impl CountryMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AllowList => "allow_list",
            Self::BlockList => "block_list",
        }
    }
}

impl std::fmt::Display for CountryMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reaction when a network policy violation is detected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkViolationReaction {
    /// Block the request (deny login).
    #[default]
    Block,
    /// Require step-up authentication (MFA re-verification).
    StepUp,
    /// Allow but alert the admin.
    Alert,
}

impl NetworkViolationReaction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::StepUp => "step_up",
            Self::Alert => "alert",
        }
    }
}

impl std::fmt::Display for NetworkViolationReaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Registration gating mode.
///
/// Controls who can self-register on the instance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentMode {
    /// Anyone can register. Default for new instances.
    #[default]
    Open,
    /// Registration only with a valid invite code.
    InviteOnly,
    /// Only admin can create profiles (SCIM, admin-ui, API).
    AdminOnly,
    /// Only users with email in allowed domains can self-register.
    DomainRestricted,
}

impl EnrollmentMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InviteOnly => "invite_only",
            Self::AdminOnly => "admin_only",
            Self::DomainRestricted => "domain_restricted",
        }
    }
}

parse_stored!(
    EnrollmentMode,
    "enrollment mode",
    [Open, InviteOnly, AdminOnly, DomainRestricted]
);

impl std::fmt::Display for EnrollmentMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── Sub-policy structs ──────────────────────────────────────────

/// Authentication policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthPolicy {
    /// Minimum authentication context class (maps to NIST AAL).
    pub min_acr: AuthLevel,

    /// MFA enforcement level.
    pub mfa_enforcement: MfaEnforcement,

    /// Allowed MFA methods for enrollment.
    pub allowed_mfa_methods: Vec<MfaMethod>,

    /// Required authentication methods (RFC 8176 `amr` claim).
    /// All listed methods must be present in the session's amr.
    pub required_amr: Vec<String>,

    /// Whether at least one enrolled MFA factor must be phishing-resistant.
    pub require_phishing_resistant: bool,

    /// Whether a single passkey with user verification satisfies MFA requirement.
    /// When true (default): passkey login → standard assurance (inherent MFA:
    /// possession of device + biometric/PIN = two NIST factors).
    /// When false: passkey login → basic, requires additional factor for standard.
    pub passkey_satisfies_mfa: bool,
}

/// Principal verification policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrincipalPolicy {
    /// Require a verified email address for access.
    pub require_verified_email: bool,

    /// Require a verified phone number for access.
    pub require_verified_phone: bool,

    /// Phone verification expiry (days). 0 = never expires.
    pub phone_verification_ttl_days: u32,

    /// Email verification expiry (days). 0 = never expires.
    pub email_verification_ttl_days: u32,

    /// Whether to accept federated OTP prolongation as re-verification.
    pub accept_federated_prolongation: bool,
}

/// Password complexity and rotation policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordPolicy {
    /// Minimum password length.
    pub min_length: u32,

    /// Minimum uppercase characters.
    pub min_uppercase: u32,

    /// Minimum lowercase characters.
    pub min_lowercase: u32,

    /// Minimum digit characters.
    pub min_digits: u32,

    /// Minimum symbol characters.
    pub min_symbols: u32,

    /// Maximum password age in days. 0 = no forced rotation.
    pub max_age_days: u32,

    /// When a password change must prove the current password.
    pub change_current_password: CurrentPasswordRule,

    /// Days an accepted password is kept in its owner's history, counted
    /// from its acceptance; the owner's newest accepted password always
    /// stays. Applied when the owner next installs a password. 0 = no limit.
    #[serde(default)]
    pub history_max_age_days: u32,
}

/// When a password change must prove the current password. A reset under a
/// verified reset session never does: that session is its authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CurrentPasswordRule {
    /// Every change.
    Always,
    /// Only once this many minutes have passed since the session last
    /// authenticated. The credential-binding freshness window still bounds
    /// it: a longer value behaves as that window.
    AfterMinutes(u32),
}

/// Device trust policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePolicy {
    /// Minimum device assurance level for access.
    pub min_assurance: DeviceAssurance,

    /// Maximum number of trusted devices per profile.
    pub max_trusted_devices: u32,

    /// Days of inactivity before a device is untrusted.
    pub inactivity_days: u32,
}

/// Session decay configuration.
///
/// Defines how long each trust level lasts after authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDecayConfig {
    /// Hours of full trust after authentication.
    pub full_trust_hours: u32,

    /// Hours of high trust after authentication.
    pub high_trust_hours: u32,

    /// Hours of medium trust after authentication. Beyond this = low trust.
    pub medium_trust_hours: u32,
}

/// Session lifetime and concurrency policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionPolicy {
    /// Maximum session lifetime in hours. 0 = unlimited.
    pub max_lifetime_hours: u32,

    /// Idle timeout in hours. 0 = unlimited.
    pub idle_timeout_hours: u32,

    /// Session trust decay thresholds.
    pub decay: SessionDecayConfig,

    /// Maximum concurrent sessions per profile. 0 = unlimited.
    pub max_concurrent_sessions: u32,

    /// Refresh credentials in each generation of a native session, 1 to
    /// `NATIVE_GENERATION_SIZE_MAX`.
    pub native_refresh_generation_size: u32,

    /// Seconds a committed native refresh is delivered again to a retry of
    /// its exchange.
    pub native_redelivery_window_seconds: u32,
}

/// Enforcement configuration.
///
/// Controls how policy violations are handled.
/// In CE, enforcement is always `Hard` with no grace periods.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcementConfig {
    /// Enforcement mode (audit / soft / hard).
    pub mode: EnforcementMode,

    /// Grace period in days for soft enforcement. 0 = no grace (CE default).
    pub grace_period_days: u32,

    /// Action when grace period expires.
    pub on_grace_expiry: GraceExpiryAction,

    /// Reminder schedule (days before grace expiry to send reminders).
    /// Example: `[14, 7, 3, 1]` means reminders at 14, 7, 3, and 1 days before expiry.
    pub reminder_schedule: Vec<u32>,
}

// ── SecurityPolicy (aggregate) ──────────────────────────────────

/// Organization-level security policy.
///
/// Aggregates all sub-policies into a single configuration.
/// A single hardcoded policy is used (via `ce_default()`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPolicy {
    pub id: SecurityPolicyId,

    /// Human-readable policy name (e.g., "Default", "NIST AAL2", "PCI DSS v4").
    pub name: String,

    /// Authentication requirements.
    pub auth: AuthPolicy,

    /// Principal verification requirements.
    pub principal: PrincipalPolicy,

    /// Password complexity and rotation rules.
    pub password: PasswordPolicy,

    /// Device trust requirements.
    pub device: DevicePolicy,

    /// Session lifetime and decay rules.
    pub session: SessionPolicy,

    /// Passkey registration prompt behavior.
    pub passkey_prompt: PasskeyPromptConfig,

    /// Enforcement behavior.
    pub enforcement: EnforcementConfig,

    /// Enrollment (registration) policy.
    pub enrollment: EnrollmentPolicy,

    /// Network access restrictions (country, Tor, datacenter IPs).
    pub network: NetworkPolicy,

    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl SecurityPolicy {
    /// Whether this policy allows magic links: they are weak possession, so only
    /// a site that requires no more than basic assurance may enable them.
    pub fn permits_magic_links(&self) -> bool {
        self.auth.min_acr <= AuthLevel::Basic
    }

    /// CE hardcoded security policy with sensible defaults.
    ///
    /// In CE, this is the only policy — not configurable via UI or API.
    /// Equivalent to NIST SP 800-63B AAL1 baseline.
    pub fn ce_default() -> Self {
        let now = Timestamp::now();
        Self {
            id: SecurityPolicyId(Uuid::nil()),
            name: "CE Default".to_string(),
            auth: AuthPolicy {
                min_acr: CE_MIN_ACR,
                mfa_enforcement: CE_MFA_ENFORCEMENT,
                allowed_mfa_methods: vec![
                    MfaMethod::WebAuthn,
                    MfaMethod::Totp,
                    MfaMethod::SmsOtp,
                    MfaMethod::Recovery,
                ],
                required_amr: Vec::new(),
                require_phishing_resistant: CE_REQUIRE_PHISHING_RESISTANT,
                passkey_satisfies_mfa: CE_PASSKEY_SATISFIES_MFA,
            },
            principal: PrincipalPolicy {
                require_verified_email: CE_REQUIRE_VERIFIED_EMAIL,
                require_verified_phone: CE_REQUIRE_VERIFIED_PHONE,
                phone_verification_ttl_days: CE_PHONE_VERIFICATION_TTL_DAYS,
                email_verification_ttl_days: CE_EMAIL_VERIFICATION_TTL_DAYS,
                accept_federated_prolongation: CE_ACCEPT_FEDERATED_PROLONGATION,
            },
            password: PasswordPolicy {
                min_length: CE_PASSWORD_MIN_LENGTH,
                min_uppercase: CE_PASSWORD_MIN_UPPERCASE,
                min_lowercase: CE_PASSWORD_MIN_LOWERCASE,
                min_digits: CE_PASSWORD_MIN_DIGITS,
                min_symbols: CE_PASSWORD_MIN_SYMBOLS,
                max_age_days: CE_PASSWORD_MAX_AGE_DAYS,
                change_current_password: CE_PASSWORD_CHANGE_CURRENT_PASSWORD,
                history_max_age_days: CE_PASSWORD_HISTORY_MAX_AGE_DAYS,
            },
            device: DevicePolicy {
                min_assurance: DeviceAssurance::Unknown,
                max_trusted_devices: 10,
                inactivity_days: 90,
            },
            session: SessionPolicy {
                max_lifetime_hours: CE_SESSION_MAX_LIFETIME_HOURS,
                idle_timeout_hours: CE_SESSION_IDLE_TIMEOUT_HOURS,
                decay: SessionDecayConfig {
                    full_trust_hours: CE_SESSION_DECAY_FULL_TRUST_HOURS,
                    high_trust_hours: CE_SESSION_DECAY_HIGH_TRUST_HOURS,
                    medium_trust_hours: CE_SESSION_DECAY_MEDIUM_TRUST_HOURS,
                },
                max_concurrent_sessions: CE_SESSION_MAX_CONCURRENT,
                native_refresh_generation_size: CE_NATIVE_REFRESH_GENERATION_SIZE,
                native_redelivery_window_seconds: CE_NATIVE_REDELIVERY_WINDOW_SECONDS,
            },
            passkey_prompt: PasskeyPromptConfig {
                mode: CE_PASSKEY_PROMPT_MODE,
                skip_limit: CE_PASSKEY_PROMPT_SKIP_LIMIT,
                skip_cooldown_days: CE_PASSKEY_PROMPT_SKIP_COOLDOWN_DAYS,
                show_after: PasskeyPromptShowAfter::Password,
            },
            enforcement: EnforcementConfig {
                mode: EnforcementMode::Hard,
                grace_period_days: 0,
                on_grace_expiry: GraceExpiryAction::Block,
                reminder_schedule: Vec::new(),
            },
            enrollment: EnrollmentPolicy {
                mode: CE_ENROLLMENT_MODE,
                invite: InviteConfig {
                    default_max_uses: CE_INVITE_DEFAULT_MAX_USES,
                    default_expiry_hours: CE_INVITE_DEFAULT_EXPIRY_HOURS,
                },
                allowed_domains: Vec::new(),
                track_source: CE_ENROLLMENT_TRACK_SOURCE,
            },
            network: NetworkPolicy::default(),
            created_at: now,
            updated_at: now,
        }
    }
}

#[cfg(test)]
mod tests;
