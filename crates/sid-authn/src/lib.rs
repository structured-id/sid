// SPDX-License-Identifier: AGPL-3.0-only
//! StructuredID Authentication
//!
//! Core authentication implementations for StructuredID:
//! - OAuth 2.0 / OpenID Connect
//! - WebAuthn / Passkeys
//! - OPAQUE password authentication
//! - TOTP (RFC 6238) MFA
//! - Recovery Codes (fallback MFA)
//! - JWT token management

// Many auth modules are implemented but not yet wired into the server.
// Suppress dead_code until integration is complete.
#![allow(dead_code)]

pub mod account_api;
pub mod account_closure;
pub mod account_roles;
pub mod admin_claim;
pub mod anomaly;
pub mod application_session;
pub mod auth_mail;
pub mod backchannel_logout;
pub mod bearer_secret;
pub mod bff_session;
pub mod browser_session;
pub mod caller;
pub mod captcha;
#[cfg(feature = "keyed")]
pub mod ceremony_context;
pub mod challenge_store;
pub mod claim_mapping;
pub mod client_assertion;
pub mod client_auth;
pub mod client_connection;
pub mod client_key;
pub mod connector_auth;
pub mod credential_enrollment;
pub mod data_export;
pub mod dcr;
pub mod delegated_auth;
pub mod device_auth;
pub mod device_key_proof;
pub mod dpop;
pub mod email;
pub mod event_relay;
pub mod federated_entry;
pub mod field_keys;
pub mod geoip;
pub mod grant;
pub mod installation_dek;
pub mod instance_org;
pub mod instance_secret;
pub mod ip_intelligence;
pub mod issuer;
pub mod issuer_directory;
pub mod issuer_state;
pub mod jwt;
pub mod legacy_hash;
pub mod login_policy;
pub mod machine_auth;
pub mod magic_link;
pub mod migration;
#[cfg(feature = "keyed")]
pub mod native_session;
pub mod normalize;
pub mod noticed_invitation;
pub mod oauth2;
pub mod opaque;
pub mod opaque_zkpp;
#[cfg(feature = "keyed")]
pub mod operation;
pub mod otp;
pub mod passkey_prompt;
pub mod password_history;
#[cfg(feature = "password-operation")]
pub mod password_operation;
pub mod password_reset;
pub mod password_sign_in;
pub mod principal_contest;
#[cfg(feature = "oidc-provider")]
pub mod provider;
pub mod push;
pub(crate) mod recovery;
#[cfg(feature = "oidc-provider")]
pub mod registered_client;
pub mod relying_party;
pub mod resource;
pub mod resource_token;
pub mod revocation_cache;
pub mod revocation_cascade;
pub mod sealed_secret;
#[cfg(feature = "keyed")]
pub mod second_factor;
pub mod service_auth;
pub mod session_limit;
pub mod session_revocation;
#[cfg(feature = "keyed")]
pub mod sign_in_delivery;
pub mod sign_in_security;
pub mod snapshot_rules;
pub mod step_up;
pub mod subject;
pub mod system_integration;
pub mod target;
#[cfg(test)]
mod test_support;
pub mod token_state;
pub(crate) mod totp;
pub mod upstream;
pub mod webauthn;
pub mod work_runner;

#[cfg(test)]
#[path = "../../../tests/support/crypto.rs"]
mod test_crypto;

// TOTP seed import/migration utilities + verification + enrollment helpers
pub use totp::{
    TOTP_DIGITS, TOTP_PERIOD, TotpImportError, TotpReplayGuard, base32_decode, base32_encode,
    generate_current_totp, generate_next_totp, generate_secret, import_totp_enrollment, totp_step,
    validate_totp_seed, verify_imported_totp_seed, verify_totp,
};

// Recovery code generation + verification helpers
pub use recovery::{generate_recovery_codes, hash_code, normalize_code};
