// SPDX-License-Identifier: AGPL-3.0-only
//! gRPC service implementations for StructuredID.
//!
//! Each module implements a tonic-generated server trait, reusing
//! the same business logic and storage layer as the REST handlers.

pub mod account_service;
pub mod admin_service;
pub mod auth_flow_service;
pub mod auth_service;
pub mod authz_service;
pub mod branding_service;
pub mod claim_freshness_service;
pub(crate) mod convert;
pub mod delivery_service;
pub mod enrollment_service;
pub mod entry_connection_service;
pub mod event_stream_service;
pub mod federated_entry_service;
pub mod federation_site_service;
pub mod flow_service;
pub mod governance_service;
pub mod identity_service;
pub mod invitation_return_service;
pub mod key_service;
#[allow(dead_code)]
pub mod machine_user_service;
mod native_session;
pub mod oidc_issuer_service;
pub mod oidc_provider_service;
#[allow(dead_code)]
pub mod pat_service;
pub mod project_service;
#[cfg(feature = "scim")]
pub mod provisioning_service;
pub mod public_ui_settings_service;
pub mod realm_service;
pub mod security_service;
pub mod site_lookup_service;
pub mod site_service;
pub mod system_integration_service;
pub mod trace_context;
pub mod upstream_service;

#[cfg(feature = "dev-perf-test")]
pub mod test_service;
