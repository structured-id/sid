// SPDX-License-Identifier: AGPL-3.0-only
//! The StructuredID CE engine library above `sid-authn` and `sid-authz`:
//! opening an installation, the required work it owes and its lifecycle on
//! the host's runtime. It has no transport, configuration source or concrete
//! store: a service binary and an embedding application hand it the same
//! parts.

pub mod account;
pub mod account_client;
pub mod account_push;
pub mod action_pages;
pub mod admin;
pub mod auth_mail;
pub mod authorization;
pub mod branding;
pub mod deliveries;
pub mod devices;
pub mod email_provider;
pub mod email_registration;
pub mod email_sign_in;
pub mod enrollment;
pub mod entry_connections;
pub mod federated_admission;
pub mod federated_record;
pub mod federation_site;
pub mod first_factor;
pub mod flows;
pub mod held_freshness;
pub mod identity;
pub mod installation;
pub mod invitation_delivery;
pub mod invitation_notice;
mod invited_mailbox;
pub mod lifecycle;
pub mod login_settings;
pub mod machines;
pub mod maintenance;
pub mod oauth;
mod paging;
pub mod passkey;
pub mod password;
pub mod password_operation;
pub mod pats;
pub mod projects;
pub mod provisioning;
pub mod public_settings;
pub mod rate_limit;
pub mod registration;
pub mod second_factor;
pub mod security;
#[cfg(feature = "test-support")]
pub mod session_commit_barrier;
pub mod sign_in;
pub mod signing_keys;
pub mod site;
pub mod site_setup;
pub mod snapshot;
pub mod upstream;
pub mod web_settings;
mod wire;
pub mod work;

#[cfg(test)]
mod test_support;

pub use installation::{
    Installation, InstallationError, InstallationSettings, IssuerSelection, Management,
};
pub use lifecycle::{Drained, Engine, EngineError, EngineParts, Running};
pub use maintenance::{AuditRetention, AuditStorage, CeMaintenance, Maintenance, RetentionAction};
