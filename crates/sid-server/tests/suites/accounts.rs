//! Accounts and what they hold: enrollment, credentials, contacts, consent,
//! data export and closure.

#[path = "../common/mod.rs"]
mod common;

#[path = "../account_bff_e2e.rs"]
mod account_bff_e2e;
#[path = "../account_contact_confirmation_pg.rs"]
mod account_contact_confirmation_pg;
#[path = "../account_contact_errors.rs"]
mod account_contact_errors;
#[path = "../account_integration.rs"]
mod account_integration;
#[path = "../account_integration_pg.rs"]
mod account_integration_pg;
#[path = "../closure_modes.rs"]
mod closure_modes;
#[path = "../consent_handlers.rs"]
mod consent_handlers;
#[path = "../credential_enrollment.rs"]
mod credential_enrollment;
#[path = "../credential_update.rs"]
mod credential_update;
#[path = "../data_export.rs"]
mod data_export;
#[path = "../email_handles.rs"]
mod email_handles;
#[path = "../email_quarantine.rs"]
mod email_quarantine;
#[path = "../enrollment_mode.rs"]
mod enrollment_mode;
#[path = "../enrollment_pg.rs"]
mod enrollment_pg;
#[path = "../export_across_instances.rs"]
mod export_across_instances;
#[path = "../first_factor_enrollment_pg.rs"]
mod first_factor_enrollment_pg;
#[path = "../identity_authz.rs"]
mod identity_authz;
#[path = "../identity_errors.rs"]
mod identity_errors;
#[path = "../mfa_enrollment.rs"]
mod mfa_enrollment;
#[path = "../opaque_sealing.rs"]
mod opaque_sealing;
#[path = "../password_reset_authority.rs"]
mod password_reset_authority;
#[path = "../passwordless_registration_pg.rs"]
mod passwordless_registration_pg;
#[path = "../received_invitations_pg.rs"]
mod received_invitations_pg;
#[path = "../security_service_pg.rs"]
mod security_service_pg;
#[path = "../service_invites.rs"]
mod service_invites;
#[path = "../totp_sealing.rs"]
mod totp_sealing;
