//! Signing in and the sessions it leaves: every method and factor, what a
//! sign-in is judged by, and how a session is renewed, moved and ended.

#[path = "../common/mod.rs"]
mod common;

#[path = "../admitted_sign_in.rs"]
mod admitted_sign_in;
#[path = "../admitted_sign_in_evidence.rs"]
mod admitted_sign_in_evidence;
#[path = "../anomaly_event_log.rs"]
mod anomaly_event_log;
#[path = "../auth_refusals.rs"]
mod auth_refusals;
#[path = "../browser_session.rs"]
mod browser_session;
#[path = "../browser_session_api.rs"]
mod browser_session_api;
#[path = "../captcha_login.rs"]
mod captcha_login;
#[path = "../ceremony_replicas.rs"]
mod ceremony_replicas;
#[path = "../device_location_integration.rs"]
mod device_location_integration;
#[path = "../federated_entry_start.rs"]
mod federated_entry_start;
#[path = "../ip_allowlist_integration.rs"]
mod ip_allowlist_integration;
#[path = "../ip_intelligence_integration.rs"]
mod ip_intelligence_integration;
#[path = "../ip_reputation_integration.rs"]
mod ip_reputation_integration;
#[path = "../local_sign_in_admission.rs"]
mod local_sign_in_admission;
#[path = "../magic_link_config.rs"]
mod magic_link_config;
#[path = "../magic_link_e2e.rs"]
mod magic_link_e2e;
#[path = "../maintenance_sign_in.rs"]
mod maintenance_sign_in;
#[path = "../native_session.rs"]
mod native_session;
#[path = "../new_ip_detection.rs"]
mod new_ip_detection;
#[path = "../opaque_login.rs"]
mod opaque_login;
#[path = "../otp_login.rs"]
mod otp_login;
#[path = "../otp_mail_pg.rs"]
mod otp_mail_pg;
#[path = "../passkey_login.rs"]
mod passkey_login;
#[path = "../passkey_prompt_policy.rs"]
mod passkey_prompt_policy;
#[path = "../passkey_replicas.rs"]
mod passkey_replicas;
#[path = "../reported_sessions.rs"]
mod reported_sessions;
#[path = "../required_passkey_sign_in.rs"]
mod required_passkey_sign_in;
#[path = "../reset_sign_in_race.rs"]
mod reset_sign_in_race;
#[path = "../session_establish.rs"]
mod session_establish;
#[path = "../session_revocation.rs"]
mod session_revocation;
#[path = "../sign_in_second_factor.rs"]
mod sign_in_second_factor;
#[path = "../signin_references.rs"]
mod signin_references;
#[path = "../step_up_authz.rs"]
mod step_up_authz;
#[path = "../totp_replay.rs"]
mod totp_replay;
#[path = "../upstream_sign_in.rs"]
mod upstream_sign_in;
#[path = "../validate_session_authz.rs"]
mod validate_session_authz;
#[path = "../without_passkeys.rs"]
mod without_passkeys;
