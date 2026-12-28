//! What administrators and connectors do: roles, policies and projects,
//! provisioning, the login, email and web settings, and who may do any of it.

#[path = "../common/mod.rs"]
mod common;

#[path = "../admin_provisioning.rs"]
mod admin_provisioning;
#[path = "../admin_sessions.rs"]
mod admin_sessions;
#[path = "../authz_service_authz.rs"]
mod authz_service_authz;
#[path = "../authz_service_errors.rs"]
mod authz_service_errors;
#[path = "../connector_roles.rs"]
mod connector_roles;
#[path = "../email_connection_test.rs"]
mod email_connection_test;
#[path = "../email_provider_sealing.rs"]
mod email_provider_sealing;
#[path = "../email_settings_pg.rs"]
mod email_settings_pg;
#[path = "../flow_action_pg.rs"]
mod flow_action_pg;
#[path = "../governance_authz.rs"]
mod governance_authz;
#[path = "../governance_roles.rs"]
mod governance_roles;
#[path = "../inherited_policies_pg.rs"]
mod inherited_policies_pg;
#[path = "../installation_administrator.rs"]
mod installation_administrator;
#[path = "../keyed_assign_role.rs"]
mod keyed_assign_role;
#[path = "../keyed_store_conflicts.rs"]
mod keyed_store_conflicts;
#[path = "../login_settings.rs"]
mod login_settings;
#[path = "../machine_user_authz.rs"]
mod machine_user_authz;
#[path = "../permission_checking.rs"]
mod permission_checking;
#[path = "../project_authz.rs"]
mod project_authz;
#[path = "../provisioning_service.rs"]
mod provisioning_service;
#[path = "../realm_authz.rs"]
mod realm_authz;
#[path = "../role_administration.rs"]
mod role_administration;
#[path = "../role_administration_api.rs"]
mod role_administration_api;
#[path = "../scim_http.rs"]
mod scim_http;
#[path = "../set_role_assignments.rs"]
mod set_role_assignments;
#[path = "../upstream_authz.rs"]
mod upstream_authz;
#[path = "../web_settings.rs"]
mod web_settings;
