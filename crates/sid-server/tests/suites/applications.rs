//! What applications and machine users are served: the issuer, authorization,
//! tokens, their exchange and inspection, logout and forward auth.

#[path = "../common/mod.rs"]
mod common;

#[path = "../accepted_invitations.rs"]
mod accepted_invitations;
#[path = "../authorize_redirect.rs"]
mod authorize_redirect;
#[path = "../backchannel_logout.rs"]
mod backchannel_logout;
#[path = "../claim_mappings_issuance.rs"]
mod claim_mappings_issuance;
#[path = "../client_key_authentication.rs"]
mod client_key_authentication;
#[path = "../device_flow.rs"]
mod device_flow;
#[path = "../dpop_registration_http.rs"]
mod dpop_registration_http;
#[path = "../dpop_token.rs"]
mod dpop_token;
#[path = "../forward_auth_e2e.rs"]
mod forward_auth_e2e;
#[path = "../issuer_browser_route.rs"]
mod issuer_browser_route;
#[path = "../issuer_key_rotation.rs"]
mod issuer_key_rotation;
#[path = "../login_policy_authorize.rs"]
mod login_policy_authorize;
#[path = "../login_url_config.rs"]
mod login_url_config;
#[path = "../machine_credential_pg.rs"]
mod machine_credential_pg;
#[path = "../oidc_issuer.rs"]
mod oidc_issuer;
#[path = "../oidc_provider.rs"]
mod oidc_provider;
#[path = "../openid_scope_disclosure.rs"]
mod openid_scope_disclosure;
#[path = "../own_application_stores.rs"]
mod own_application_stores;
#[path = "../pat_admin_pg.rs"]
mod pat_admin_pg;
#[path = "../redirect_uri_flow.rs"]
mod redirect_uri_flow;
#[path = "../refresh_revocation_http.rs"]
mod refresh_revocation_http;
#[path = "../served_issuer.rs"]
mod served_issuer;
#[path = "../service_signing_keys.rs"]
mod service_signing_keys;
#[path = "../subject_claims.rs"]
mod subject_claims;
#[path = "../token_errors.rs"]
mod token_errors;
#[path = "../token_exchange.rs"]
mod token_exchange;
#[path = "../token_inspection.rs"]
mod token_inspection;
