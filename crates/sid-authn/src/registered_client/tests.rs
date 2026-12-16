// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use jiff::Timestamp;
use sid_core::models::{ApplicationId, ProjectId, ResourceId};

const ISSUER: &str = "https://sid.example.com/i/0123456789abcdef0123456789abcdef";

fn client(kind: ApplicationType) -> OAuth2Client {
    OAuth2Client {
        client_id: "sid_test123".to_string(),
        project_id: ProjectId::SYSTEM,
        application_id: ApplicationId::generate(),
        default_resource: Some(ResourceId::generate()),
        application_type: kind,
        client_secret_hash: None,
        jwks: None,
        participant_admission: None,
        redirect_uris: vec!["https://app.sid.example.com/callback".to_string()],
        allowed_scopes: vec!["openid".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: "Test App".to_string(),
        logo_uri: None,
        active: true,
        token_endpoint_auth_method: TokenEndpointAuthMethod::None,
        response_types: vec!["code".into()],
        subject_type: SubjectType::Public,
        id_token_signed_response_alg: SigningAlgorithm::EdDSA,
        sector_identifier_uri: None,
        contacts: vec![],
        client_id_issued_at: Timestamp::now(),
        client_secret_expires_at: None,
        registration_iat: None,
        registration_access_token_hash: None,
        required_acr: None,
        required_amr: vec![],
        enforcement_mode: sid_core::models::EnforcementMode::Audit,
        min_device_assurance: None,
        require_verified_email: None,
        require_verified_phone: None,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        backchannel_logout_retries: sid_core::models::LogoutRetries::DEFAULT,
        post_logout_redirect_uris: vec!["https://app.sid.example.com/signed-out".into()],
        dpop: Default::default(),
        claim_mappings: vec![],
        claim_requests: vec![],
        login_strategy: sid_core::models::LoginStrategy::LocalFirst,
        show_federation_button: true,
        federation_timeout_ms: 500,
        unified_input: false,
        org_id: None,
        revision: 3,
        created_at: Timestamp::now(),
    }
}

/// The client carries its application, issuer, default resource and
/// revision: what a relying party configures and an administrator manages.
#[test]
fn the_view_carries_the_registered_metadata() {
    let c = client(ApplicationType::Web);
    let view = client_view(&c, ISSUER);
    assert_eq!(view.client_id, "sid_test123");
    assert_eq!(view.application_id, Some(c.application_id.into()));
    assert_eq!(view.issuer, ISSUER);
    assert_eq!(view.name, "Test App");
    assert_eq!(view.r#type, i32::from(proto::ApplicationType::Web));
    assert_eq!(view.default_resource_id, c.default_resource.map(Into::into));
    assert_eq!(view.revision, 3);
    assert!(view.active);
    assert!(!view.dynamically_registered);
    assert_eq!(
        view.post_logout_redirect_uris,
        ["https://app.sid.example.com/signed-out"]
    );
    // The algorithm the client agreed, never unspecified.
    assert_eq!(
        view.id_token_signed_response_alg,
        i32::from(proto::IdTokenSigningAlgorithm::Eddsa)
    );
}

/// The view shows the issuer's settings as stored and the boolean in effect:
/// true when the issuer requires a proof or the client registered it, without
/// telling which, and never an unspecified mode.
#[test]
fn the_view_shows_dpop_as_stored() {
    use sid_core::models::DpopPolicy;
    let shown = |dpop: DpopPolicy| {
        let mut c = client(ApplicationType::Web);
        c.dpop = dpop;
        let view = client_view(&c, ISSUER);
        let settings = view.dpop.expect("the settings are always shown");
        (
            settings.mode,
            settings.proof_max_age_seconds,
            view.dpop_bound_access_tokens,
        )
    };
    assert_eq!(
        shown(DpopPolicy::default()),
        (i32::from(proto::DpopMode::Accepted), None, false)
    );
    assert_eq!(
        shown(DpopPolicy {
            mode: DpopMode::Required,
            proof_max_age: Some(20.try_into().unwrap()),
            client_bound: false,
        }),
        (i32::from(proto::DpopMode::Required), Some(20), true)
    );
    // The client's own declaration shows only in the boolean: the issuer's
    // mode stays what the issuer set.
    assert_eq!(
        shown(DpopPolicy {
            client_bound: true,
            ..DpopPolicy::default()
        }),
        (i32::from(proto::DpopMode::Accepted), None, true)
    );
    assert_eq!(
        shown(DpopPolicy {
            mode: DpopMode::Off,
            ..DpopPolicy::default()
        }),
        (i32::from(proto::DpopMode::Off), None, false)
    );
}

/// Omission is RS256 (OIDC Registration 1.0 §2), an explicit EdDSA is
/// kept, and a value outside the enum is refused instead of read as the
/// default. Bug prevented: an unknown algorithm silently agreed as RS256.
#[test]
fn the_requested_id_token_algorithm_defaults_to_rs256_only_when_omitted() {
    assert_eq!(
        requested_id_token_algorithm(proto::IdTokenSigningAlgorithm::Unspecified as i32),
        Ok(SigningAlgorithm::Rs256)
    );
    assert_eq!(
        requested_id_token_algorithm(proto::IdTokenSigningAlgorithm::Rs256 as i32),
        Ok(SigningAlgorithm::Rs256)
    );
    assert_eq!(
        requested_id_token_algorithm(proto::IdTokenSigningAlgorithm::Eddsa as i32),
        Ok(SigningAlgorithm::EdDSA)
    );
    assert_eq!(
        requested_id_token_algorithm(99),
        Err(UnsupportedIdTokenAlgorithm)
    );
}

/// A dynamically registered client and the raw registration access token
/// it was issued with.
fn registered() -> (OAuth2Client, &'static str) {
    use sha2::Digest as _;
    let token = "rat-of-the-client";
    let mut client = client(ApplicationType::Web);
    client.registration_iat = Some(sid_core::models::InitialAccessTokenId::generate());
    client.registration_access_token_hash = Some(sha2::Sha256::digest(token).to_vec());
    (client, token)
}

/// Only the token a client was registered with manages it: another token,
/// an administrator-created client and no client are refused alike (RFC 7592
/// §2.1). Bug prevented: each composition checking the token its own way.
#[test]
fn only_its_registration_access_token_manages_a_client() {
    let (client, token) = registered();
    assert!(verify_registration_access_token(Some(client.clone()), token).is_some());
    assert!(verify_registration_access_token(Some(client.clone()), "another-token").is_none());
    let mut created = client;
    created.registration_iat = None;
    assert!(verify_registration_access_token(Some(created), token).is_none());
    assert!(verify_registration_access_token(None, token).is_none());
}

/// After access, a separate metadata ID must name the managed client and a
/// secret sent back must be the issued one (RFC 7592 §2.2); naming it with
/// no secret is admitted. Bug prevented: the order and the refusals
/// differing by composition.
#[test]
fn an_update_names_its_client_and_sends_back_only_the_issued_secret() {
    let (mut client, token) = registered();
    let issued = "issued-secret";
    client.client_secret_hash = Some(
        crate::oauth2::OAuth2Server::hash_client_secret(issued)
            .unwrap()
            .into_bytes(),
    );
    let id = client.client_id.clone();
    // Only a token check yields what an update is admitted on.
    let managed = verify_registration_access_token(Some(client), token).expect("its own token");
    let body = |named| UpdateClientId::SeparateMetadataId(named);
    assert_eq!(managed.admit_update(body(Some(&id)), None), Ok(()));
    assert_eq!(
        managed.admit_update(body(Some(&id)), Some(&issued.to_owned().into())),
        Ok(())
    );
    assert_eq!(
        managed.admit_update(body(Some("another-client")), None),
        Err(UpdateRefusal::OtherClient)
    );
    assert_eq!(
        managed.admit_update(body(None), None),
        Err(UpdateRefusal::OtherClient),
        "metadata leaving client_id out is not filled in from the address"
    );
    assert_eq!(
        managed.admit_update(body(Some(&id)), Some(&"wrong".to_owned().into())),
        Err(UpdateRefusal::SecretMismatch)
    );
    // A single-ID request names its client by that ID; its secret still
    // counts.
    assert_eq!(managed.admit_update(UpdateClientId::SingleId, None), Ok(()));
    assert_eq!(
        managed.admit_update(UpdateClientId::SingleId, Some(&"wrong".to_owned().into())),
        Err(UpdateRefusal::SecretMismatch)
    );
}

#[test]
fn every_application_type_has_its_wire_form() {
    for (kind, expected) in [
        (ApplicationType::Web, proto::ApplicationType::Web),
        (ApplicationType::Native, proto::ApplicationType::Native),
        (ApplicationType::Api, proto::ApplicationType::Api),
        (ApplicationType::Spa, proto::ApplicationType::Spa),
    ] {
        assert_eq!(application_type_to_proto(kind), expected);
    }
}
