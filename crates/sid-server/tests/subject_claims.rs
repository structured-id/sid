// SPDX-License-Identifier: AGPL-3.0-only
//! The subject an application receives from a standalone installation's own
//! issuer: the hop (issuer → selected Profile → recipient) decides it, not the
//! client's `subject_type` metadata. A local Profile at an application of the
//! installation's own organization gets its local ProfileId; CE has no opt-in
//! for internal application isolation. Ordinary tokens carry that subject and
//! no other identifier of the user: moving an application's users to another
//! identifier is a dedicated continuity flow, never an extra claim
//! (`sid_legacy_sub` or any equivalent).

use crate::common;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::TestServices;
use common::mock_storage::MockStorage;
use common::oauth_client::{authorize_code, code_exchange};
use common::{test_client, test_profile};
use sid_core::models::{OAuth2Client, Profile, SubjectType};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use tonic::Request;

fn claims(token: &str) -> serde_json::Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

/// The `sub` of `token`, asserting it carries no old identifier beside it.
fn subject(token: &str) -> String {
    let claims = claims(token);
    assert!(
        claims.get("sid_legacy_sub").is_none(),
        "ordinary token carries an old identifier: {claims}"
    );
    claims["sub"].as_str().expect("sub").to_string()
}

/// The subjects of the access and ID tokens `client` receives for `profile`
/// from the code exchange and from a refresh, in that order.
async fn subjects(client: OAuth2Client, profile: &Profile) -> Vec<String> {
    subjects_in(
        MockStorage::new()
            .with_client(client)
            .with_profile(profile.clone()),
        profile,
    )
    .await
}

/// [`subjects`] of `profile` at the test client `storage` holds.
async fn subjects_in(storage: MockStorage, profile: &Profile) -> Vec<String> {
    let svc = TestServices::new(storage);
    let code = authorize_code(&svc, profile).await;
    let issued = svc
        .auth
        .o_auth2_token(code_exchange(&svc, &code))
        .await
        .unwrap()
        .into_inner();
    let refreshed = svc
        .auth
        .o_auth2_token(Request::new(OAuth2TokenRequest {
            grant_type: "refresh_token".to_string(),
            refresh_token: issued.refresh_token.clone(),
            client_id: Some("test-client".to_string()),
            issuer_handle: svc.issuer.handle.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();

    let mut subjects = vec![
        subject(&issued.access_token),
        subject(&issued.id_token.expect("id_token for the openid scope")),
        subject(&refreshed.access_token),
    ];
    if let Some(id_token) = refreshed.id_token {
        subjects.push(subject(&id_token));
    }
    subjects
}

/// The account an application keeps for the user of an ID token: the pair
/// (issuer, subject), as OIDC Core 5.7 has it keyed.
async fn account(svc: &TestServices, profile: &Profile) -> (String, String) {
    let code = authorize_code(svc, profile).await;
    let issued = svc
        .auth
        .o_auth2_token(code_exchange(svc, &code))
        .await
        .unwrap()
        .into_inner();
    let claims = claims(&issued.id_token.expect("id_token for the openid scope"));
    (
        claims["iss"].as_str().expect("iss").to_string(),
        claims["sub"].as_str().expect("sub").to_string(),
    )
}

/// Moving the address browsers sign in at changes neither the issuer nor the
/// subject: an application that keyed its account by (issuer, subject) finds
/// the same record at the user's next sign-in, with no migration. Bug
/// prevented: an issuer identity that follows the installation's current
/// sign-in address, so every application loses its accounts when an
/// administrator moves that address.
#[tokio::test]
async fn a_moved_sign_in_address_keeps_the_applications_account() {
    use sid_proto::sid::v1::admin::UpdateInstallationAddressesRequest;
    use sid_proto::sid::v1::admin::realm_service_server::RealmService;

    let profile = test_profile();
    let svc = TestServices::new(
        MockStorage::new()
            .with_client(test_client())
            .with_profile(profile.clone()),
    );
    let before = account(&svc, &profile).await;
    assert_eq!(before.0, svc.issuer.canonical_url);
    // The application's own store of accounts.
    let accounts = std::collections::HashMap::from([(before.clone(), "the user's record")]);

    let realm = sid_server::grpc::realm_service::RealmServiceImpl::new(
        svc.mock_storage.clone(),
        common::test_jwt().shared_verifier(),
        common::test_revocation(),
        common::test_mail_settings(svc.mock_storage.clone()),
        common::test_federation_site(svc.mock_storage.clone()),
        common::test_web_settings(svc.mock_storage.clone()),
    );
    let mut moving = Request::new(UpdateInstallationAddressesRequest {
        public_url: Some("https://login.example.com/".to_string()),
        console_url: None,
        served_domains: None,
    });
    let administrator =
        common::issue_admin_token(&common::test_jwt(), sid_core::models::ProfileId::generate());
    moving.metadata_mut().insert(
        "authorization",
        format!("Bearer {administrator}").parse().unwrap(),
    );
    common::name_new_command(moving.metadata_mut());
    let moved = realm
        .update_installation_addresses(moving)
        .await
        .expect("the address moves")
        .into_inner();
    assert_eq!(moved.public_url, "https://login.example.com/");
    assert!(moved.public_url_overridden);

    let after = account(&svc, &profile).await;
    assert_eq!(after, before, "the issuer and subject after the move");
    assert_eq!(accounts.get(&after), Some(&"the user's record"));
}

/// A local Profile at an application of the installation's own organization
/// gets its local ProfileId in every token of the code exchange and refresh.
#[tokio::test]
async fn own_application_gets_the_local_profile_id() {
    let profile = test_profile();
    for sub in subjects(test_client(), &profile).await {
        assert_eq!(sub, profile.id.to_string());
    }
}

/// The local record of an identity admitted through federation, held by
/// `storage` with the assignment of the subject its trusted issuer named for
/// this installation; that subject is returned.
async fn received_identity(storage: &MockStorage, profile: &mut Profile) -> uuid::Uuid {
    use sid_core::models::{AuditEntry, Principal, ProfileType};
    use sid_plugin::storage::StorageBackend as _;
    profile.profile_type = ProfileType::Federated;
    let received = uuid::Uuid::now_v7();
    storage
        .save_principal(
            &Principal::new_federated_subject(
                profile.id,
                "https://upstream.sid.example.com/i/recipient",
                &received.to_string(),
            ),
            AuditEntry::system("test", "federated assignment").into(),
        )
        .await
        .unwrap();
    received
}

/// An identity admitted through federation keeps, at the installation's own
/// application, the subject its trusted issuer named for this installation in
/// every token of the code exchange and refresh; the local record's row id is
/// in none of them.
/// Bug prevented: the own-organization rule giving the installation's
/// applications the reference record's row id in place of the received
/// identity.
#[tokio::test]
async fn a_received_identity_keeps_the_received_subject() {
    let mut profile = test_profile();
    let storage = MockStorage::new().with_client(test_client());
    let received = received_identity(&storage, &mut profile).await;
    let storage = storage.with_profile(profile.clone());
    for sub in subjects_in(storage, &profile).await {
        assert_eq!(sub, received.to_string());
    }
}

/// The UserInfo answer of `issuer_handle` to `access_token`.
async fn user_info(
    svc: &TestServices,
    issuer_handle: &str,
    access_token: &str,
) -> Result<UserInfo, tonic::Status> {
    use sid_proto::sid::v1::oidc_provider_service_server::OidcProviderService;
    use sid_server::grpc::oidc_provider_service::OidcProviderServiceImpl;
    let provider = OidcProviderServiceImpl::new(
        svc.auth.clone(),
        svc.project.clone(),
        std::sync::Arc::new(None::<url::Url>),
    );
    let mut asked = Request::new(IssuerHandleRequest {
        issuer_handle: issuer_handle.to_string(),
    });
    asked.metadata_mut().insert(
        "authorization",
        format!("Bearer {access_token}").parse().unwrap(),
    );
    provider.get_user_info(asked).await.map(|r| r.into_inner())
}

/// A received identity's UserInfo answers its received subject only while
/// that subject still stands: once the federated assignment is released, the
/// record and the application session still exist, yet UserInfo names nobody,
/// as a refresh of the same grant does. Bug prevented: UserInfo checking only
/// that the Profile record exists and answering the subject its assignment
/// no longer gives.
#[tokio::test]
async fn a_released_received_subject_is_not_answered_by_user_info() {
    use sid_core::models::{AuditEntry, Principal, ProfileType};
    use sid_plugin::storage::StorageBackend as _;
    let mut profile = test_profile();
    profile.profile_type = ProfileType::Federated;
    let received = uuid::Uuid::now_v7();
    let assignment = Principal::new_federated_subject(
        profile.id,
        "https://upstream.sid.example.com/i/recipient",
        &received.to_string(),
    );
    let storage = MockStorage::new().with_client(test_client());
    storage
        .save_principal(
            &assignment,
            AuditEntry::system("test", "federated assignment").into(),
        )
        .await
        .unwrap();
    let storage = storage.with_profile(profile.clone());
    let svc = TestServices::new(storage);
    let code = authorize_code(&svc, &profile).await;
    let issued = svc
        .auth
        .o_auth2_token(code_exchange(&svc, &code))
        .await
        .unwrap()
        .into_inner();
    let handle = svc.issuer.handle.to_string();
    let answer = user_info(&svc, &handle, &issued.access_token)
        .await
        .expect("UserInfo while the assignment holds");
    assert_eq!(answer.sub, received.to_string());

    assert!(
        svc.storage
            .unbind_principal(
                assignment.id,
                profile.id,
                AuditEntry::system("principal.release", "test").into(),
            )
            .await
            .unwrap()
    );
    assert!(
        svc.storage.get_profile(profile.id).await.unwrap().is_some(),
        "the record stays"
    );
    let refused = user_info(&svc, &handle, &issued.access_token)
        .await
        .expect_err("a released subject is answered by nobody");
    assert_eq!(refused.code(), tonic::Code::Unauthenticated, "{refused:?}");
}

/// An authorization request of `token`'s session to the application of
/// another organization, at the issuer serving that organization.
fn to_partner(issuer_handle: &str, token: &str) -> Request<OAuth2AuthorizeRequest> {
    let mut request = Request::new(OAuth2AuthorizeRequest {
        client_id: PARTNER_CLIENT.to_string(),
        redirect_uri: common::oauth_client::REDIRECT_URI.to_string(),
        response_type: "code".to_string(),
        scope: Some("openid".to_string()),
        code_challenge: Some(common::oauth_client::CODE_CHALLENGE.to_string()),
        code_challenge_method: Some("S256".to_string()),
        state: Some("test-state".to_string()),
        nonce: Some("test-nonce".to_string()),
        issuer_handle: issuer_handle.to_string(),
        ..Default::default()
    });
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    request
}

const PARTNER_CLIENT: &str = "partner-client";

/// The installation's one administrative account is not issued to another
/// organization: a sign-in request of that organization's application is
/// refused before a code or a Binding exists, while an ordinary local user
/// of the same installation is issued its Binding to that organization. The
/// installation is no source of a Work credential for another recipient.
/// Bug prevented: the administrative account of an installation presented
/// to a foreign application as a bare subject.
#[tokio::test]
async fn the_administrative_account_is_not_issued_to_another_organization() {
    use common::opaque_client::{login, try_register};
    use o_auth2_authorize_response::Result as AuthzResult;
    use secrecy::ExposeSecret;

    const PASSWORD: &[u8] = b"a long enough administrator password";
    let partner_org =
        sid_core::models::OrgId::parse("0192f3a4-7c1e-7b2a-8000-0000000fa57e").unwrap();
    let mut client = test_client();
    client.client_id = PARTNER_CLIENT.to_string();
    client.org_id = Some(partner_org);
    let user = test_profile();
    let storage = MockStorage::unclaimed()
        .with_client(client)
        .with_profile(user.clone());
    // The installation's issuer for the other organization, with its
    // UserInfo resource, as registering that recipient provisions them.
    let partner = sid_authn::issuer::ensure_local_issuer(
        &storage,
        common::test_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        partner_org,
    )
    .await
    .unwrap();
    let userinfo = sid_authn::issuer::ensure_userinfo_resource(&storage, &partner)
        .await
        .unwrap();
    storage.open_to_every_client(&userinfo);
    let svc = TestServices::new(storage);
    let handle = partner.handle.to_string();

    let claim = sid_authn::admin_claim::open_claim(
        svc.storage.as_ref(),
        common::test_key_manager().as_ref(),
    )
    .await
    .unwrap()
    .expect("an unclaimed installation opens a claim");
    try_register(&svc, &svc, "owner", PASSWORD, Some(claim.expose_secret()))
        .await
        .unwrap();
    let work = svc.storage.administrative_work().await.unwrap().unwrap();
    let owner = login(&svc, "owner", PASSWORD).await.unwrap().access_token;
    common::consented(&*svc.storage, work.profile, PARTNER_CLIENT).await;
    common::consented(&*svc.storage, user.id, PARTNER_CLIENT).await;

    let refused = svc
        .auth
        .o_auth2_authorize(to_partner(&handle, &owner))
        .await
        .expect_err("the administrative account is not presented abroad");
    // RFC 6749 §4.1.2.1: sent to the verified callback as `access_denied`.
    assert_eq!(
        sid_infra::oauth_http::classify_authorize_refusal(&refused),
        sid_infra::oauth_http::AuthorizeRefusal::Redirect("access_denied".into()),
        "{refused}"
    );
    let scope = sid_authn::subject::binding_scope(
        &svc.storage
            .get_oauth2_client(PARTNER_CLIENT)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        svc.storage
            .find_service_binding(work.profile, &scope)
            .await
            .unwrap()
            .is_none(),
        "a Binding of the administrative account to another organization"
    );

    // An ordinary local user is not concerned.
    let bearer = common::fresh_token(&svc, &user).await;
    let issued = svc
        .auth
        .o_auth2_authorize(to_partner(&handle, &bearer))
        .await
        .expect("a local user signs in at the other organization")
        .into_inner()
        .result;
    assert!(
        matches!(issued, Some(AuthzResult::AuthorizationCode(_))),
        "{issued:?}"
    );
}

/// An ordinary local user signing in at an application of another
/// organization, through the installation's issuer for that organization,
/// is known there by its stored Binding to that organization and by nothing
/// else: the access and ID tokens of the code exchange and of a refresh, the
/// UserInfo answer and the logout the ended session owes all name the same
/// BindingId, under that issuer; none names the ProfileId.
/// Bug prevented: a path of the hop (refresh, UserInfo, logout) resolving
/// the subject again and naming the local ProfileId, or another issuer, to
/// a foreign organization.
#[tokio::test]
async fn another_organization_knows_the_user_by_its_binding_on_every_path() {
    use sid_proto::sid::v1::oidc_provider_service_server::OidcProviderService;
    use sid_server::grpc::oidc_provider_service::OidcProviderServiceImpl;

    let partner_org =
        sid_core::models::OrgId::parse("0192f3a4-7c1e-7b2a-8000-0000000fa57e").unwrap();
    let mut client = test_client();
    client.client_id = PARTNER_CLIENT.to_string();
    client.org_id = Some(partner_org);
    let user = test_profile();
    let storage = MockStorage::new()
        .with_client(client)
        .with_profile(user.clone());
    let partner = sid_authn::issuer::ensure_local_issuer(
        &storage,
        common::test_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        partner_org,
    )
    .await
    .unwrap();
    let userinfo = sid_authn::issuer::ensure_userinfo_resource(&storage, &partner)
        .await
        .unwrap();
    storage.open_to_every_client(&userinfo);
    let svc = TestServices::new(storage);
    let handle = partner.handle.to_string();
    common::consented(&*svc.storage, user.id, PARTNER_CLIENT).await;

    let bearer = common::fresh_token(&svc, &user).await;
    let code = match svc
        .auth
        .o_auth2_authorize(to_partner(&handle, &bearer))
        .await
        .expect("a local user signs in at the other organization")
        .into_inner()
        .result
    {
        Some(o_auth2_authorize_response::Result::AuthorizationCode(code)) => code,
        other => panic!("expected an authorization code, got {other:?}"),
    };
    let issued = svc
        .auth
        .o_auth2_token(Request::new(OAuth2TokenRequest {
            grant_type: "authorization_code".to_string(),
            code: Some(code),
            redirect_uri: Some(common::oauth_client::REDIRECT_URI.to_string()),
            client_id: Some(PARTNER_CLIENT.to_string()),
            code_verifier: Some(common::oauth_client::CODE_VERIFIER.to_string()),
            issuer_handle: handle.clone(),
            ..Default::default()
        }))
        .await
        .expect("the code is exchanged at the other organization's issuer")
        .into_inner();

    let scope = sid_authn::subject::binding_scope(
        &svc.storage
            .get_oauth2_client(PARTNER_CLIENT)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let binding = svc
        .storage
        .find_service_binding(user.id, &scope)
        .await
        .unwrap()
        .expect("the sign-in allocated the user's Binding to the organization");
    let expected = binding.binding_id.to_string();
    assert_ne!(expected, user.id.to_string());

    let id_token = issued
        .id_token
        .clone()
        .expect("id_token for the openid scope");
    assert_eq!(claims(&id_token)["iss"], partner.canonical_url.as_str());
    assert_eq!(subject(&issued.access_token), expected);
    assert_eq!(subject(&id_token), expected);

    let refreshed = svc
        .auth
        .o_auth2_token(Request::new(OAuth2TokenRequest {
            grant_type: "refresh_token".to_string(),
            refresh_token: issued.refresh_token.clone(),
            client_id: Some(PARTNER_CLIENT.to_string()),
            issuer_handle: handle.clone(),
            ..Default::default()
        }))
        .await
        .expect("the refresh at the other organization's issuer")
        .into_inner();
    assert_eq!(subject(&refreshed.access_token), expected);
    if let Some(id_token) = &refreshed.id_token {
        assert_eq!(subject(id_token), expected);
    }

    let provider = OidcProviderServiceImpl::new(
        svc.auth.clone(),
        svc.project.clone(),
        std::sync::Arc::new(None::<url::Url>),
    );
    let mut asked = Request::new(IssuerHandleRequest {
        issuer_handle: handle.clone(),
    });
    asked.metadata_mut().insert(
        "authorization",
        format!("Bearer {}", refreshed.access_token)
            .parse()
            .unwrap(),
    );
    let answer = provider
        .get_user_info(asked)
        .await
        .expect("UserInfo at the other organization's issuer")
        .into_inner();
    assert_eq!(answer.sub, expected);

    // The logout the application session owes when it ends names the user
    // as its tokens did, under the same issuer.
    let session = svc
        .storage
        .list_sessions(&user.id)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.client_id.as_deref() == Some(PARTNER_CLIENT))
        .expect("the application session of the other organization's client");
    let owed = sid_core::models::LogoutDelivery::for_ended_session(&session)
        .expect("a relying party's session owes a logout");
    assert_eq!(owed.sub.to_string(), expected);
    assert_eq!(owed.issuer_id, partner.id);
}

/// An identity admitted through federation is not issued to another
/// organization by the installation that admitted it: a sign-in request of
/// that organization's application is refused before a code or a Binding
/// exists. The installation allocates no second organizational Binding for
/// an identity it received.
/// Bug prevented: a received identity relayed abroad under a Binding the
/// admitting installation allocated for it.
#[tokio::test]
async fn a_received_identity_is_not_issued_to_another_organization() {
    let partner_org =
        sid_core::models::OrgId::parse("0192f3a4-7c1e-7b2a-8000-0000000fa57e").unwrap();
    let mut client = test_client();
    client.client_id = PARTNER_CLIENT.to_string();
    client.org_id = Some(partner_org);
    let mut profile = test_profile();
    let storage = MockStorage::new().with_client(client);
    received_identity(&storage, &mut profile).await;
    let storage = storage.with_profile(profile.clone());
    let partner = sid_authn::issuer::ensure_local_issuer(
        &storage,
        common::test_key_manager().as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        partner_org,
    )
    .await
    .unwrap();
    let userinfo = sid_authn::issuer::ensure_userinfo_resource(&storage, &partner)
        .await
        .unwrap();
    storage.open_to_every_client(&userinfo);
    let svc = TestServices::new(storage);
    common::consented(&*svc.storage, profile.id, PARTNER_CLIENT).await;

    let bearer = common::fresh_token(&svc, &profile).await;
    let refused = svc
        .auth
        .o_auth2_authorize(to_partner(&partner.handle.to_string(), &bearer))
        .await
        .expect_err("a received identity is not presented abroad");
    // RFC 6749 §4.1.2.1: sent to the verified callback as `access_denied`.
    assert_eq!(
        sid_infra::oauth_http::classify_authorize_refusal(&refused),
        sid_infra::oauth_http::AuthorizeRefusal::Redirect("access_denied".into()),
        "{refused}"
    );
    let scope = sid_authn::subject::binding_scope(
        &svc.storage
            .get_oauth2_client(PARTNER_CLIENT)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        svc.storage
            .find_service_binding(profile.id, &scope)
            .await
            .unwrap()
            .is_none(),
        "a Binding of a received identity to another organization"
    );
}

/// A client stored with pairwise metadata does not change the hop: the
/// installation's own application still gets the local ProfileId. The former
/// resolver branched on the flag and gave such a client a BindingId, an
/// internal isolation CE does not offer.
#[tokio::test]
async fn pairwise_metadata_does_not_change_the_subject() {
    let profile = test_profile();
    let mut client = test_client();
    client.subject_type = SubjectType::Pairwise;
    for sub in subjects(client, &profile).await {
        assert_eq!(sub, profile.id.to_string());
    }
}
