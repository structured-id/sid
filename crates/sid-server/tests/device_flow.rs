// SPDX-License-Identifier: AGPL-3.0-only
//! Device Authorization Grant (RFC 8628) through the handlers: a device
//! starts, the user approves the displayed code, the device gets tokens once
//! from the token endpoint's device_code grant (RFC 8628 §3.4). Every refusal
//! names its RFC 8628 §3.5 or RFC 6749 §5.2 code in `oauthError`.

use crate::common;

use common::mock_storage::MockStorage;
use common::{TestServices, oauth_error, test_client, test_profile};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::{
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, OAuth2TokenRequest,
    SubmitDeviceUserCodeRequest,
};
use tonic::{Code, Request, Status};
use tonic_types::StatusExt;

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

fn authed<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}

fn assert_refused(status: Status, code: Code, error: &str) {
    assert_eq!(status.code(), code, "{status:?}");
    assert_eq!(oauth_error(&status).as_deref(), Some(error), "{status:?}");
}

/// A public client registered for the device grant.
fn device_client() -> sid_core::models::OAuth2Client {
    let mut client = test_client();
    client.grant_types.push(DEVICE_GRANT.into());
    client
}

fn services(client: &sid_core::models::OAuth2Client) -> (TestServices, sid_core::models::Profile) {
    let profile = test_profile();
    let storage = MockStorage::new()
        .with_profile(profile.clone())
        .with_client(client.clone());
    (TestServices::new(storage), profile)
}

fn start_request(svc: &TestServices, client_id: &str) -> Request<DeviceAuthorizationRequest> {
    Request::new(DeviceAuthorizationRequest {
        client_id: Some(client_id.to_string()),
        scope: Some("openid".to_string()),
        issuer_handle: svc.issuer.handle.to_string(),
        ..Default::default()
    })
}

async fn start(svc: &TestServices, client_id: &str) -> DeviceAuthorizationResponse {
    svc.auth
        .start_device_authorization(start_request(svc, client_id))
        .await
        .expect("device authorization starts")
        .into_inner()
}

/// A poll at the token endpoint of the installation's issuer.
fn poll(svc: &TestServices, device_code: &str, client_id: &str) -> Request<OAuth2TokenRequest> {
    Request::new(OAuth2TokenRequest {
        grant_type: DEVICE_GRANT.to_string(),
        device_code: Some(device_code.to_string()),
        client_id: Some(client_id.to_string()),
        issuer_handle: svc.issuer.handle.to_string(),
        ..Default::default()
    })
}

/// The bearer token of a stored IdP session of `profile`: an approval is an
/// authorization decision of a live session.
async fn signed_in(svc: &TestServices, profile: &sid_core::models::Profile) -> String {
    let session = common::authenticated_session(profile, sid_core::models::AuthLevel::Basic, 0);
    common::stored_session_token(svc, profile, session).await
}

fn approve(user_code: &str, approve: bool, bearer: &str) -> Request<SubmitDeviceUserCodeRequest> {
    authed(
        SubmitDeviceUserCodeRequest {
            user_code: user_code.to_string(),
            approve,
        },
        bearer,
    )
}

/// The code shown to the user is accepted as shown; after approval the
/// device gets tokens once, and a second exchange of the same device code is
/// refused and ends the session the first one opened.
#[tokio::test]
async fn test_device_flow_issues_tokens_once() {
    let client = device_client();
    let (svc, profile) = services(&client);
    let started = start(&svc, &client.client_id).await;
    assert!(started.user_code.contains('-'), "{}", started.user_code);

    let err = svc
        .auth
        .o_auth2_token(poll(&svc, &started.device_code, &client.client_id))
        .await
        .expect_err("pending before approval");
    assert_refused(err, Code::FailedPrecondition, "authorization_pending");

    let bearer = signed_in(&svc, &profile).await;
    svc.auth
        .submit_device_user_code(approve(&started.user_code, true, &bearer))
        .await
        .expect("the displayed code is accepted");

    // The poll interval is not the point here: wait it out.
    svc.mock_storage.age_device_polls();
    // At another issuer's endpoint the client is unknown, and the code goes
    // nowhere.
    let mut elsewhere = poll(&svc, &started.device_code, &client.client_id);
    elsewhere.get_mut().issuer_handle = sid_core::models::IssuerHandle::generate().to_string();
    let err = svc
        .auth
        .o_auth2_token(elsewhere)
        .await
        .expect_err("unknown at another issuer");
    assert_refused(err, Code::Unauthenticated, "invalid_client");

    let tokens = svc
        .auth
        .o_auth2_token(poll(&svc, &started.device_code, &client.client_id))
        .await
        .expect("tokens after approval")
        .into_inner();
    // Issued by the application's issuer.
    let claims = svc
        .issuers
        .verifier(&svc.issuer)
        .await
        .unwrap()
        .validate_access_token(&tokens.access_token)
        .expect("the issuer's key signed the device's token");
    assert_eq!(claims.iss, svc.issuer.canonical_url);
    // Besides the approving IdP session, one session for the device.
    let device_sessions = || async {
        svc.storage
            .list_sessions(&profile.id)
            .await
            .unwrap()
            .into_iter()
            .filter(|s| s.client_id.as_deref() == Some(client.client_id.as_str()))
            .count()
    };
    assert_eq!(device_sessions().await, 1, "one session for the device");
    // The device's session records the issuer and subject of its tokens, for
    // the logout it owes the client when it ends.
    let device_session = svc
        .storage
        .list_sessions(&profile.id)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.client_id.as_deref() == Some(client.client_id.as_str()))
        .unwrap();
    assert_eq!(
        device_session.issued,
        Some(sid_core::models::IssuedSubject {
            issuer_id: svc.issuer.id,
            sub: uuid::Uuid::parse_str(&claims.sub).unwrap(),
        })
    );

    let err = svc
        .auth
        .o_auth2_token(poll(&svc, &started.device_code, &client.client_id))
        .await
        .expect_err("a redeemed device code issues nothing");
    assert_refused(err, Code::InvalidArgument, "invalid_grant");
    assert_eq!(
        device_sessions().await,
        0,
        "the reused code's session was not ended"
    );
}

/// The installation's administrative account is not issued to a device of
/// another organization's application: it may not approve the request, and
/// an approval already recorded for it gives the device no token and
/// allocates no Binding, on every poll. An ordinary local user approves the
/// same application's device and it gets its tokens.
/// Bug prevented: the device grant naming the administrative account to a
/// foreign application, which the authorization endpoint refuses.
#[tokio::test]
async fn test_the_administrative_account_approves_no_foreign_device() {
    use common::opaque_client::{login, try_register};
    use secrecy::ExposeSecret;
    use sid_core::models::{AuditEntry, DeviceAuthDecision};

    const PASSWORD: &[u8] = b"a long enough administrator password";
    let partner_org =
        sid_core::models::OrgId::parse("0192f3a4-7c1e-7b2a-8000-0000000fa57e").unwrap();
    let mut client = device_client();
    client.client_id = "partner-device".to_string();
    client.org_id = Some(partner_org);
    let user = test_profile();
    let storage = MockStorage::unclaimed()
        .with_profile(user.clone())
        .with_client(client.clone());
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
    let at_partner = |mut request: Request<OAuth2TokenRequest>| {
        request.get_mut().issuer_handle = partner.handle.to_string();
        request
    };
    let start_at_partner = || async {
        let mut request = start_request(&svc, &client.client_id);
        request.get_mut().issuer_handle = partner.handle.to_string();
        svc.auth
            .start_device_authorization(request)
            .await
            .expect("device authorization starts")
            .into_inner()
    };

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

    let started = start_at_partner().await;
    let refused = svc
        .auth
        .submit_device_user_code(approve(&started.user_code, true, &owner))
        .await
        .expect_err("the administrative account approves no foreign device");
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");

    // An approval recorded for it all the same grants nothing.
    let pending = svc
        .storage
        .get_device_auth_by_user_code(&sid_authn::device_auth::normalize_user_code(
            &started.user_code,
        ))
        .await
        .unwrap()
        .expect("the pending request");
    let administrator = svc
        .storage
        .get_profile(work.profile)
        .await
        .unwrap()
        .unwrap();
    let authentication =
        common::authenticated_session(&administrator, sid_core::models::AuthLevel::Basic, 0)
            .grant_authentication();
    assert!(
        svc.storage
            .decide_device_auth(
                pending.id,
                DeviceAuthDecision::Authorize {
                    profile: work.profile,
                    authentication,
                    own_use: None,
                },
                AuditEntry::system("test", "device_authorization.submit").into(),
            )
            .await
            .unwrap()
    );
    let scope = sid_authn::subject::binding_scope(&client).unwrap();
    for _ in 0..2 {
        svc.mock_storage.age_device_polls();
        let err = svc
            .auth
            .o_auth2_token(at_partner(poll(
                &svc,
                &started.device_code,
                &client.client_id,
            )))
            .await
            .expect_err("no token of the administrative account abroad");
        assert_refused(err, Code::PermissionDenied, "access_denied");
        assert!(
            svc.storage
                .find_service_binding(work.profile, &scope)
                .await
                .unwrap()
                .is_none()
        );
    }

    // An ordinary local user is not concerned.
    let started = start_at_partner().await;
    let bearer = signed_in(&svc, &user).await;
    svc.auth
        .submit_device_user_code(approve(&started.user_code, true, &bearer))
        .await
        .expect("a local user approves the device");
    svc.mock_storage.age_device_polls();
    svc.auth
        .o_auth2_token(at_partner(poll(
            &svc,
            &started.device_code,
            &client.client_id,
        )))
        .await
        .expect("tokens for the local user's device");
}

/// A denied request gives the device no tokens, and the same code cannot be
/// approved afterwards.
#[tokio::test]
async fn test_denied_device_code_stays_denied() {
    let client = device_client();
    let (svc, profile) = services(&client);
    let started = start(&svc, &client.client_id).await;
    let bearer = signed_in(&svc, &profile).await;

    svc.auth
        .submit_device_user_code(approve(&started.user_code, false, &bearer))
        .await
        .expect("denied");
    let err = svc
        .auth
        .submit_device_user_code(approve(&started.user_code, true, &bearer))
        .await
        .expect_err("a decided code takes no second decision");
    assert_eq!(err.code(), Code::FailedPrecondition, "{err:?}");

    let err = svc
        .auth
        .o_auth2_token(poll(&svc, &started.device_code, &client.client_id))
        .await
        .expect_err("no tokens for a denied code");
    assert_refused(err, Code::PermissionDenied, "access_denied");
}

/// Polling faster than the interval is `slow_down` (RFC 8628 §3.5), with the
/// wait before the next poll in RetryInfo.
#[tokio::test]
async fn test_fast_poll_is_slow_down() {
    let client = device_client();
    let (svc, _) = services(&client);
    let started = start(&svc, &client.client_id).await;

    let first = svc
        .auth
        .o_auth2_token(poll(&svc, &started.device_code, &client.client_id))
        .await
        .expect_err("pending");
    assert_eq!(
        oauth_error(&first).as_deref(),
        Some("authorization_pending")
    );
    let err = svc
        .auth
        .o_auth2_token(poll(&svc, &started.device_code, &client.client_id))
        .await
        .expect_err("too fast");
    assert!(err.get_details_retry_info().is_some(), "{err:?}");
    assert_refused(err, Code::ResourceExhausted, "slow_down");
}

/// A device code redeemed by a client other than the one it was issued to is
/// `invalid_grant` (RFC 6749 §5.2), and a poll without the device code is
/// `invalid_request`.
#[tokio::test]
async fn test_poll_needs_the_codes_own_client() {
    let client = device_client();
    let mut other = device_client();
    other.client_id = "other-device-app".into();
    let profile = test_profile();
    let svc = TestServices::new(
        MockStorage::new()
            .with_profile(profile)
            .with_client(client.clone())
            .with_client(other.clone()),
    );
    let started = start(&svc, &client.client_id).await;

    let err = svc
        .auth
        .o_auth2_token(poll(&svc, &started.device_code, &other.client_id))
        .await
        .expect_err("another client's code");
    assert_refused(err, Code::InvalidArgument, "invalid_grant");

    let mut no_code = poll(&svc, "", &client.client_id);
    no_code.get_mut().device_code = None;
    let err = svc.auth.o_auth2_token(no_code).await.unwrap_err();
    assert_refused(err, Code::InvalidArgument, "invalid_request");
}

/// A client not registered for the device grant cannot start it
/// (`unauthorized_client`), and a confidential client must authenticate to
/// start it (RFC 8628 §3.1, RFC 6749 §2.3).
#[tokio::test]
async fn test_start_checks_the_client() {
    let plain = test_client();
    let (svc, _) = services(&plain);
    let err = svc
        .auth
        .start_device_authorization(start_request(&svc, &plain.client_id))
        .await
        .unwrap_err();
    assert_refused(err, Code::PermissionDenied, "unauthorized_client");

    let mut confidential = device_client();
    confidential.client_id = "tv-app".into();
    confidential.client_secret_hash = Some(
        sid_authn::oauth2::OAuth2Server::hash_client_secret("tv-secret")
            .unwrap()
            .into_bytes(),
    );
    confidential.token_endpoint_auth_method =
        sid_core::models::TokenEndpointAuthMethod::ClientSecretPost;
    let (svc, _) = services(&confidential);
    let err = svc
        .auth
        .start_device_authorization(start_request(&svc, &confidential.client_id))
        .await
        .unwrap_err();
    assert_refused(err, Code::Unauthenticated, "invalid_client");

    let mut authenticated = start_request(&svc, &confidential.client_id);
    authenticated.get_mut().client_secret = Some("tv-secret".into());
    svc.auth
        .start_device_authorization(authenticated)
        .await
        .expect("an authenticated confidential client starts");
}

/// A device gets only the scopes its client is allowed, as an authorization
/// request does: the rest of what it asked for is left out, and the token
/// response says what was granted (RFC 6749 §3.3). An approval can never
/// grant a scope the client was not registered for.
#[tokio::test]
async fn test_device_gets_only_the_clients_scopes() {
    let client = device_client();
    let (svc, profile) = services(&client);
    let mut request = start_request(&svc, &client.client_id);
    request.get_mut().scope = Some("openid admin".into());
    let started = svc
        .auth
        .start_device_authorization(request)
        .await
        .unwrap()
        .into_inner();
    let bearer = signed_in(&svc, &profile).await;
    svc.auth
        .submit_device_user_code(approve(&started.user_code, true, &bearer))
        .await
        .unwrap();
    svc.mock_storage.age_device_polls();

    let tokens = svc
        .auth
        .o_auth2_token(poll(&svc, &started.device_code, &client.client_id))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tokens.scope.as_deref(), Some("openid"));
}
