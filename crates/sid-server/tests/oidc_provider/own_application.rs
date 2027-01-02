// SPDX-License-Identifier: AGPL-3.0-only
//! The organization's own use of its applications through the endpoints: the
//! browser's authorization, the code exchange, refresh, a device, UserInfo and
//! claim mappings. The browser's user never approved the client in any of
//! these tests: an approval prepared in advance would hide a missing decision.

use super::*;
use sid_core::models::admitted_disclosure::{
    AdmittedDisclosure, AdmittedValue, AdmittedVerification, FieldEvidence, KeptClaim, UseDecision,
};
use sid_core::models::{
    AuditEntry, ClaimLevel, ClaimRequest, ClaimType, OAuth2Client, ProfileType, ResourceId,
};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::{OAuth2TokenRequest, OAuth2TokenResponse, UserInfo};

const FIELDS: &str = "openid profile email";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The test client registered with `requests`.
fn requesting(requests: Vec<ClaimRequest>) -> OAuth2Client {
    OAuth2Client {
        claim_requests: requests,
        ..common::test_client()
    }
}

/// A browser whose user approved nothing, with `client`'s application
/// operated by the organization.
async fn own(client: OAuth2Client) -> Browser {
    own_of(signed_in().await, client).await
}

async fn own_of(user: SignedIn, client: OAuth2Client) -> Browser {
    let page = Arc::new(Some(url::Url::parse(LOGIN_URL).unwrap()));
    let browser = browser_from(user, page, client).await;
    operate(&browser, "test-client", true).await;
    browser
}

/// State whether the organization operates the application of `client_id`.
async fn operate(browser: &Browser, client_id: &str, operated: bool) {
    let storage = &browser.user.svc.storage;
    let client = storage.get_oauth2_client(client_id).await.unwrap().unwrap();
    let mut app = storage
        .get_application(client.application_id)
        .await
        .unwrap()
        .unwrap();
    app.operated_by_organization = operated;
    assert!(
        storage
            .update_application(&app, AuditEntry::system("test", "operate").into())
            .await
            .unwrap()
    );
}

/// The browser's answer to an authorization request of the test client for
/// `scope`, with `extra` parameters.
async fn ask(browser: &Browser, scope: &str, extra: &[(&'static str, &str)]) -> reqwest::Response {
    let mut query = authorize_query(REDIRECT_URI);
    for (name, value) in &mut query {
        if *name == "scope" {
            *value = scope.into();
        }
    }
    query.extend(extra.iter().map(|(name, value)| (*name, value.to_string())));
    browser.get(&with_query(&browser.authorize, &query)).await
}

/// The code of a sign-in for `scope` that asks the user nothing.
async fn code(browser: &Browser, scope: &str) -> String {
    let query = redirect_query(&ask(browser, scope, &[]).await, REDIRECT_URI);
    query
        .get("code")
        .unwrap_or_else(|| panic!("no code: {query:?}"))
        .clone()
}

async fn token(
    browser: &Browser,
    request: OAuth2TokenRequest,
) -> Result<OAuth2TokenResponse, tonic::Status> {
    let svc = &browser.user.svc;
    svc.auth
        .o_auth2_token(Request::new(OAuth2TokenRequest {
            client_id: Some("test-client".into()),
            issuer_handle: svc.issuer.handle.to_string(),
            ..request
        }))
        .await
        .map(tonic::Response::into_inner)
}

async fn redeem(browser: &Browser, code: String) -> Result<OAuth2TokenResponse, tonic::Status> {
    token(
        browser,
        OAuth2TokenRequest {
            grant_type: "authorization_code".into(),
            code: Some(code),
            redirect_uri: Some(REDIRECT_URI.into()),
            code_verifier: Some(VERIFIER.into()),
            ..Default::default()
        },
    )
    .await
}

async fn refresh(
    browser: &Browser,
    issued: &OAuth2TokenResponse,
) -> Result<OAuth2TokenResponse, tonic::Status> {
    token(
        browser,
        OAuth2TokenRequest {
            grant_type: "refresh_token".into(),
            refresh_token: issued.refresh_token.clone(),
            ..Default::default()
        },
    )
    .await
}

/// The tokens of a sign-in for `scope` that asks the user nothing.
async fn sign_in(browser: &Browser, scope: &str) -> OAuth2TokenResponse {
    redeem(browser, code(browser, scope).await).await.unwrap()
}

async fn user_info(browser: &Browser, issued: &OAuth2TokenResponse) -> UserInfo {
    let bearer = format!("Bearer {}", issued.access_token);
    browser
        .user
        .provider
        .get_user_info(browser.user.request(Some(&bearer), None))
        .await
        .unwrap()
        .into_inner()
}

/// Only `sub`: no profile field at all.
fn assert_identity_alone(info: &UserInfo) {
    assert_eq!(
        *info,
        UserInfo {
            sub: info.sub.clone(),
            ..UserInfo::default()
        }
    );
}

fn assert_refused(refused: Result<OAuth2TokenResponse, tonic::Status>, error: &str) {
    let status = refused.expect_err("no token");
    assert_eq!(
        common::oauth_error(&status).as_deref(),
        Some(error),
        "{status:?}"
    );
}

/// The user's primary email replaced by `address`, `verified` or not.
async fn change_email(browser: &Browser, address: &str, verified: bool) {
    let storage = &browser.user.svc.storage;
    let mut email = storage
        .get_profile_with_primary_contacts(browser.user.profile.id)
        .await
        .unwrap()
        .unwrap()
        .email
        .expect("the primary email");
    email.id = sid_core::models::ProfileEmailId::new();
    email.email = address.into();
    email.verified = verified;
    email.verified_at = verified.then(jiff::Timestamp::now);
    storage
        .create_profile_email(&email, AuditEntry::system("test", "email").into())
        .await
        .unwrap();
}

/// The holder's stored consent to the test client.
async fn consent(browser: &Browser) -> Option<sid_core::models::ConsentRecord> {
    browser
        .user
        .svc
        .storage
        .get_consent_by_client(browser.user.profile.id, "test-client")
        .await
        .unwrap()
}

/// The organization's own application reads its user's current fields at once:
/// no review, no recorded consent, and a later change is read by the same
/// token. The scopes still bound what is read. An application the
/// organization does not operate, asked the same, owes the review.
#[tokio::test]
async fn an_own_application_reads_the_current_profile_without_consent() {
    let browser = own(common::test_client()).await;
    let issued = sign_in(&browser, FIELDS).await;
    let info = user_info(&browser, &issued).await;
    assert_eq!(info.sub, browser.user.profile.id.to_string());
    assert_eq!(info.given_name.as_deref(), Some("Alice"));
    assert_eq!(info.email.as_deref(), Some("alice@sid.example.com"));
    assert_eq!(info.email_verified, Some(true));
    assert!(consent(&browser).await.is_none(), "no consent is made up");

    // The address the application reads is a field, not the sign-in: it is
    // read as it is now.
    change_email(&browser, "alicia@sid.example.com", false).await;
    let info = user_info(&browser, &issued).await;
    assert_eq!(info.email.as_deref(), Some("alicia@sid.example.com"));
    assert_eq!(info.email_verified, Some(false));

    // A refresh keeps what the sign-in asked for and adds nothing.
    let refreshed = refresh(&browser, &issued).await.unwrap();
    assert_eq!(refreshed.scope, issued.scope);
    assert_eq!(
        user_info(&browser, &refreshed).await.given_name.as_deref(),
        Some("Alice")
    );

    let openid = sign_in(&browser, "openid").await;
    assert_identity_alone(&user_info(&browser, &openid).await);
    let refreshed = refresh(&browser, &openid).await.unwrap();
    assert_identity_alone(&user_info(&browser, &refreshed).await);

    operate(&browser, "test-client", false).await;
    consent_redirect(&browser, &ask(&browser, FIELDS, &[]).await);
}

/// `prompt=none` completes an own sign-in, which has no decision to ask for;
/// `prompt=consent` asks for the user's real one, and its refusal stands (OIDC
/// Core 1.0 §3.1.2.1).
#[tokio::test]
async fn an_own_sign_in_honours_the_prompt() {
    let browser = own(common::test_client()).await;
    let silent = redirect_query(
        &ask(&browser, FIELDS, &[("prompt", "none")]).await,
        REDIRECT_URI,
    );
    assert!(silent.contains_key("code"), "{silent:?}");

    let asked = ask(&browser, FIELDS, &[("prompt", "consent")]).await;
    let (operation, continuation) = consent_redirect(&browser, &asked);
    decide(
        &browser,
        operation,
        sid_core::models::AuthorizationDecision::Deny,
    )
    .await;
    let denied = redirect_query(&browser.get(&continuation).await, REDIRECT_URI);
    assert_eq!(denied["error"], "access_denied");
}

/// An explicit request keeps its form from the sign-in to UserInfo: asked for
/// the confirmation alone, the application never gets the address; asked for
/// a verified address, it gets one only while it is verified. Bug prevented:
/// the `email` scope turning either into the bare address.
#[tokio::test]
async fn an_explicit_request_keeps_its_form() {
    let confirmation = requesting(vec![ClaimRequest::optional(
        "email",
        ClaimType::Attestation,
    )]);
    let browser = own(confirmation).await;
    let issued = sign_in(&browser, FIELDS).await;
    let info = user_info(&browser, &issued).await;
    assert_eq!((info.email, info.email_verified), (None, Some(true)));
    assert_eq!(info.given_name.as_deref(), Some("Alice"));
    change_email(&browser, "alicia@sid.example.com", false).await;
    let info = user_info(&browser, &issued).await;
    assert_eq!((info.email, info.email_verified), (None, Some(false)));

    let verified = requesting(vec![ClaimRequest {
        requires_verification: true,
        ..ClaimRequest::optional("email", ClaimType::Data)
    }]);
    let browser = own(verified).await;
    let issued = sign_in(&browser, FIELDS).await;
    let info = user_info(&browser, &issued).await;
    assert_eq!(info.email.as_deref(), Some("alice@sid.example.com"));
    change_email(&browser, "alicia@sid.example.com", false).await;
    let info = user_info(&browser, &issued).await;
    assert_eq!((info.email, info.email_verified), (None, None));
    change_email(&browser, "alicia@sid.example.com", true).await;
    let info = user_info(&browser, &issued).await;
    assert_eq!(info.email.as_deref(), Some("alicia@sid.example.com"));
}

/// A required field the user's own Profile has no value for ends the sign-in:
/// nobody can bring it by signing in again.
#[tokio::test]
async fn a_required_field_the_profile_lacks_is_refused() {
    let browser = own(requesting(vec![ClaimRequest {
        level: ClaimLevel::Required,
        ..ClaimRequest::optional("phone_number", ClaimType::Data)
    }]))
    .await;
    let refused = redirect_query(&ask(&browser, FIELDS, &[]).await, REDIRECT_URI);
    assert_eq!(refused["error"], "access_denied");
    assert_eq!(refused["state"], "xyz");
}

/// Once the organization no longer operates the application, nothing rests on
/// its own use: an issued code buys nothing, a grant is not refreshed and
/// UserInfo answers identity alone. What the user decided themselves stays
/// valid.
#[tokio::test]
async fn losing_control_ends_own_use_everywhere() {
    let browser = own(common::test_client()).await;
    let issued = sign_in(&browser, FIELDS).await;
    let unused = code(&browser, FIELDS).await;
    operate(&browser, "test-client", false).await;

    assert_refused(redeem(&browser, unused).await, "invalid_grant");
    assert_identity_alone(&user_info(&browser, &issued).await);
    assert_refused(refresh(&browser, &issued).await, "invalid_grant");

    // The user's own consent to the client covers the grant again, for what
    // they shared: no field.
    let browser = own(common::test_client()).await;
    let issued = sign_in(&browser, FIELDS).await;
    common::consented(
        &*browser.user.svc.storage,
        browser.user.profile.id,
        "test-client",
    )
    .await;
    operate(&browser, "test-client", false).await;
    let refreshed = refresh(&browser, &issued).await.unwrap();
    assert_identity_alone(&user_info(&browser, &refreshed).await);
}

/// Control stated after a sign-in adds nothing to it: a grant made on the
/// user's consent, with every field declined, keeps answering that consent.
#[tokio::test]
async fn gaining_control_widens_no_earlier_grant() {
    let browser = browser(Some(LOGIN_URL)).await;
    let issued = sign_in(&browser, FIELDS).await;
    let unused = code(&browser, FIELDS).await;
    operate(&browser, "test-client", true).await;

    assert_identity_alone(&user_info(&browser, &issued).await);
    let refreshed = refresh(&browser, &issued).await.unwrap();
    assert_identity_alone(&user_info(&browser, &refreshed).await);
    let redeemed = redeem(&browser, unused).await.unwrap();
    assert_identity_alone(&user_info(&browser, &redeemed).await);
}

/// A mapping takes a field from what own use releases, as it is now, and
/// nothing once the organization stops operating the application and only the
/// user's consent, sharing no field, remains.
#[tokio::test]
async fn a_mapping_reads_what_own_use_releases() {
    use base64::Engine;
    let client = OAuth2Client {
        claim_mappings: vec![sid_core::models::ClaimMapping {
            source: "profile.email".into(),
            target: "contact".into(),
            transform: None,
            condition: None,
        }],
        ..common::test_client()
    };
    let mapped = |issued: &OAuth2TokenResponse| -> Value {
        let payload = issued.access_token.split('.').nth(1).unwrap();
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap();
        claims["contact"].clone()
    };
    let browser = own(client).await;
    let issued = sign_in(&browser, FIELDS).await;
    assert_eq!(mapped(&issued), "alice@sid.example.com");
    change_email(&browser, "alicia@sid.example.com", true).await;
    let issued = refresh(&browser, &issued).await.unwrap();
    assert_eq!(mapped(&issued), "alicia@sid.example.com");

    common::consented(
        &*browser.user.svc.storage,
        browser.user.profile.id,
        "test-client",
    )
    .await;
    operate(&browser, "test-client", false).await;
    let issued = refresh(&browser, &issued).await.unwrap();
    assert_eq!(mapped(&issued), Value::Null);
}

/// Own use needs both ends: a resource of an application the organization
/// does not operate owes the review; once that application is operated too,
/// the same request does not. A resource scope beyond the profile ones stays
/// the user's decision even then.
#[tokio::test]
async fn an_outside_resource_is_no_own_use() {
    use sid_core::models::{
        Application, ApplicationId, ProjectId, ProtectedResource, ResourceIndicator, ResourceState,
    };
    const ORDERS: &str = "https://resources.example/orders";
    let mut client = common::test_client();
    client.allowed_scopes.push("orders.read".into());
    let browser = own(client).await;
    let storage = &browser.user.svc.storage;
    let now = jiff::Timestamp::now();
    let mut app = Application {
        id: ApplicationId::generate(),
        project_id: ProjectId::SYSTEM,
        name: "Orders API".into(),
        system: None,
        operated_by_organization: false,
        pages: None,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    let resource = ProtectedResource {
        id: ResourceId::generate(),
        application_id: Some(app.id),
        issuer_id: browser.user.svc.issuer.id,
        indicator: ResourceIndicator::parse(ORDERS).unwrap(),
        scopes: vec!["openid".into(), "orders.read".into()],
        state: ResourceState::Active,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    storage
        .create_application(
            &app,
            None,
            Some(&resource),
            AuditEntry::system("test", "api").into(),
        )
        .await
        .unwrap();
    browser
        .user
        .svc
        .mock_storage
        .open_to_every_client(&resource);
    let orders = [("resource", ORDERS)];
    consent_redirect(&browser, &ask(&browser, "openid", &orders).await);

    app.operated_by_organization = true;
    assert!(
        storage
            .update_application(&app, AuditEntry::system("test", "operate").into())
            .await
            .unwrap()
    );
    let answered = redirect_query(&ask(&browser, "openid", &orders).await, REDIRECT_URI);
    assert!(answered.contains_key("code"), "{answered:?}");
    consent_redirect(
        &browser,
        &ask(&browser, "openid orders.read", &orders).await,
    );
}

/// Another application of the same organization is not covered by what was
/// stated of one of them: each is stated on its own.
#[tokio::test]
async fn one_own_application_covers_no_other() {
    let browser = own(common::test_client()).await;
    let other = OAuth2Client {
        client_id: "partner-client".into(),
        ..common::test_client()
    };
    common::store_client(&*browser.user.svc.storage, &other)
        .await
        .unwrap();
    common::open_userinfo_to_clients(&browser.user.svc).await;
    let mut query = authorize_query(REDIRECT_URI);
    for (name, value) in &mut query {
        if *name == "client_id" {
            *value = "partner-client".into();
        }
    }
    let answered = browser.get(&with_query(&browser.authorize, &query)).await;
    consent_redirect(&browser, &answered);
}

/// The approval of a device of the organization's own application covers its
/// fields too, and is judged again when the device redeems it.
#[tokio::test]
async fn a_device_of_an_own_application() {
    use sid_proto::sid::v1::{DeviceAuthorizationRequest, SubmitDeviceUserCodeRequest};
    let mut client = common::test_client();
    client.grant_types.push(DEVICE_GRANT.into());
    let browser = own(client).await;
    let svc = &browser.user.svc;
    let approved = || async {
        let started = svc
            .auth
            .start_device_authorization(Request::new(DeviceAuthorizationRequest {
                client_id: Some("test-client".into()),
                scope: Some(FIELDS.into()),
                issuer_handle: svc.issuer.handle.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let bearer = common::fresh_token(svc, &browser.user.profile).await;
        let mut decision = Request::new(SubmitDeviceUserCodeRequest {
            user_code: started.user_code,
            approve: true,
        });
        decision
            .metadata_mut()
            .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
        svc.auth.submit_device_user_code(decision).await.unwrap();
        OAuth2TokenRequest {
            grant_type: DEVICE_GRANT.into(),
            device_code: Some(started.device_code),
            ..Default::default()
        }
    };
    let poll = approved().await;
    let issued = token(&browser, poll).await.unwrap();
    let info = user_info(&browser, &issued).await;
    assert_eq!(info.given_name.as_deref(), Some("Alice"));

    let poll = approved().await;
    operate(&browser, "test-client", false).await;
    assert_refused(token(&browser, poll).await, "invalid_grant");
}

// ── An identity another authority holds ────────────────────────────────

/// A signed-in user another authority holds: the local reference of an
/// admitted outside identity, which has no fields of its own here.
async fn outside_user() -> SignedIn {
    let mut user = signed_in().await;
    let storage = &user.svc.storage;
    let mut profile = storage.get_profile(user.profile.id).await.unwrap().unwrap();
    profile.profile_type = ProfileType::Federated;
    assert!(
        storage
            .update_profile(&profile, AuditEntry::system("test", "outside").into())
            .await
            .unwrap()
    );
    common::federated_assignment(&**storage, profile.id).await;
    user.profile = profile;
    user
}

fn kept(name: &str, attestation: bool) -> KeptClaim {
    KeptClaim {
        name: name.into(),
        attestation,
        requires_verification: false,
    }
}

/// Keep what the user's entries proved: their given name and verified email,
/// with `answered` the claims the entry for the test client's UserInfo use
/// asked and got.
async fn keep(browser: &Browser, revision: u64, given_name: &str, answered: Vec<KeptClaim>) {
    let svc = &browser.user.svc;
    let resource = common::userinfo_resource(svc).await;
    let held = svc
        .storage
        .admitted_disclosure(browser.user.profile.id)
        .await
        .unwrap();
    let value = |name: &str, value: &str| AdmittedValue {
        schema_version: "v1".into(),
        name: name.into(),
        value: Some(value.into()),
        verification: Some(AdmittedVerification {
            method: "email_code".into(),
            assurance_level: "basic".into(),
            verified_at: 1_771_063_200,
            valid_until: None,
        }),
        evidence: FieldEvidence::default(),
    };
    let next = AdmittedDisclosure {
        local_reference: browser.user.profile.id,
        revision,
        complete: false,
        root: [revision as u8; 32],
        assurance: 1,
        values: vec![
            value("email", "outside@partner.example"),
            value("given_name", given_name),
        ],
        decisions: vec![UseDecision {
            scope: sid::federated_admission::use_scope("test-client", Some(&resource.to_string())),
            whole_for: None,
            answered,
            declined: vec![],
        }],
        source: None,
    };
    assert!(
        svc.storage
            .set_admitted_disclosure(
                &next,
                held.as_ref(),
                AuditEntry::system("test", "entry").into()
            )
            .await
            .unwrap()
    );
}

/// An own application gets of an outside identity exactly what its entry for
/// this use answered, at once and with no second review: neither the scopes
/// nor what another application's entry brought adds a field. A newer entry
/// is what the next read answers.
#[tokio::test]
async fn an_outside_identity_releases_what_its_entry_answered() {
    let client = requesting(vec![
        ClaimRequest::optional("email", ClaimType::Attestation),
        ClaimRequest::optional("given_name", ClaimType::Data),
        ClaimRequest::optional("phone_number", ClaimType::Data),
    ]);
    let browser = own_of(outside_user().await, client).await;
    keep(
        &browser,
        1,
        "Olena",
        vec![kept("email", true), kept("given_name", false)],
    )
    .await;
    let issued = sign_in(&browser, FIELDS).await;
    let info = user_info(&browser, &issued).await;
    assert_ne!(
        info.sub,
        browser.user.profile.id.to_string(),
        "the reference stays here"
    );
    assert_eq!(info.given_name.as_deref(), Some("Olena"));
    assert_eq!((info.email, info.email_verified), (None, Some(true)));
    assert!(consent(&browser).await.is_none());

    // The entry of a newer revision answered less: the field no entry for
    // this use answers now is not released from the snapshot others filled.
    keep(&browser, 2, "Olha", vec![kept("email", true)]).await;
    let info = user_info(&browser, &issued).await;
    assert!(info.given_name.is_none());
    assert_eq!(info.email_verified, Some(true));
    keep(
        &browser,
        3,
        "Olha",
        vec![kept("email", true), kept("given_name", false)],
    )
    .await;
    let info = user_info(&browser, &issued).await;
    assert_eq!(info.given_name.as_deref(), Some("Olha"));

    // Without the organization's control nothing of it is released.
    operate(&browser, "test-client", false).await;
    assert_identity_alone(&user_info(&browser, &issued).await);
}

/// An own application that asks nothing of an outside identity learns the
/// identity alone, whatever the scopes name and the snapshot holds.
#[tokio::test]
async fn scopes_ask_nothing_of_an_outside_identity() {
    let browser = own_of(outside_user().await, common::test_client()).await;
    keep(&browser, 1, "Olena", vec![kept("given_name", false)]).await;
    let issued = sign_in(&browser, FIELDS).await;
    assert_identity_alone(&user_info(&browser, &issued).await);
}

/// A required field the identity's entry for this use did not bring sends the
/// user to sign in again, which can bring it; `prompt=none` answers
/// `login_required`. The same field in the snapshot of another use is no
/// answer.
#[tokio::test]
async fn a_required_field_needs_an_entry_that_brought_it() {
    let browser = own_of(
        outside_user().await,
        requesting(vec![ClaimRequest {
            level: ClaimLevel::Required,
            ..ClaimRequest::optional("given_name", ClaimType::Data)
        }]),
    )
    .await;
    keep(&browser, 1, "Olena", vec![]).await;
    redirect_query(&ask(&browser, FIELDS, &[]).await, LOGIN_URL);
    let silent = redirect_query(
        &ask(&browser, FIELDS, &[("prompt", "none")]).await,
        REDIRECT_URI,
    );
    assert_eq!(silent["error"], "login_required");

    keep(&browser, 2, "Olena", vec![kept("given_name", false)]).await;
    let issued = sign_in(&browser, FIELDS).await;
    assert_eq!(
        user_info(&browser, &issued).await.given_name.as_deref(),
        Some("Olena")
    );
}

// ── What a client may change of itself ─────────────────────────────────

/// A client managing its own registration never states who operates it, and
/// ends an administrator's statement by moving where it is delivered: the
/// statement was about the callback of then. An update that adds no callback
/// leaves it.
#[tokio::test]
async fn a_client_moving_its_callback_ends_own_use() {
    let (svc, endpoints) = registration_endpoints_over(registration_store(10)).await;
    let mut claimed = metadata();
    claimed["operated_by_organization"] = json!(true);
    let created: Value = json_request(
        reqwest::Method::POST,
        &format!("{endpoints}/register"),
        Some(claimed),
        Some(IAT),
    )
    .await
    .json()
    .await
    .unwrap();
    let client_id = created["client_id"].as_str().unwrap();
    let rat = created["registration_access_token"].as_str().unwrap();
    let application = || async {
        let client = svc
            .storage
            .get_oauth2_client(client_id)
            .await
            .unwrap()
            .unwrap();
        svc.storage
            .get_application(client.application_id)
            .await
            .unwrap()
            .unwrap()
    };
    let mut app = application().await;
    assert!(!app.operated_by_organization, "a client states nothing");
    app.operated_by_organization = true;
    assert!(
        svc.storage
            .update_application(&app, AuditEntry::system("test", "operate").into())
            .await
            .unwrap()
    );

    let manage = format!("{endpoints}/register/{client_id}");
    let update = |callbacks: Value| {
        let mut body = metadata();
        body["client_id"] = json!(client_id);
        body["redirect_uris"] = callbacks;
        json_request(reqwest::Method::PUT, &manage, Some(body), Some(rat))
    };
    let same = json!(["https://ci.sid.example.com/callback"]);
    assert_eq!(update(same.clone()).await.status(), 200);
    assert!(application().await.operated_by_organization);

    let wider = json!([
        "https://ci.sid.example.com/callback",
        "https://elsewhere.sid.example.com/callback"
    ]);
    assert_eq!(update(wider).await.status(), 200);
    assert!(!application().await.operated_by_organization);
    // Going back restores nothing: an administrator states it again.
    assert_eq!(update(same).await.status(), 200);
    assert!(!application().await.operated_by_organization);
}
