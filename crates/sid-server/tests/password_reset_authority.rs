// SPDX-License-Identifier: AGPL-3.0-only
//! A password reset proves only the mailbox. It replaces the password, but it
//! does not sign in an account whose established protection is stronger than
//! a password: that sign-in still has to pass the account's second factor.

use crate::common;

use common::mock_storage::MockStorage;
use common::{TestServices, test_profile, zkpp_client as client};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sid_core::models::{
    Application, ApplicationId, ApplicationPages, AuditEntry, BoundPage, Credential,
    CredentialType, PagePurpose, PasswordResetSession, Profile, ProjectId,
};
use sid_opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
use sid_pake_core::pallas_opaque::PallasCipherSuite;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use std::net::SocketAddr;
use tonic::Request;
use tonic::transport::server::TcpConnectInfo;

const NEW_PASSWORD: &[u8] = b"new battery staple";
const OLD_PASSWORD: &[u8] = b"old battery staple";
const DEVICE: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";
const PEER: &str = "203.0.113.7:4321";

/// `message` as the browser on `PEER` sends it: the transport peer and the
/// user agent the server derives the device from.
fn from_device<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("user-agent", DEVICE.parse().unwrap());
    request.extensions_mut().insert(TcpConnectInfo {
        local_addr: None,
        remote_addr: Some(PEER.parse::<SocketAddr>().unwrap()),
    });
    request
}

/// `message` from the device on `PEER`, or from nowhere in particular.
fn request<T>(message: T, device: bool) -> Request<T> {
    if device {
        from_device(message)
    } else {
        Request::new(message)
    }
}

/// A reset of `profile`, verified as the mailbox link verifies it: the
/// replacement password's history context, whose operation names the reset.
async fn verified_reset(
    svc: &TestServices,
    profile: &Profile,
    page: BoundPage,
) -> PasswordHistoryContext {
    let token = "reset-token";
    let token_hash = sid_authn::password_reset::token_hash(token);
    let reset = PasswordResetSession::new(
        profile.id,
        "alice@sid.example.com".into(),
        "alice@sid.example.com".into(),
        page,
        token_hash,
    );
    svc.storage
        .create_reset_session(&reset, AuditEntry::system("test", "setup").into())
        .await
        .unwrap();
    let verified = svc
        .auth
        .verify_password_reset(Request::new(VerifyPasswordResetRequest {
            reset_session_id: common::reset_wire(reset.id),
            token: token.to_string(),
        }))
        .await
        .expect("the mailbox token verifies")
        .into_inner();
    verified.history.expect("the reset's history context")
}

/// Reset the password of `profile` to `NEW_PASSWORD`: verify, the OPAQUE
/// start under the reset's operation, and the completion with the record.
async fn complete(
    svc: &TestServices,
    profile: &Profile,
) -> tonic::Response<CompletePasswordResetResponse> {
    complete_as(svc, profile, false).await
}

/// The reset of `complete`, sent from the device on `PEER` when `device`.
async fn complete_as(
    svc: &TestServices,
    profile: &Profile,
    device: bool,
) -> tonic::Response<CompletePasswordResetResponse> {
    complete_at(svc, profile, device, common::own_page("reset/new"), None).await
}

/// The reset of `complete_as`, whose link opened `page`, completed by the
/// browser page at `origin` when one is named.
async fn complete_at(
    svc: &TestServices,
    profile: &Profile,
    device: bool,
    page: BoundPage,
    origin: Option<&'static str>,
) -> tonic::Response<CompletePasswordResetResponse> {
    let context = verified_reset(svc, profile, page).await;
    let started = client::start(NEW_PASSWORD);
    let executed = svc
        .auth
        .execute_password_reset(request(
            ExecutePasswordResetRequest {
                operation_id: context.operation_id.clone(),
                registration_request: started.request.clone(),
            },
            device,
        ))
        .await
        .expect("the OPAQUE start of the replacement password")
        .into_inner();
    let mut completion = request(
        CompletePasswordResetRequest {
            operation_id: context.operation_id,
            registration_record: client::finish(
                started,
                NEW_PASSWORD,
                &executed.registration_response,
            ),
            proof: None,
        },
        device,
    );
    if let Some(origin) = origin {
        completion
            .metadata_mut()
            .insert("origin", origin.parse().unwrap());
    }
    svc.auth
        .complete_password_reset(completion)
        .await
        .expect("the reset completes")
}

/// Register `principal` with `password` from the device on `PEER`.
async fn register_from_device(svc: &TestServices, principal: &str, password: &[u8]) -> Profile {
    let started = client::start(password);
    let start = svc
        .auth
        .opaque_zkpp_registration_start(from_device(OpaqueZkppRegistrationStartRequest {
            principal: principal.to_string(),
            registration_request: started.request.clone(),
            claim_token: None,
            invite_code: None,
            mailbox_proof: None,
        }))
        .await
        .expect("registration start")
        .into_inner();
    let context = start.history.expect("the registration's history context");
    let done = svc
        .auth
        .opaque_zkpp_registration_finish(from_device(OpaqueZkppRegistrationFinishRequest {
            operation_id: context.operation_id,
            registration_record: client::finish(started, password, &start.registration_response),
            proof: None,
        }))
        .await
        .expect("registration finish")
        .into_inner();
    let credential = svc
        .storage
        .get_credential(common::credential_of(&done.credential_id))
        .await
        .unwrap()
        .expect("the registered credential");
    svc.storage
        .get_profile(credential.profile_id)
        .await
        .unwrap()
        .expect("the registered profile")
}

/// Sign `principal` in with `password` from the device on `PEER`.
async fn sign_in_from_device(
    svc: &TestServices,
    principal: &str,
    password: &[u8],
) -> Result<tonic::Response<OpaqueLoginFinishResponse>, tonic::Status> {
    let login = ClientLogin::<PallasCipherSuite>::start(&mut UnwrapErr(SysRng), password).unwrap();
    let started = svc
        .auth
        .opaque_login_start(from_device(OpaqueLoginStartRequest {
            principal: principal.to_string(),
            credential_request: login.message.serialize().to_vec(),
        }))
        .await?
        .into_inner();
    let finished = login
        .state
        .finish(
            &mut UnwrapErr(SysRng),
            password,
            CredentialResponse::deserialize(&started.credential_response).unwrap(),
            ClientLoginFinishParameters::default(),
        )
        .expect("the client recovers its envelope");
    svc.auth
        .opaque_login_finish(from_device(OpaqueLoginFinishRequest {
            principal: principal.to_string(),
            credential_finalization: finished.message.serialize().to_vec(),
            login_id: started.login_id,
        }))
        .await
}

/// The sign-in a reset makes is a sign-in like any other: it records the
/// client's address and device, so the next sign-in from that device is no
/// stranger to the new-device rule and needs no step-up.
#[tokio::test]
async fn a_reset_signs_in_with_the_clients_address_and_device() {
    let svc = TestServices::new(MockStorage::new().with_system_project());
    let principal = "reset-device@sid.example.com";
    let profile = register_from_device(&svc, principal, OLD_PASSWORD).await;

    let done = complete_as(&svc, &profile, true).await.into_inner();
    let sessions = svc.storage.list_sessions(&profile.id).await.unwrap();
    let session = sessions
        .iter()
        .find(|s| Some(s.id.into()) == done.session_id)
        .expect("the reset's session");
    assert_eq!(session.ip_address, Some("203.0.113.7".parse().unwrap()));
    assert!(
        session.user_agent_fingerprint.is_some(),
        "the reset's session names no browser fingerprint"
    );

    let again = sign_in_from_device(&svc, principal, NEW_PASSWORD)
        .await
        .expect("the same device signs in again without a step-up");
    assert!(!common::opaque_client::bearer(&again).is_empty());
}

/// A reset asked for from an application and completed on the installation's
/// page answers with that application's registered return page, which holds
/// nothing of the reset; a reset nobody came from an application for, or
/// whose application registers no return, answers none. Bug prevented: a user
/// left at the identity provider with no way back to the product.
#[tokio::test]
async fn a_completed_reset_names_the_applications_return_page() {
    let svc = TestServices::new(MockStorage::new().with_system_project());
    let now = jiff::Timestamp::now();
    let mut apps = Vec::new();
    for purpose in [PagePurpose::Return, PagePurpose::SignIn] {
        let pages = ApplicationPages::register(
            "https://shop.sid.example.com",
            [(purpose, "/welcome".to_owned())],
            None,
        );
        let app = Application {
            id: ApplicationId::generate(),
            project_id: ProjectId::SYSTEM,
            name: purpose.name().to_owned(),
            system: None,
            operated_by_organization: false,
            pages: Some(pages.unwrap()),
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        svc.storage
            .create_application(&app, None, None, AuditEntry::system("test", "app").into())
            .await
            .unwrap();
        apps.push(app.id);
    }
    let own = common::own_page("reset/new");
    for (user, page, returns) in [
        (
            "from_shop",
            BoundPage::own_for(own.url.clone(), apps[0]),
            Some("https://shop.sid.example.com/welcome"),
        ),
        (
            "from_bare",
            BoundPage::own_for(own.url.clone(), apps[1]),
            None,
        ),
        ("direct", own, None),
    ] {
        let profile = Profile::new(Some(user));
        svc.storage
            .create_profile(&profile, AuditEntry::system("test", "profile").into())
            .await
            .unwrap();
        let done = complete_at(&svc, &profile, false, page, None)
            .await
            .into_inner();
        assert_eq!(done.return_url.as_deref(), returns);
    }
}

/// A reset completed on an application's page signs in only where the browser
/// keeps the session cookie: on the site of the public URL. On another site
/// the password is replaced and the answer names no session. Bug prevented: a
/// user told they are signed in by a session their browser dropped.
#[tokio::test]
async fn a_reset_on_another_sites_page_signs_nobody_in() {
    let svc = TestServices::new(MockStorage::new().with_system_project());
    let now = jiff::Timestamp::now();
    // Both registered before the first request reads the frontends.
    let mut resets = Vec::new();
    for (user, frontend, signs_in) in [
        ("same_site", "https://shop.example.com", true),
        ("other_site", "https://shop.example.net", false),
    ] {
        let paths = [(PagePurpose::PasswordReset, "/reset".to_owned())];
        let app = Application {
            id: ApplicationId::generate(),
            project_id: ProjectId::SYSTEM,
            name: user.to_owned(),
            system: None,
            operated_by_organization: false,
            pages: Some(ApplicationPages::register(frontend, paths, None).unwrap()),
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        svc.storage
            .create_application(&app, None, None, AuditEntry::system("test", "app").into())
            .await
            .unwrap();
        let page = app
            .pages
            .as_ref()
            .and_then(|pages| pages.bind(PagePurpose::PasswordReset, app.id))
            .unwrap();
        resets.push((user, frontend, page, signs_in));
    }
    for (user, frontend, page, signs_in) in resets {
        let profile = Profile::new(Some(user));
        svc.storage
            .create_profile(&profile, AuditEntry::system("test", "profile").into())
            .await
            .unwrap();

        let done = complete_at(&svc, &profile, false, page, Some(frontend)).await;

        assert_eq!(
            done.metadata().get("set-cookie").is_some(),
            signs_in,
            "{user}"
        );
        let done = done.into_inner();
        assert_eq!(done.session_id.is_some(), signs_in, "{user}");
        assert_eq!(done.expires_in.is_some(), signs_in, "{user}");
        let sessions = svc.storage.list_sessions(&profile.id).await.unwrap();
        assert_eq!(!sessions.is_empty(), signs_in, "{user}");
        let passwords = svc
            .storage
            .get_credentials_by_profile(profile.id, Some(CredentialType::Opaque))
            .await
            .unwrap();
        assert_eq!(passwords.len(), 1, "{user}: the password was not replaced");
    }
}

/// An account with a second factor: the password is replaced, no session is
/// issued, and none is stored for the profile.
#[tokio::test]
async fn reset_of_account_with_second_factor_signs_nobody_in() {
    let profile = test_profile();
    let storage = MockStorage::new()
        .with_profile(profile.clone())
        .with_credential(Credential::new(
            profile.id,
            CredentialType::Totp,
            vec![1, 2, 3],
            None,
        ));
    let svc = TestServices::new(storage);

    let done = complete(&svc, &profile).await;

    assert!(
        done.metadata().get("authorization").is_none(),
        "a mailbox proof signed in past the second factor"
    );
    assert!(done.metadata().get("set-cookie").is_none());
    let done = done.into_inner();
    // No session: the fields are absent, not empty.
    assert_eq!(done.session_id, None);
    assert_eq!(done.expires_in, None);
    assert!(
        svc.storage
            .list_sessions(&profile.id)
            .await
            .unwrap()
            .is_empty()
    );
    let passwords = svc
        .storage
        .get_credentials_by_profile(profile.id, Some(CredentialType::Opaque))
        .await
        .unwrap();
    assert_eq!(passwords.len(), 1, "the password was not replaced");
}

/// A login policy that cannot be read.
struct Unreadable;

#[async_trait::async_trait]
impl sid_authn::login_policy::LoginPolicySource for Unreadable {
    async fn requirements(
        &self,
        _client_id: Option<&str>,
    ) -> Result<
        sid_authn::login_policy::LoginRequirements,
        sid_authn::login_policy::LoginPolicyUnavailable,
    > {
        Err(sid_authn::login_policy::LoginPolicyUnavailable(
            "down".into(),
        ))
    }
}

/// The reset's sign-in is optional: when the login policy does not admit a
/// password sign-in, or cannot be read, the reset that already replaced the
/// password still succeeds, with no session. Reporting it failed would leave
/// the user unaware the password changed, with the reset already consumed.
#[tokio::test]
async fn a_reset_the_login_policy_does_not_admit_succeeds_without_a_session() {
    let mut stricter = sid_core::models::SecurityPolicy::ce_default();
    stricter.auth.min_acr = sid_core::models::session::AuthLevel::Elevated;
    stricter.enforcement.mode = sid_core::models::security_policy::EnforcementMode::Hard;
    let sources: [std::sync::Arc<dyn sid_authn::login_policy::LoginPolicySource>; 2] = [
        std::sync::Arc::new(sid_authn::login_policy::FixedLoginPolicy::of(&stricter)),
        std::sync::Arc::new(Unreadable),
    ];
    for source in sources {
        let profile = test_profile();
        let svc = TestServices::with_login_policy(
            MockStorage::new().with_profile(profile.clone()),
            source,
        );

        let done = complete(&svc, &profile).await;

        assert!(done.metadata().get("authorization").is_none());
        let done = done.into_inner();
        assert_eq!(done.session_id, None);
        assert_eq!(done.expires_in, None);
        assert!(
            svc.storage
                .list_sessions(&profile.id)
                .await
                .unwrap()
                .is_empty()
        );
        let passwords = svc
            .storage
            .get_credentials_by_profile(profile.id, Some(CredentialType::Opaque))
            .await
            .unwrap();
        assert_eq!(passwords.len(), 1, "the password was not replaced");
    }
}

// What is tested: the reset's sign-in is judged by the sign-in rules, not
// only by the login requirements. The address the reset comes from has made
// more failed sign-ins than its credential-stuffing limit: every sign-in from
// it is asked a CAPTCHA first, so the reset replaces the password and issues
// no session.
// Bug prevented: the reset signing the account in past the anomaly rules
// (and the lockout and address checks), which every other sign-in passes.
#[tokio::test]
async fn a_reset_the_sign_in_rules_refuse_succeeds_without_a_session() {
    let profile = test_profile();
    let svc = TestServices::new(MockStorage::new().with_profile(profile.clone()));
    // Guesses at accounts nobody holds, one each so that no account's own
    // lockout answers first, from the reset's address.
    for guess in 0..=10 {
        let principal = format!("nobody{guess}@sid.example.com");
        let login =
            ClientLogin::<PallasCipherSuite>::start(&mut UnwrapErr(SysRng), b"guess").unwrap();
        let started = svc
            .auth
            .opaque_login_start(from_device(OpaqueLoginStartRequest {
                principal: principal.clone(),
                credential_request: login.message.serialize().to_vec(),
            }))
            .await
            .expect("a start is answered for any principal")
            .into_inner();
        let refused = svc
            .auth
            .opaque_login_finish(from_device(OpaqueLoginFinishRequest {
                principal,
                credential_finalization: vec![0u8; 64],
                login_id: started.login_id,
            }))
            .await;
        assert!(refused.is_err(), "a guess signs nobody in");
    }

    let done = complete_as(&svc, &profile, true).await;

    assert!(done.metadata().get("authorization").is_none());
    let done = done.into_inner();
    assert_eq!(done.session_id, None, "the rules asked a CAPTCHA first");
    assert!(
        svc.storage
            .list_sessions(&profile.id)
            .await
            .unwrap()
            .is_empty()
    );
    let passwords = svc
        .storage
        .get_credentials_by_profile(profile.id, Some(CredentialType::Opaque))
        .await
        .unwrap();
    assert_eq!(passwords.len(), 1, "the password was not replaced");
}

/// A reset whose replacement password committed succeeds even when the
/// optional sign-in after it cannot be made (the store fails while it is
/// prepared): the answer is the reset without a session, the new password
/// stands, and the client signs in with it. Bug prevented: a committed reset
/// answered as failed, so the user was told the password was not changed.
#[tokio::test]
async fn a_committed_reset_stands_when_its_sign_in_cannot_be_made() {
    let profile = test_profile();
    let storage = MockStorage::new().with_profile(profile.clone());
    let svc = TestServices::new(storage);
    let context = verified_reset(&svc, &profile, common::own_page("reset/new")).await;
    let started = client::start(NEW_PASSWORD);
    let executed = svc
        .auth
        .execute_password_reset(Request::new(ExecutePasswordResetRequest {
            operation_id: context.operation_id.clone(),
            registration_request: started.request.clone(),
        }))
        .await
        .expect("the OPAQUE start of the replacement password")
        .into_inner();
    // The store fails reading the profile from here on: the commit reads
    // none, the sign-in after it does.
    svc.mock_storage.fail_profile_reads();

    let done = svc
        .auth
        .complete_password_reset(Request::new(CompletePasswordResetRequest {
            operation_id: context.operation_id,
            registration_record: client::finish(
                started,
                NEW_PASSWORD,
                &executed.registration_response,
            ),
            proof: None,
        }))
        .await
        .expect("the committed reset is answered as done")
        .into_inner();
    assert!(done.session_id.is_none(), "no session was made");
    assert!(svc.mock_storage.sessions_of(profile.id) == 0);
}

/// A password-only account keeps its email reset path: it is signed in with
/// the new password.
#[tokio::test]
async fn reset_of_password_only_account_signs_in() {
    let profile = test_profile();
    let svc = TestServices::new(MockStorage::new().with_profile(profile.clone()));

    let done = complete(&svc, &profile).await;

    let token = common::opaque_client::bearer(&done);
    let done = done.into_inner();
    let claims = svc.jwt.validate_access_token(&token).unwrap();
    assert_eq!(
        claims.sid,
        common::opaque_client::session_text(done.session_id.as_ref())
    );
    assert!(done.expires_in.is_some_and(|secs| secs > 0));
}
