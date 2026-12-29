// SPDX-License-Identifier: AGPL-3.0-only
//! An own Corporate return at the issuer whose policy requires every account
//! to hold a passkey: the sign-in page learns the registration from the
//! pending sign-in's offer, runs it under that sign-in's cookie, and the
//! application gets a session only after it.

use super::*;
use common::guarded_auth::guarded;
use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
use sid_core::models::security_policy::{PasskeyPromptMode, SecurityPolicy};
use sid_core::models::{AuditEntry, Credential, CredentialData, CredentialType, ProfileId};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::{
    StepUpMethod, VerifyTotpRequest, WebAuthnRegistrationFinishRequest,
    WebAuthnRegistrationFinishResponse,
};
use tonic_types::StatusExt;

const WEBAUTHN: [i32; 1] = [StepUpMethod::Webauthn as i32];

fn authenticator() -> SoftAuthenticator {
    SoftAuthenticator::new("https://sid.example.com", "sid.example.com")
}

/// A browser at an installation whose policy requires a passkey.
async fn requiring_passkey() -> Browser {
    let mut policy = SecurityPolicy::ce_default();
    policy.passkey_prompt.mode = PasskeyPromptMode::Required;
    let user = signed_in_with(false, |storage| {
        TestServices::with_login_policy(
            storage,
            Arc::new(sid_authn::login_policy::FixedLoginPolicy::of(&policy)),
        )
    })
    .await;
    browser_of(user, Some(LOGIN_URL), common::test_client()).await
}

async fn passkeys(browser: &Browser) -> usize {
    browser
        .user
        .svc
        .storage
        .get_credentials_by_profile(browser.user.profile.id, Some(CredentialType::WebAuthn))
        .await
        .unwrap()
        .len()
}

/// The page starts the registration the pending sign-in `cookie` owes: the
/// options its browser creates the passkey for.
async fn start(browser: &Browser, cookie: &str, csrf: &str) -> Result<Vec<u8>, tonic::Status> {
    guarded(&browser.user.svc)
        .await
        .web_authn_registration_start(page_call(browser, Default::default(), cookie, Some(csrf)))
        .await
        .map(|started| started.into_inner().options)
}

async fn finish(
    browser: &Browser,
    cookie: &str,
    csrf: &str,
    credential: Vec<u8>,
) -> Result<tonic::Response<WebAuthnRegistrationFinishResponse>, tonic::Status> {
    guarded(&browser.user.svc)
        .await
        .web_authn_registration_finish(page_call(
            browser,
            WebAuthnRegistrationFinishRequest {
                credential,
                ..Default::default()
            },
            cookie,
            Some(csrf),
        ))
        .await
}

async fn enroll_totp(browser: &Browser, seed: &[u8]) {
    let profile: ProfileId = browser.user.profile.id;
    let totp = Credential::new(
        profile,
        CredentialType::Totp,
        CredentialData::new(common::sealed_totp_seed(profile, seed).await),
        None,
    );
    browser
        .user
        .svc
        .storage
        .create_credential(&totp, AuditEntry::system("test", "totp").into())
        .await
        .unwrap();
}

fn asks_registration(refused: &tonic::Status) -> bool {
    refused
        .get_details_precondition_failure()
        .is_some_and(|failure| {
            failure
                .violations
                .iter()
                .any(|v| v.r#type == "MFA_ENROLLMENT" && v.subject == "WEBAUTHN")
        })
}

/// The whole way of an account without a passkey: the offer names the
/// registration alone, the registered passkey raises no level, so the same
/// offer then asks its assertion, and only that gives the session. Bug
/// prevented: a full session on the returning issuer's password alone, or a
/// page with no step to show.
#[tokio::test]
async fn an_own_return_registers_then_asserts_the_required_passkey() {
    let browser = requiring_passkey().await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    let before = full_sessions(svc, profile).await;
    let (cookie, rd, _) = own_return(&browser, "entry-register", StepUpMethod::Webauthn).await;

    let offer = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("the registration is offered without any enrolled factor");
    assert!(offer.allowed_methods.is_empty());
    assert_eq!(offer.enrollable_factors, WEBAUTHN);

    let mut key = authenticator();
    let options = start(&browser, &cookie, &offer.browser_csrf)
        .await
        .expect("the owed registration starts");
    let owed = finish(
        &browser,
        &cookie,
        &offer.browser_csrf,
        key.register(&options),
    )
    .await
    .expect_err("the password alone does not meet the passkey's protection");
    assert_eq!(
        owed.get_details_error_info().map(|i| i.reason),
        Some("STEP_UP_REQUIRED".to_string())
    );
    assert_eq!(passkeys(&browser).await, 1);
    assert_eq!(full_sessions(svc, profile).await, before);

    let asserted = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("the same sign-in, now by its passkey");
    assert_eq!(asserted.allowed_methods, WEBAUTHN);
    assert!(asserted.enrollable_factors.is_empty());
    assert_eq!(asserted.browser_csrf, offer.browser_csrf);
    let completed = complete_with_passkey(&browser, &cookie, &offer.browser_csrf, &mut key)
        .await
        .expect("the passkey completes the pending sign-in");
    assert!(completed.metadata().get("set-cookie").is_some());
    assert_eq!(full_sessions(svc, profile).await, before + 1);
}

/// The account's own factor comes first. Its answer lost, the same code
/// gets the same next step again: it is judged once, and no wrong code is
/// reported for it. The registration then completes the sign-in with the
/// factor kept for it. Bug prevented: a page told that a used code is wrong,
/// or sent on to the application without the passkey.
#[tokio::test]
async fn a_lost_factor_answer_leads_to_the_same_registration() {
    let browser = requiring_passkey().await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    let seed = sid_authn::generate_secret();
    enroll_totp(&browser, &seed).await;
    let before = full_sessions(svc, profile).await;
    let (cookie, rd, _) = own_return(&browser, "entry-factor", StepUpMethod::Totp).await;
    let offer = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("the factor is offered");
    assert_eq!(offer.allowed_methods, [StepUpMethod::Totp as i32]);
    assert!(offer.enrollable_factors.is_empty(), "the factor is first");
    assert!(
        start(&browser, &cookie, &offer.browser_csrf).await.is_err(),
        "no registration stands in for the factor"
    );

    let code = sid_authn::generate_current_totp(&seed);
    // As the second-factor page sends it: the first call spends the code.
    for attempt in ["verified", "repeated"] {
        let verified = svc
            .auth
            .verify_totp(page_call(
                &browser,
                VerifyTotpRequest { code: code.clone() },
                &cookie,
                Some(&offer.browser_csrf),
            ))
            .await
            .expect(attempt)
            .into_inner();
        assert!(verified.verified && verified.session_id.is_none());
        assert_eq!(verified.enrollable_factors, WEBAUTHN, "{attempt}");
    }
    let owed = complete_with_totp(&browser, &cookie, &offer.browser_csrf, code)
        .await
        .expect_err("the registration is still owed");
    assert!(asks_registration(&owed), "{owed:?}");
    assert_eq!(full_sessions(svc, profile).await, before);

    let next = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("the registration is offered");
    assert!(next.allowed_methods.is_empty());
    assert_eq!(next.enrollable_factors, WEBAUTHN);
    assert_eq!(next.browser_csrf, offer.browser_csrf);

    let mut key = authenticator();
    let options = start(&browser, &cookie, &next.browser_csrf).await.unwrap();
    let completed = finish(
        &browser,
        &cookie,
        &next.browser_csrf,
        key.register(&options),
    )
    .await
    .expect("the kept factor and the passkey complete the sign-in");
    assert!(completed.metadata().get("set-cookie").is_some());
    let session = sid_ids_proto::required(completed.into_inner().session_id.as_ref()).unwrap();
    let session = svc.storage.get_session(session).await.unwrap().unwrap();
    assert_eq!(session.amr, ["pwd", "otp"], "the registration adds nothing");
    assert_eq!(passkeys(&browser).await, 1);
    assert_eq!(full_sessions(svc, profile).await, before + 1);
}

/// The account's association released while its registration is under way:
/// the finished ceremony binds no passkey and gives no session. Bug
/// prevented: a former holder leaving their key on the account.
#[tokio::test]
async fn a_released_assignment_registers_no_passkey() {
    let browser = requiring_passkey().await;
    let svc = &browser.user.svc;
    let profile = browser.user.profile.id;
    let before = full_sessions(svc, profile).await;
    let (cookie, rd, assignment) =
        own_return(&browser, "entry-released", StepUpMethod::Webauthn).await;
    let csrf = pending_offer(&browser, &cookie, &rd)
        .await
        .expect("offered")
        .browser_csrf;
    let options = start(&browser, &cookie, &csrf).await.unwrap();
    assert!(
        svc.storage
            .unbind_principal(
                assignment.principal,
                profile,
                AuditEntry::system("principal.release", "test").into()
            )
            .await
            .unwrap()
    );

    let refused = finish(&browser, &cookie, &csrf, authenticator().register(&options))
        .await
        .expect_err("the released association registers nothing");
    assert!(refused.metadata().get("set-cookie").is_none());
    assert_eq!(passkeys(&browser).await, 0);
    assert_eq!(full_sessions(svc, profile).await, before);
}
