// SPDX-License-Identifier: AGPL-3.0-only
//! A TOTP code is accepted once: RFC 6238 §5.2 requires the verifier to
//! refuse a second use of a code after it was accepted, anywhere within its
//! validity window and on any path that takes it.

use crate::common;

use common::mock_storage::MockStorage;
use common::{TestServices, issue_token_with_session, test_profile};
use sid_core::models::session::Session;
use sid_core::models::{AuditEntry, Credential, CredentialData, CredentialType, Profile};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use tonic::Request;

fn authed<T>(body: T, bearer: &str) -> Request<T> {
    let mut req = Request::new(body);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    req
}

/// A profile with a stored TOTP seed and a session signed in two hours ago.
async fn enrolled(svc: &TestServices, profile: &Profile, seed: &[u8]) -> (String, Session) {
    let mut session = Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.authenticated_at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(2);
    let (bearer, session) =
        issue_token_with_session(&svc.jwt, profile, &["openid".to_string()], session);
    svc.storage
        .create_session(
            &session,
            AuditEntry::user(profile.id.to_string(), "test", session.id.to_string()).into(),
        )
        .await
        .unwrap();
    let credential = Credential::new(
        profile.id,
        CredentialType::Totp,
        CredentialData::new(common::sealed_totp_seed(profile.id, seed).await),
        None,
    );
    svc.storage
        .create_credential(&credential, AuditEntry::system("test", "totp").into())
        .await
        .unwrap();
    (bearer, session)
}

async fn verify(svc: &TestServices, bearer: &str, code: &str) -> Result<(), tonic::Status> {
    svc.auth
        .verify_totp(authed(
            VerifyTotpRequest {
                code: code.to_string(),
            },
            bearer,
        ))
        .await
        .map(|_| ())
}

/// The same code verifies once. The step-up it made is received again by
/// the same request with the token it stopped, judging the code no second
/// time; the code presented again with the elevated token is refused.
#[tokio::test]
async fn code_is_accepted_once() {
    let profile = test_profile();
    let svc = TestServices::new(MockStorage::new().with_profile(profile.clone()));
    let seed = sid_authn::generate_secret();
    let (bearer, _) = enrolled(&svc, &profile, &seed).await;
    let code = sid_authn::generate_current_totp(&seed);

    let first = svc
        .auth
        .verify_totp(authed(VerifyTotpRequest { code: code.clone() }, &bearer))
        .await
        .expect("first use");
    let elevated = common::opaque_client::bearer(&first);
    let again = svc
        .auth
        .verify_totp(authed(VerifyTotpRequest { code: code.clone() }, &bearer))
        .await
        .expect("the committed step-up, received again");
    assert_eq!(common::opaque_client::bearer(&again), elevated);

    let err = verify(&svc, &elevated, &code)
        .await
        .expect_err("a code was accepted twice");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

/// A verified code returns the elevated session's new token the way the
/// caller presented its token, in `authorization` metadata, never in the
/// body; the new token records the second factor.
#[tokio::test]
async fn verified_code_delivers_the_elevated_token_in_metadata() {
    let profile = test_profile();
    let svc = TestServices::new(MockStorage::new().with_profile(profile.clone()));
    let seed = sid_authn::generate_secret();
    let (bearer, session) = enrolled(&svc, &profile, &seed).await;

    let verified = svc
        .auth
        .verify_totp(authed(
            VerifyTotpRequest {
                code: sid_authn::generate_current_totp(&seed),
            },
            &bearer,
        ))
        .await
        .expect("verified");

    let elevated = common::opaque_client::bearer(&verified);
    assert_ne!(elevated, bearer);
    let claims = svc.jwt.validate_access_token(&elevated).unwrap();
    assert_eq!(claims.sid, session.id.to_string());
    assert!(claims.amr.iter().any(|m| m == "otp"), "{:?}", claims.amr);
    let body = verified.into_inner();
    assert!(body.verified);
    assert_eq!(body.session_id, Some(session.id.into()));
}

/// A code spent on one step-up does not also complete another: the session's
/// next step-up, made with the token the first one issued, refuses it. (The
/// same token again is the retry of the step-up it made and receives that
/// result, judging nothing.)
#[tokio::test]
async fn code_spent_on_mfa_does_not_step_up() {
    let profile = test_profile();
    let svc = TestServices::new(MockStorage::new().with_profile(profile.clone()));
    let seed = sid_authn::generate_secret();
    let (bearer, _) = enrolled(&svc, &profile, &seed).await;
    let code = sid_authn::generate_current_totp(&seed);

    let stepped = svc
        .auth
        .verify_totp(authed(VerifyTotpRequest { code: code.clone() }, &bearer))
        .await
        .expect("first use");
    let elevated = common::opaque_client::bearer(&stepped);
    let err = svc
        .auth
        .complete_step_up(authed(
            CompleteStepUpRequest {
                method: StepUpMethod::Totp as i32,
                challenge_id: None,
                proof: Some(complete_step_up_request::Proof::TotpCode(code)),
            },
            &elevated,
        ))
        .await
        .expect_err("a spent code completed a step-up");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

/// The code that confirmed enrollment cannot be used again to sign in.
#[tokio::test]
async fn enrollment_code_cannot_be_reused() {
    let profile = test_profile();
    let svc = TestServices::new(MockStorage::new().with_profile(profile.clone()));
    let session = Session::new(
        profile.id,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    let (bearer, session) =
        issue_token_with_session(&svc.jwt, &profile, &["openid".to_string()], session);
    svc.storage
        .create_session(
            &session,
            AuditEntry::user(profile.id.to_string(), "test", session.id.to_string()).into(),
        )
        .await
        .unwrap();

    let challenge = svc
        .auth
        .start_totp_enrollment(authed(StartTotpEnrollmentRequest {}, &bearer))
        .await
        .unwrap()
        .into_inner();
    let seed = challenge.shared_secret;
    let code = sid_authn::generate_current_totp(&seed);
    svc.auth
        .finish_totp_enrollment(authed(
            FinishTotpEnrollmentRequest { code: code.clone() },
            &bearer,
        ))
        .await
        .unwrap();

    assert!(verify(&svc, &bearer, &code).await.is_err());
}
