// SPDX-License-Identifier: AGPL-3.0-only
//! A sign-in whose login requirements need a second factor the account has
//! enrolled: the first factor gets a pending context, which authorizes
//! nothing but its completion, and the second factor completes it into a
//! session with a new credential. Before, the first factor was refused and
//! the second could never be given.

use crate::common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::mock_storage::MockStorage;
use common::opaque_client::{bearer, register, start_login};
use common::{SIGN_IN_ORIGIN, TestServices};
use sid_authn::login_policy::{LoginPolicySource, LoginPolicyUnavailable, LoginRequirements};
use sid_core::models::security_policy::EnforcementMode;
use sid_core::models::session::AuthLevel;
use sid_core::models::{AuditEntry, Credential, CredentialData, CredentialType, ProfileId};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use tonic::{Code, Request, Response, Status};
use tonic_types::StatusExt;

const PRINCIPAL: &str = "second-factor@sid.example.com";
const PASSWORD: &[u8] = b"second-factor-password-2026";

/// The host policy, changed by the test; None stands for an unreadable store.
struct HostPolicy(Mutex<Option<LoginRequirements>>);

impl HostPolicy {
    fn set(&self, requirements: Option<LoginRequirements>) {
        *self.0.lock().unwrap() = requirements;
    }
}

#[async_trait]
impl LoginPolicySource for HostPolicy {
    async fn requirements(
        &self,
        _client_id: Option<&str>,
    ) -> Result<LoginRequirements, LoginPolicyUnavailable> {
        self.0
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| LoginPolicyUnavailable("policy store down".to_string()))
    }
}

/// Requirements of a basic level with `amr`, hard enforcement.
fn requiring(amr: &[&str]) -> LoginRequirements {
    LoginRequirements {
        min_acr: AuthLevel::Basic,
        required_amr: amr
            .iter()
            .map(|m| (*m).to_string())
            .collect::<BTreeSet<_>>(),
        max_authentication_age: None,
        enforcement: EnforcementMode::Hard,
        new_device: sid_authn::anomaly::RuleReaction::StepUp,
        fence: None,
        mfa: sid_core::models::security_policy::MfaEnforcement::Optional,
        passkey_satisfies_mfa: true,
        account_protection: AuthLevel::Basic,
        passkey_enrollment: false,
    }
}

/// Services under a policy requiring `otp`, with one registered account;
/// with `totp`, the account has an enrolled authenticator of that seed.
async fn services(totp: Option<&[u8]>) -> (TestServices, Arc<HostPolicy>, ProfileId) {
    let policy = Arc::new(HostPolicy(Mutex::new(Some(requiring(&[])))));
    let svc = TestServices::with_login_policy(MockStorage::new(), policy.clone());
    register(&svc, &svc, PRINCIPAL, PASSWORD).await;
    let profile = svc
        .storage
        .get_profile_by_email(PRINCIPAL)
        .await
        .unwrap()
        .unwrap()
        .id;
    if let Some(seed) = totp {
        let credential = Credential::new(
            profile,
            CredentialType::Totp,
            CredentialData::new(common::sealed_totp_seed(profile, seed).await),
            None,
        );
        svc.storage
            .create_credential(&credential, AuditEntry::system("test", "totp").into())
            .await
            .unwrap();
    }
    policy.set(Some(requiring(&["otp"])));
    (svc, policy, profile)
}

/// A native password sign-in.
async fn native_sign_in(svc: &TestServices) -> Result<Response<OpaqueLoginFinishResponse>, Status> {
    let finish = start_login(svc, PRINCIPAL, PASSWORD).await;
    svc.auth.opaque_login_finish(Request::new(finish)).await
}

/// VerifyTotp with `code`, presenting `token`.
async fn verify_with_token(
    svc: &TestServices,
    token: &str,
    code: String,
) -> Result<Response<MfaVerifyResponse>, Status> {
    let mut request = Request::new(VerifyTotpRequest { code });
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    svc.auth.verify_totp(request).await
}

fn reason(status: &Status) -> Option<String> {
    status.get_details_error_info().map(|info| info.reason)
}

/// A password sign-in under an `otp` requirement, with TOTP enrolled, awaits
/// TOTP; the code completes it into a session of [pwd, otp] at Standard,
/// with a new token, and the pending context is gone.
#[tokio::test]
async fn a_password_sign_in_owing_otp_is_completed_by_totp() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(Some(&seed)).await;

    let first = native_sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    let body = first.into_inner();
    assert_eq!(body.second_factors, [StepUpMethod::Totp as i32]);
    assert_eq!(
        body.browser_csrf, None,
        "a native client gets no CSRF token"
    );
    let pending_id = sid_ids_proto::required(body.session_id.as_ref()).unwrap();
    let pending = svc.storage.get_session(pending_id).await.unwrap().unwrap();
    assert!(pending.awaits_second_factor());

    let completed = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .expect("TOTP completes the sign-in");
    let token = bearer(&completed);
    assert_ne!(token, pending_token);
    let claims = svc.jwt.validate_access_token(&token).unwrap();
    assert!(claims.amr.iter().any(|m| m == "pwd"), "{:?}", claims.amr);
    assert!(claims.amr.iter().any(|m| m == "otp"), "{:?}", claims.amr);
    let body = completed.into_inner();
    let session_id = sid_ids_proto::required(body.session_id.as_ref()).unwrap();
    assert_ne!(session_id, pending_id);
    let session = svc.storage.get_session(session_id).await.unwrap().unwrap();
    assert!(!session.is_provisional);
    assert_eq!(session.assurance_level, AuthLevel::Standard);
    assert_eq!(session.authenticated_at, pending.authenticated_at);
    assert!(svc.storage.get_session(pending_id).await.unwrap().is_none());
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);
}

/// Regression: a session's step-up by VerifyTotp commits its new token and
/// stops the one it came with; when its response is lost, the retry with the
/// stopped token was refused before the committed step-up could be read, so
/// the client lost its only usable token. The retry now receives the same
/// new token, judging no code again.
#[tokio::test]
async fn a_lost_totp_step_up_response_is_delivered_again() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, _profile) = services(Some(&seed)).await;
    let pending = bearer(&native_sign_in(&svc).await.expect("pending context"));
    let session = bearer(
        &verify_with_token(&svc, &pending, sid_authn::generate_current_totp(&seed))
            .await
            .expect("TOTP completes the sign-in"),
    );

    let code = sid_authn::generate_next_totp(&seed);
    let lost = verify_with_token(&svc, &session, code.clone())
        .await
        .expect("the step-up commits");
    let again = verify_with_token(&svc, &session, code)
        .await
        .expect("the committed step-up, delivered again");
    assert_ne!(bearer(&lost), session);
    assert_eq!(bearer(&again), bearer(&lost));
}

/// A pending context is never renewable: the first factor's proved key gets
/// it no generation. The TOTP completion proving the key over the pending
/// context it presents gets the completed session's first generation; a
/// proof over anything else fails the completion and leaves the context.
#[tokio::test]
async fn a_completion_proving_its_key_gets_a_refresh_generation() {
    use common::native_client::{Binds, generation, proof, rpc_uri};
    let seed = sid_authn::generate_secret();
    let (svc, _policy, _profile) = services(Some(&seed)).await;

    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let login_proof = proof(
        &rpc_uri("OpaqueLoginFinish"),
        Binds::Ceremony(&finish.login_id.as_ref().unwrap().value),
    );
    let first = svc
        .auth
        .opaque_login_finish(common::native_client::with_proof(finish, &login_proof))
        .await
        .expect("pending context");
    assert!(
        generation(&first).is_none(),
        "a pending context renews nothing"
    );
    let pending_token = bearer(&first);

    let verify = |reference: &[u8]| {
        let mut request = common::native_client::with_proof(
            VerifyTotpRequest {
                code: sid_authn::generate_current_totp(&seed),
            },
            &proof(&rpc_uri("VerifyTotp"), Binds::Ceremony(reference)),
        );
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {pending_token}").parse().unwrap(),
        );
        request
    };
    let refused = svc
        .auth
        .verify_totp(verify(b"another context"))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::InvalidArgument);

    let completed = svc
        .auth
        .verify_totp(verify(pending_token.as_bytes()))
        .await
        .expect("completed");
    let set = generation(&completed).expect("the session's generation");
    assert_eq!(set.refresh_credentials.len(), 2);
}

/// `message` arriving over a connection from `ip`.
fn from_ip<T>(ip: std::net::IpAddr, message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .extensions_mut()
        .insert(tonic::transport::server::TcpConnectInfo {
            local_addr: None,
            remote_addr: Some(std::net::SocketAddr::new(ip, 40000)),
        });
    request
}

/// A password sign-in from `ip` on the device `user_agent` names.
async fn sign_in_from(
    svc: &TestServices,
    ip: &str,
    user_agent: &str,
) -> Result<Response<OpaqueLoginFinishResponse>, Status> {
    let finish = start_login(svc, PRINCIPAL, PASSWORD).await;
    let mut request = from_ip(ip.parse().unwrap(), finish);
    request
        .metadata_mut()
        .insert("user-agent", user_agent.parse().unwrap());
    svc.auth.opaque_login_finish(request).await
}

/// A new device from a new address, under a reaction asking a step-up, is
/// answered by the factor the account has enrolled: the first factor gets the
/// same pending context a requirement would give it. Before, it was refused
/// and the factor could never be given.
#[tokio::test]
async fn a_new_device_is_answered_by_the_enrolled_factor() {
    let seed = sid_authn::generate_secret();
    let (svc, policy, _) = services(Some(&seed)).await;
    policy.set(Some(requiring(&[])));
    sign_in_from(&svc, "198.51.100.23", "known-device")
        .await
        .expect("the first device signs in");

    let first = sign_in_from(&svc, "203.0.113.45", "another-device")
        .await
        .expect("pending context");
    let pending_token = bearer(&first);
    let body = first.into_inner();
    assert_eq!(body.second_factors, [StepUpMethod::Totp as i32]);
    let pending_id = sid_ids_proto::required(body.session_id.as_ref()).unwrap();
    let pending = svc.storage.get_session(pending_id).await.unwrap().unwrap();
    assert!(pending.awaits_second_factor());

    let completed = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .expect("TOTP answers the rule");
    let body = completed.into_inner();
    let session_id = sid_ids_proto::required(body.session_id.as_ref()).unwrap();
    let session = svc.storage.get_session(session_id).await.unwrap().unwrap();
    assert!(!session.is_provisional);
    assert_eq!(session.assurance_level, AuthLevel::Standard);
}

/// `message` carrying `token`.
fn with_token<T>(token: &str, message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    request
}

/// With no factor ever enrolled there is nothing to challenge: the sign-in
/// gets no empty list of factors, it may enroll its first.
#[tokio::test]
async fn a_new_device_without_a_factor_enrolls_its_first() {
    let (svc, policy, _) = services(None).await;
    policy.set(Some(requiring(&[])));
    sign_in_from(&svc, "198.51.100.23", "known-device")
        .await
        .expect("the first device signs in");

    let body = sign_in_from(&svc, "203.0.113.45", "another-device")
        .await
        .expect("pending context")
        .into_inner();
    assert!(body.second_factors.is_empty());
    assert_eq!(body.enrollable_factors, [StepUpMethod::Totp as i32]);
}

/// A password-only account owing a factor enrolls its first from the pending
/// context, which elevates nothing by itself: the new factor then completes
/// the sign-in at Standard. The context reaches nothing else meanwhile.
#[tokio::test]
async fn a_sign_in_enrolls_its_first_factor_and_completes_with_it() {
    let (svc, _policy, profile) = services(None).await;
    let first = native_sign_in(&svc).await.expect("pending context");
    let token = bearer(&first);
    let pending_id = sid_ids_proto::required(first.into_inner().session_id.as_ref()).unwrap();
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);

    let challenge = svc
        .auth
        .start_totp_enrollment(with_token(&token, StartTotpEnrollmentRequest {}))
        .await
        .expect("the first enrollment starts")
        .into_inner();
    let seed = challenge.shared_secret;
    let finished = svc
        .auth
        .finish_totp_enrollment(with_token(
            &token,
            FinishTotpEnrollmentRequest {
                code: sid_authn::generate_current_totp(&seed),
            },
        ))
        .await
        .expect("the first enrollment commits")
        .into_inner();
    assert!(!finished.recovery_codes.is_empty());
    let pending = svc.storage.get_session(pending_id).await.unwrap().unwrap();
    assert!(pending.awaits_second_factor(), "enrolling elevates nothing");

    let completed = verify_with_token(&svc, &token, sid_authn::generate_next_totp(&seed))
        .await
        .expect("the new factor completes the sign-in")
        .into_inner();
    let session_id = sid_ids_proto::required(completed.session_id.as_ref()).unwrap();
    let session = svc.storage.get_session(session_id).await.unwrap().unwrap();
    assert!(!session.is_provisional);
    assert_eq!(session.assurance_level, AuthLevel::Standard);
    assert!(session.amr.iter().any(|m| m == "otp"), "{:?}", session.amr);
}

/// A pending context binds nothing to an account with established
/// protection: a factor it cannot give is not replaced by enrolling another.
#[tokio::test]
async fn a_protected_account_enrolls_nothing_from_a_pending_context() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, _) = services(Some(&seed)).await;
    let first = native_sign_in(&svc).await.expect("pending context");
    let token = bearer(&first);
    assert!(first.into_inner().enrollable_factors.is_empty());

    let refused = svc
        .auth
        .start_totp_enrollment(with_token(&token, StartTotpEnrollmentRequest {}))
        .await
        .expect_err("established protection stays");
    assert_eq!(reason(&refused).as_deref(), Some("MFA_REQUIRED"));
}

/// A sign-in begun with a password replaced since binds nothing, at the start
/// or at the finish of the ceremony: its proof no longer holds, and a seed of
/// its choosing would lock the owner out.
#[tokio::test]
async fn a_replaced_password_enrolls_nothing_from_its_older_sign_in() {
    let (svc, _policy, profile) = services(None).await;
    let replace_password = || async {
        let mut password = svc
            .storage
            .get_credentials_by_profile(profile, Some(CredentialType::Opaque))
            .await
            .unwrap()
            .remove(0);
        password.data = CredentialData::new(b"the password file of a later change".to_vec());
        svc.mock_storage.set_credential(&password);
    };

    let first = native_sign_in(&svc).await.expect("pending context");
    let token = bearer(&first);
    let challenge = svc
        .auth
        .start_totp_enrollment(with_token(&token, StartTotpEnrollmentRequest {}))
        .await
        .expect("the proof holds at the start")
        .into_inner();
    let seed = challenge.shared_secret;
    replace_password().await;

    let refused = svc
        .auth
        .finish_totp_enrollment(with_token(
            &token,
            FinishTotpEnrollmentRequest {
                code: sid_authn::generate_current_totp(&seed),
            },
        ))
        .await
        .expect_err("the proof no longer holds at the finish");
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    svc.auth
        .start_totp_enrollment(with_token(&token, StartTotpEnrollmentRequest {}))
        .await
        .expect_err("nor at a new start");
    assert!(
        svc.storage
            .get_credentials_by_profile(profile, Some(CredentialType::Totp))
            .await
            .unwrap()
            .is_empty(),
        "nothing was bound"
    );
}

/// A passkey protects the account though this password sign-in cannot use
/// it: no enrollment is offered and the sign-in is refused for recovery.
#[tokio::test]
async fn a_lost_factor_is_no_first_enrollment() {
    let (svc, _policy, profile) = services(None).await;
    let passkey = Credential::new(
        profile,
        CredentialType::WebAuthn,
        CredentialData::new(b"a registered passkey".to_vec()),
        None,
    );
    svc.storage
        .create_credential(&passkey, AuditEntry::system("test", "passkey").into())
        .await
        .unwrap();

    let refused = native_sign_in(&svc).await.unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("STEP_UP_REQUIRED"));
    assert_eq!(svc.mock_storage.sessions_of(profile), 0);
}

/// A recovery code set of `codes` for `profile`.
async fn recovery_codes(svc: &TestServices, profile: ProfileId, codes: &[&str]) {
    let hashes: Vec<String> = codes
        .iter()
        .map(|code| sid_authn::hash_code(&sid_authn::normalize_code(code)))
        .collect();
    let set = Credential::new(
        profile,
        CredentialType::Recovery,
        CredentialData::new(serde_json::to_vec(&hashes).unwrap()),
        None,
    );
    svc.storage
        .create_credential(&set, AuditEntry::system("test", "recovery").into())
        .await
        .unwrap();
}

/// The recovery codes `profile` has left.
async fn codes_left(svc: &TestServices, profile: ProfileId) -> usize {
    let set = svc
        .storage
        .get_credentials_by_profile(profile, Some(CredentialType::Recovery))
        .await
        .unwrap()
        .remove(0);
    serde_json::from_slice::<Vec<String>>(set.data.expose())
        .unwrap()
        .len()
}

/// VerifyRecoveryCode with `code`, presenting `token`.
async fn recover_with_token(
    svc: &TestServices,
    token: &str,
    code: &str,
) -> Result<Response<MfaVerifyResponse>, Status> {
    svc.auth
        .verify_recovery_code(with_token(
            token,
            VerifyRecoveryCodeRequest {
                code: code.to_string(),
            },
        ))
        .await
}

/// Regression: an account whose TOTP authenticator is enrolled but lost
/// completes its password sign-in with a recovery code, recorded as `mca`,
/// the code spent once; a retry of the completion, whose response was lost,
/// receives the same session and token, spends nothing more and signs in no
/// second session, whatever code it presents. Before, a recovery code was
/// accepted only on an already completed session, so the pending sign-in
/// could not be completed at all.
#[tokio::test]
async fn a_pending_sign_in_is_completed_by_a_recovery_code() {
    let seed = sid_authn::generate_secret();
    let (svc, policy, profile) = services(Some(&seed)).await;
    // The account's enabled TOTP is what the sign-in owes.
    policy.set(Some(requiring(&[])));
    recovery_codes(&svc, profile, &["AAAA-BBBB", "CCCC-DDDD"]).await;

    let first = native_sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    assert_eq!(
        first.into_inner().second_factors,
        [StepUpMethod::Totp as i32, StepUpMethod::RecoveryCode as i32]
    );

    let wrong = recover_with_token(&svc, &pending_token, "EEEE-FFFF")
        .await
        .unwrap_err();
    assert_eq!(wrong.code(), Code::Unauthenticated, "{wrong:?}");

    let completed = recover_with_token(&svc, &pending_token, "AAAA-BBBB")
        .await
        .expect("the recovery code completes the sign-in");
    let token = bearer(&completed);
    let claims = svc.jwt.validate_access_token(&token).unwrap();
    assert!(claims.amr.iter().any(|m| m == "pwd"), "{:?}", claims.amr);
    assert!(claims.amr.iter().any(|m| m == "mca"), "{:?}", claims.amr);
    assert!(!claims.amr.iter().any(|m| m == "otp"), "{:?}", claims.amr);
    let body = completed.into_inner();
    assert_eq!(body.remaining_codes, Some(1));
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);

    for code in ["AAAA-BBBB", "CCCC-DDDD"] {
        let again = recover_with_token(&svc, &pending_token, code)
            .await
            .expect("the committed sign-in, delivered again");
        assert_eq!(bearer(&again), token, "the same credential");
        let again = again.into_inner();
        assert_eq!(again.session_id, body.session_id);
        assert_eq!(again.remaining_codes, Some(1));
    }
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);
    assert_eq!(codes_left(&svc, profile).await, 1, "a retry spends no code");
}

/// The last recovery code completes the sign-in of an account whose TOTP is
/// lost; the response is lost. The same pending context receives the
/// committed session without another code, which it no longer has: one
/// session, one code spent. Once that session is revoked the context
/// receives nothing, and nothing new is created.
#[tokio::test]
async fn the_last_recovery_code_survives_a_lost_response() {
    let seed = sid_authn::generate_secret();
    let (svc, policy, profile) = services(Some(&seed)).await;
    policy.set(Some(requiring(&[])));
    recovery_codes(&svc, profile, &["AAAA-BBBB"]).await;
    let pending_token = bearer(&native_sign_in(&svc).await.expect("pending context"));

    let lost = recover_with_token(&svc, &pending_token, "AAAA-BBBB")
        .await
        .expect("committed");
    let token = bearer(&lost);
    let session_id: sid_core::models::SessionId =
        sid_ids_proto::required(lost.into_inner().session_id.as_ref()).unwrap();
    assert_eq!(codes_left(&svc, profile).await, 0);

    let again = recover_with_token(&svc, &pending_token, "AAAA-BBBB")
        .await
        .expect("the lost sign-in, delivered again");
    assert_eq!(bearer(&again), token);
    let body = again.into_inner();
    assert_eq!(
        sid_ids_proto::required(body.session_id.as_ref()).unwrap(),
        session_id
    );
    assert_eq!(body.remaining_codes, Some(0));
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);

    // A revoked session is not resurrected by its saved delivery.
    svc.storage
        .delete_session(
            session_id,
            &sid_core::models::SessionEnd::new(
                sid_core::models::RevocationReason::UserRequested,
                profile.to_string(),
            ),
            AuditEntry::system("test", "revoke").into(),
        )
        .await
        .unwrap();
    let refused = recover_with_token(&svc, &pending_token, "AAAA-BBBB")
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    assert_eq!(svc.mock_storage.sessions_of(profile), 0);
    assert_eq!(codes_left(&svc, profile).await, 0);
}

/// Two completions of one pending context race with different recovery
/// codes: one commits, the other receives that same sign-in, and only one
/// code is spent.
#[tokio::test]
async fn concurrent_completions_sign_in_once_and_spend_one_code() {
    let seed = sid_authn::generate_secret();
    let (svc, policy, profile) = services(Some(&seed)).await;
    policy.set(Some(requiring(&[])));
    recovery_codes(&svc, profile, &["AAAA-BBBB", "CCCC-DDDD"]).await;
    let pending_token = bearer(&native_sign_in(&svc).await.expect("pending context"));

    let (a, b) = tokio::join!(
        recover_with_token(&svc, &pending_token, "AAAA-BBBB"),
        recover_with_token(&svc, &pending_token, "CCCC-DDDD"),
    );
    let (a, b) = (a.expect("signed in"), b.expect("signed in"));
    assert_eq!(bearer(&a), bearer(&b), "one sign-in for both");
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);
    assert_eq!(codes_left(&svc, profile).await, 1, "one code spent");
}

/// The sign-in page's completion by a recovery code: its response is lost,
/// and the page retries with the same pending cookie and CSRF token: the same
/// session cookie, nothing more. Another CSRF token receives nothing. When
/// the cookie was installed before the body was lost, the page presents the
/// new session's cookie and is answered with that session, again with no
/// effect.
#[tokio::test]
async fn the_sign_in_page_recovers_a_lost_completion() {
    let seed = sid_authn::generate_secret();
    let (svc, policy, profile) = services(Some(&seed)).await;
    policy.set(Some(requiring(&[])));
    recovery_codes(&svc, profile, &["AAAA-BBBB"]).await;
    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let first = common::opaque_client::finish_with_origins(&svc, finish, &[SIGN_IN_ORIGIN])
        .await
        .expect("pending context");
    let pending_cookie = cookie_of(&first);
    let csrf = first.into_inner().browser_csrf.expect("the CSRF token");
    let recover = |cookie: &str, csrf: &str| {
        let mut request = Request::new(VerifyRecoveryCodeRequest {
            code: "AAAA-BBBB".to_string(),
        });
        let metadata = request.metadata_mut();
        metadata.insert("origin", SIGN_IN_ORIGIN.parse().unwrap());
        metadata.insert("cookie", cookie.parse().unwrap());
        metadata.insert("x-csrf-token", csrf.parse().unwrap());
        svc.auth.verify_recovery_code(request)
    };

    let lost = recover(&pending_cookie, &csrf).await.expect("committed");
    let session_cookie = cookie_of(&lost);
    let session_id = lost.into_inner().session_id;
    let again = recover(&pending_cookie, &csrf)
        .await
        .expect("the lost sign-in, delivered again");
    assert_eq!(cookie_of(&again), session_cookie, "the same session cookie");
    assert_eq!(again.into_inner().session_id, session_id);

    let foreign = recover(&pending_cookie, "not-the-token").await.unwrap_err();
    assert_eq!(foreign.code(), Code::Unauthenticated, "{foreign:?}");

    // The new session has its own CSRF token: the pending context's proves
    // only this operation.
    let secret = svc
        .auth
        .browser_cookie()
        .secret([session_cookie.as_str()])
        .unwrap();
    let session = svc
        .storage
        .get_session_by_browser_secret(&svc.auth.browser_cookie().session_hash(&secret))
        .await
        .unwrap()
        .expect("the installed cookie names the session");
    assert_ne!(
        sid_authn::browser_session::BrowserCsrf::encode(session.browser_csrf.as_ref().unwrap()),
        csrf,
        "the new session's token is its own"
    );
    // The cookie arrived, the body did not: the page asks with the session
    // cookie it now holds and the only CSRF token it has, the operation's.
    // Its completion installed this very cookie, so it gets that result
    // again, with no cookie set and no effect.
    let installed = recover(&session_cookie, &csrf)
        .await
        .expect("answered with the installed session");
    assert!(installed.metadata().get("set-cookie").is_none());
    assert_eq!(installed.into_inner().session_id, session_id);
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);
    assert_eq!(codes_left(&svc, profile).await, 0);

    // Another tab's session, signed in afterwards, is no result of this
    // operation, whatever token comes with it.
    let other = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let other = common::opaque_client::finish_with_origins(&svc, other, &[SIGN_IN_ORIGIN])
        .await
        .expect("another pending sign-in");
    let other_cookie = cookie_of(&other);
    let other_csrf = other.into_inner().browser_csrf.expect("its CSRF token");
    let other_session = verify_totp_by_cookie(&svc, &seed, &other_cookie, &other_csrf).await;
    let foreign = recover(&other_session, &csrf).await.unwrap_err();
    assert_eq!(foreign.code(), Code::Unauthenticated, "{foreign:?}");

    // The operation's token authorizes no ordinary action of the session it
    // installed: a step-up with it is refused (only the operation's result
    // may be asked for).
    let step_up = {
        let mut request = Request::new(sid_proto::sid::v1::RequestStepUpRequest {
            method: StepUpMethod::Unspecified as i32,
        });
        let metadata = request.metadata_mut();
        metadata.insert("origin", SIGN_IN_ORIGIN.parse().unwrap());
        metadata.insert("cookie", session_cookie.parse().unwrap());
        metadata.insert("x-csrf-token", csrf.parse().unwrap());
        svc.auth.request_step_up(request).await
    };
    let refused = step_up.unwrap_err();
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
}

/// The sign-in page completes the pending context `cookie` names with its
/// CSRF token `csrf` and the current TOTP of `seed`: the session cookie it
/// installs.
async fn verify_totp_by_cookie(
    svc: &TestServices,
    seed: &[u8],
    cookie: &str,
    csrf: &str,
) -> String {
    let mut request = Request::new(VerifyTotpRequest {
        code: sid_authn::generate_next_totp(seed),
    });
    let metadata = request.metadata_mut();
    metadata.insert("origin", SIGN_IN_ORIGIN.parse().unwrap());
    metadata.insert("cookie", cookie.parse().unwrap());
    metadata.insert("x-csrf-token", csrf.parse().unwrap());
    let completed = svc
        .auth
        .verify_totp(request)
        .await
        .expect("the other tab signs in");
    cookie_of(&completed)
}

/// A native client that proved its application key at completion receives
/// the session's first generation; after a lost response the same context,
/// proving the same key again, receives that same generation. A proof by
/// another key receives nothing.
#[tokio::test]
async fn a_native_completion_redelivers_its_first_generation() {
    use common::native_client::{Binds, generation, proof, proof_with, rpc_uri, with_proof};
    let seed = sid_authn::generate_secret();
    let (svc, policy, profile) = services(Some(&seed)).await;
    policy.set(Some(requiring(&[])));
    recovery_codes(&svc, profile, &["AAAA-BBBB"]).await;
    let pending_token = bearer(&native_sign_in(&svc).await.expect("pending context"));
    let recover = |proof: String| {
        let mut request = with_proof(
            VerifyRecoveryCodeRequest {
                code: "AAAA-BBBB".to_string(),
            },
            &proof,
        );
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {pending_token}").parse().unwrap(),
        );
        svc.auth.verify_recovery_code(request)
    };
    let fresh = || {
        proof(
            &rpc_uri("VerifyRecoveryCode"),
            Binds::Ceremony(pending_token.as_bytes()),
        )
    };

    let lost = recover(fresh()).await.expect("committed");
    let token = bearer(&lost);
    let first = generation(&lost).expect("the first generation");
    let again = recover(fresh()).await.expect("delivered again");
    assert_eq!(bearer(&again), token);
    assert_eq!(generation(&again).expect("the same generation"), first);

    let other_key = proof_with(
        &common::native_client::other_key(),
        &rpc_uri("VerifyRecoveryCode"),
        Binds::Ceremony(pending_token.as_bytes()),
    );
    let refused = recover(other_key).await.unwrap_err();
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);
}

/// Regression: a native completion committed, but the end of its pending
/// context never reached another replica (its revocation was not recorded).
/// The retry there still verifies as a pending context whose session is gone;
/// it is answered from the completion with the same token and generation, as
/// it would be once the revocation arrived. Before, it was refused as an
/// ended sign-in and the committed session was unreachable.
#[tokio::test]
async fn a_native_completion_is_recovered_before_its_revocation_arrives() {
    use common::native_client::{Binds, generation, proof, rpc_uri, with_proof};
    let seed = sid_authn::generate_secret();
    let (svc, policy, profile) = services(Some(&seed)).await;
    policy.set(Some(requiring(&[])));
    recovery_codes(&svc, profile, &["AAAA-BBBB"]).await;
    let pending_token = bearer(&native_sign_in(&svc).await.expect("pending context"));
    let recover = || {
        let mut request = with_proof(
            VerifyRecoveryCodeRequest {
                code: "AAAA-BBBB".to_string(),
            },
            &proof(
                &rpc_uri("VerifyRecoveryCode"),
                Binds::Ceremony(pending_token.as_bytes()),
            ),
        );
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {pending_token}").parse().unwrap(),
        );
        request
    };

    svc.mock_storage.fail_admissions("revoked-session");
    let _lost = svc.auth.verify_recovery_code(recover()).await;
    svc.mock_storage.record_admissions();
    assert_eq!(svc.mock_storage.sessions_of(profile), 1, "it committed");

    let replica = svc
        .restarted_under(
            std::sync::Arc::new(sid_plugin::cache::InMemoryCacheBackend::new()),
            policy.clone(),
        )
        .await;
    let again = replica
        .auth
        .verify_recovery_code(recover())
        .await
        .expect("the committed sign-in, delivered again");
    assert!(generation(&again).is_some(), "with its first generation");
    let repeat = replica
        .auth
        .verify_recovery_code(recover())
        .await
        .expect("delivered again");
    assert_eq!(bearer(&repeat), bearer(&again));
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);
}

/// Regression: a native completion's token that a step-up has since
/// replaced and stopped is not delivered again: a delayed retry of the
/// completion is refused rather than answered with the revoked token, which
/// would overwrite the client's current one.
#[tokio::test]
async fn a_completion_whose_token_a_step_up_replaced_is_not_delivered_again() {
    use common::native_client::{Binds, proof, rpc_uri, with_proof};
    let seed = sid_authn::generate_secret();
    let (svc, policy, profile) = services(Some(&seed)).await;
    policy.set(Some(requiring(&[])));
    recovery_codes(&svc, profile, &["AAAA-BBBB", "CCCC-DDDD"]).await;
    let pending_token = bearer(&native_sign_in(&svc).await.expect("pending context"));
    let complete = || {
        let mut request = with_proof(
            VerifyRecoveryCodeRequest {
                code: "AAAA-BBBB".to_string(),
            },
            &proof(
                &rpc_uri("VerifyRecoveryCode"),
                Binds::Ceremony(pending_token.as_bytes()),
            ),
        );
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {pending_token}").parse().unwrap(),
        );
        request
    };
    let first = bearer(&svc.auth.verify_recovery_code(complete()).await.unwrap());

    let mut step_up = Request::new(CompleteStepUpRequest {
        method: StepUpMethod::RecoveryCode as i32,
        challenge_id: None,
        proof: Some(complete_step_up_request::Proof::RecoveryCode(
            "CCCC-DDDD".to_string(),
        )),
    });
    step_up
        .metadata_mut()
        .insert("authorization", format!("Bearer {first}").parse().unwrap());
    let rotated = bearer(
        &svc.auth
            .complete_step_up(step_up)
            .await
            .expect("a step-up of the completed session"),
    );
    assert_ne!(rotated, first);

    let late = svc.auth.verify_recovery_code(complete()).await;
    assert!(
        late.as_ref().map_or(true, |r| bearer(r) != first),
        "the replaced token was delivered again"
    );
    let refused = late.expect_err("the completion's token was replaced");
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
}

/// A policy that names the method it requires (`otp`) is not met by a
/// recovery code: none is offered, and one presented is refused before it
/// is spent.
#[tokio::test]
async fn a_recovery_code_meets_no_policy_naming_another_method() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(Some(&seed)).await;
    recovery_codes(&svc, profile, &["AAAA-BBBB"]).await;

    let first = native_sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    assert_eq!(
        first.into_inner().second_factors,
        [StepUpMethod::Totp as i32]
    );
    let refused = recover_with_token(&svc, &pending_token, "AAAA-BBBB")
        .await
        .unwrap_err();
    assert_eq!(
        reason(&refused).as_deref(),
        Some("STEP_UP_REQUIRED"),
        "{refused:?}"
    );
    assert_eq!(codes_left(&svc, profile).await, 1, "the refused code stays");
    assert_eq!(
        svc.mock_storage.sessions_of(profile),
        1,
        "only the pending context"
    );
}

/// A sign-in counts as successful evidence for later ones (the address's
/// reputation) only once its second factor completed it, never while it
/// waits. Before, a sign-in completed this way recorded none.
#[tokio::test]
async fn the_completed_sign_in_is_recorded_as_a_success() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, _) = services(Some(&seed)).await;
    let ip: std::net::IpAddr = "198.51.100.23".parse().unwrap();
    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let first = svc
        .auth
        .opaque_login_finish(from_ip(ip, finish))
        .await
        .expect("pending context");
    let success = (ip.to_string(), true);
    assert!(!svc.mock_storage.ip_reputation_events().contains(&success));

    let mut verify = from_ip(
        ip,
        VerifyTotpRequest {
            code: sid_authn::generate_current_totp(&seed),
        },
    );
    verify.metadata_mut().insert(
        "authorization",
        format!("Bearer {}", bearer(&first)).parse().unwrap(),
    );
    svc.auth.verify_totp(verify).await.expect("completed");

    assert!(svc.mock_storage.ip_reputation_events().contains(&success));
}

/// A password replaced after the first factor and before the second (a
/// reset of the account) leaves the sign-in nothing to complete: no session
/// is stored. Before, the completion committed without the password's fence
/// and the stale first factor signed in.
#[tokio::test]
async fn a_password_replaced_before_completion_signs_nobody_in() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(Some(&seed)).await;
    let pending_token = bearer(&native_sign_in(&svc).await.unwrap());

    let mut credential = svc
        .storage
        .get_credentials_by_profile(profile, Some(CredentialType::Opaque))
        .await
        .unwrap()
        .remove(0);
    credential.data = sid_authn::sealed_secret::seal_password(
        common::test_key_manager().as_ref(),
        profile,
        &sid_plugin::crypto::StoredCredential {
            curve: sid_plugin::crypto::CurveId::Pallas,
            setup: sid_plugin::crypto::OpaqueSetupId([0; 32]),
            data: b"the replacement password file".to_vec(),
        },
    )
    .await
    .unwrap()
    .into();
    svc.mock_storage.set_credential(&credential);

    let refused = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .unwrap_err();
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    let sessions = svc.storage.list_sessions(&profile).await.unwrap();
    assert!(
        sessions.iter().all(|s| s.awaits_second_factor()),
        "{sessions:?}"
    );
}

/// Wrong second-factor codes count against the account's sign-in budget:
/// past it the sign-in is locked out, the right code included, in every
/// pending context of the account. Before, a password holder could guess
/// codes without limit.
#[tokio::test]
async fn wrong_codes_lock_the_account_out() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, _) = services(Some(&seed)).await;
    let pending_token = bearer(&native_sign_in(&svc).await.unwrap());
    let right = sid_authn::generate_current_totp(&seed);
    let wrong = if right == "000000" {
        "111111"
    } else {
        "000000"
    };

    for _ in 0..5 {
        let refused = verify_with_token(&svc, &pending_token, wrong.to_string())
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    }
    let locked = verify_with_token(&svc, &pending_token, right)
        .await
        .unwrap_err();
    assert_eq!(locked.code(), Code::ResourceExhausted, "{locked:?}");
}

/// Wrong step-up proofs of a signed-in session count against the same
/// sign-in budget as a pending sign-in's: past it the step-up is locked
/// out, the right code included. Bug prevented: CompleteStepUp judging codes
/// without the lockout or the count, so a stolen session token could guess
/// the account's TOTP without limit.
#[tokio::test]
async fn wrong_step_up_codes_lock_the_account_out() {
    use sid_proto::sid::v1::{CompleteStepUpRequest, complete_step_up_request};
    let seed = sid_authn::generate_secret();
    let (svc, _policy, _) = services(Some(&seed)).await;
    let pending_token = bearer(&native_sign_in(&svc).await.unwrap());
    let signed_in = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .expect("the sign-in completes");
    let token = bearer(&signed_in);
    let right = sid_authn::generate_next_totp(&seed);
    let wrong = if right == "000000" {
        "111111"
    } else {
        "000000"
    };
    let step_up = |code: &str| {
        svc.auth.complete_step_up(with_token(
            &token,
            CompleteStepUpRequest {
                method: StepUpMethod::Totp as i32,
                challenge_id: None,
                proof: Some(complete_step_up_request::Proof::TotpCode(code.to_string())),
            },
        ))
    };

    for _ in 0..5 {
        let refused = step_up(wrong).await.unwrap_err();
        assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    }
    let locked = step_up(&right).await.unwrap_err();
    assert_eq!(locked.code(), Code::ResourceExhausted, "{locked:?}");
}

/// A session's TOTP step-up by VerifyTotp is the same step-up CompleteStepUp
/// makes: the session gets a new token and the one it came with stops.
/// Bug prevented: VerifyTotp changing the session on its own path, leaving
/// the replaced token usable beside the elevated one.
#[tokio::test]
async fn a_totp_step_up_stops_the_token_it_replaces() {
    use sid_proto::sid::v1::{RequestStepUpRequest, StepUpMethod};
    let seed = sid_authn::generate_secret();
    let (svc, _policy, _) = services(Some(&seed)).await;
    let pending_token = bearer(&native_sign_in(&svc).await.unwrap());
    let signed_in = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .expect("the sign-in completes");
    let token = bearer(&signed_in);

    let stepped = verify_with_token(&svc, &token, sid_authn::generate_next_totp(&seed))
        .await
        .expect("the session steps up");
    assert_ne!(bearer(&stepped), token, "a new token");

    let refused = svc
        .auth
        .request_step_up(with_token(
            &token,
            RequestStepUpRequest {
                method: StepUpMethod::Unspecified as i32,
            },
        ))
        .await
        .expect_err("the replaced token stopped");
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
}

/// Wrong recovery codes a signed-in session presents count against the same
/// sign-in budget: past it the right code is refused too. Bug prevented: a
/// session token guessing the account's recovery codes without limit.
#[tokio::test]
async fn wrong_recovery_codes_of_a_session_lock_the_account_out() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(Some(&seed)).await;
    recovery_codes(&svc, profile, &["AAAA-1111"]).await;
    let pending_token = bearer(&native_sign_in(&svc).await.unwrap());
    let signed_in = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .expect("the sign-in completes");
    let token = bearer(&signed_in);

    for _ in 0..5 {
        let refused = recover_with_token(&svc, &token, "ZZZZ-9999")
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    }
    let locked = recover_with_token(&svc, &token, "AAAA-1111")
        .await
        .unwrap_err();
    assert_eq!(locked.code(), Code::ResourceExhausted, "{locked:?}");
    assert_eq!(codes_left(&svc, profile).await, 1, "nothing spent");
}

/// The pending context authorizes no application grant and no account
/// operation, and completes once only: a repeat receives the sign-in that
/// completion committed and creates no second one.
#[tokio::test]
async fn a_pending_context_authorizes_nothing_else() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(Some(&seed)).await;
    let pending_token = bearer(&native_sign_in(&svc).await.unwrap());

    let mut enroll = Request::new(StartTotpEnrollmentRequest {});
    enroll.metadata_mut().insert(
        "authorization",
        format!("Bearer {pending_token}").parse().unwrap(),
    );
    assert!(svc.auth.start_totp_enrollment(enroll).await.is_err());

    let mut authorize = Request::new(OAuth2AuthorizeRequest {
        client_id: "test-client".to_string(),
        redirect_uri: "https://app.sid.example.com/callback".to_string(),
        response_type: "code".to_string(),
        scope: Some("openid".to_string()),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string()),
        code_challenge_method: Some("S256".to_string()),
        issuer_handle: svc.issuer.handle.to_string(),
        ..Default::default()
    });
    authorize.metadata_mut().insert(
        "authorization",
        format!("Bearer {pending_token}").parse().unwrap(),
    );
    assert!(svc.auth.o_auth2_authorize(authorize).await.is_err());

    let completed = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .unwrap();
    let again = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .expect("the committed sign-in, not a second one");
    assert_eq!(bearer(&again), bearer(&completed));
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);

    // An ended context still authorizes nothing but its own result.
    let mut enroll = Request::new(StartTotpEnrollmentRequest {});
    enroll.metadata_mut().insert(
        "authorization",
        format!("Bearer {pending_token}").parse().unwrap(),
    );
    assert!(svc.auth.start_totp_enrollment(enroll).await.is_err());
}

/// A requirement TOTP cannot meet is refused and stores no session, with no
/// factor enrolled or one enrolled.
#[tokio::test]
async fn a_sign_in_no_factor_completes_is_refused() {
    let (svc, policy, profile) = services(None).await;
    policy.set(Some(requiring(&["hwk"])));
    let refused = native_sign_in(&svc).await.unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("STEP_UP_REQUIRED"));
    assert_eq!(svc.mock_storage.sessions_of(profile), 0);

    let seed = sid_authn::generate_secret();
    let (svc, policy, profile) = services(Some(&seed)).await;
    policy.set(Some(requiring(&["hwk"])));
    let refused = native_sign_in(&svc).await.unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("STEP_UP_REQUIRED"));
    assert_eq!(svc.mock_storage.sessions_of(profile), 0);
}

/// The requirements are read again at completion: a requirement TOTP no
/// longer meets asks to step up, an unreadable policy completes nothing.
#[tokio::test]
async fn completion_is_judged_by_the_policy_in_force() {
    let seed = sid_authn::generate_secret();
    let (svc, policy, _) = services(Some(&seed)).await;
    let pending_token = bearer(&native_sign_in(&svc).await.unwrap());

    policy.set(Some(requiring(&["otp", "hwk"])));
    let refused = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("STEP_UP_REQUIRED"));

    let seed = sid_authn::generate_secret();
    let (svc, policy, _) = services(Some(&seed)).await;
    let pending_token = bearer(&native_sign_in(&svc).await.unwrap());
    policy.set(None);
    let refused = verify_with_token(
        &svc,
        &pending_token,
        sid_authn::generate_current_totp(&seed),
    )
    .await
    .unwrap_err();
    assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
}

/// A host's admission of the local sign-in on one page origin, which the
/// test withdraws.
struct AdmittedAt {
    origin: &'static str,
    admitted: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl sid_authn::login_policy::LocalSignInAdmission for AdmittedAt {
    async fn admits(
        &self,
        _issuer: &sid_core::models::OidcIssuer,
        page: &url::Origin,
    ) -> Result<bool, LoginPolicyUnavailable> {
        Ok(self.admitted.load(std::sync::atomic::Ordering::SeqCst)
            && page.ascii_serialization() == self.origin)
    }
}

/// [`services`] whose host admits the local sign-in as `admission` decides.
async fn admitting_services(
    seed: &[u8],
    admission: Arc<AdmittedAt>,
) -> (TestServices, Arc<HostPolicy>, ProfileId) {
    let policy = Arc::new(HostPolicy(Mutex::new(Some(requiring(&[])))));
    let svc =
        TestServices::with_login_policy_admitting(MockStorage::new(), policy.clone(), admission);
    register(&svc, &svc, PRINCIPAL, PASSWORD).await;
    let profile = svc
        .storage
        .get_profile_by_email(PRINCIPAL)
        .await
        .unwrap()
        .unwrap()
        .id;
    let credential = Credential::new(
        profile,
        CredentialType::Totp,
        CredentialData::new(common::sealed_totp_seed(profile, seed).await),
        None,
    );
    svc.storage
        .create_credential(&credential, AuditEntry::system("test", "totp").into())
        .await
        .unwrap();
    policy.set(Some(requiring(&["otp"])));
    (svc, policy, profile)
}

/// The site's delegated login host, admitted by its host but not the
/// configured sign-in page.
const DELEGATED_ORIGIN: &str = "https://login.acme.example";

/// `request` addressed to the test issuer by its route, as a site's page
/// sends it, from `origin`.
fn addressed<T>(svc: &TestServices, mut request: Request<T>, origin: &str) -> Request<T> {
    request
        .metadata_mut()
        .insert("origin", origin.parse().unwrap());
    request
        .extensions_mut()
        .insert(sid_authn::issuer::AddressedIssuer(svc.issuer.clone()));
    request
}

/// A page on an origin the host admits for the local sign-in completes what
/// it is offered there: the password finish and its second factor, with its
/// cookie and CSRF token, as from the configured sign-in page. Bug
/// prevented: the context offering the local branch on a delegated login
/// host while every ceremony finish from it was refused as no sign-in page.
#[tokio::test]
async fn an_admitted_page_completes_its_local_sign_in() {
    let seed = sid_authn::generate_secret();
    let admission = Arc::new(AdmittedAt {
        origin: DELEGATED_ORIGIN,
        admitted: std::sync::atomic::AtomicBool::new(true),
    });
    let (svc, _policy, _profile) = admitting_services(&seed, admission).await;
    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let first = svc
        .auth
        .opaque_login_finish(addressed(&svc, Request::new(finish), DELEGATED_ORIGIN))
        .await
        .expect("the admitted page finishes the password");
    let pending_cookie = cookie_of(&first);
    let csrf = first
        .into_inner()
        .browser_csrf
        .expect("the CSRF token of the continuation");
    let verify = browser_verify(
        sid_authn::generate_current_totp(&seed),
        &pending_cookie,
        Some(&csrf),
    );
    let completed = svc
        .auth
        .verify_totp(addressed(&svc, verify, DELEGATED_ORIGIN))
        .await
        .expect("the admitted page completes the sign-in");
    assert_ne!(cookie_of(&completed), pending_cookie);
}

/// An accepted return of the account's own Work, pending for its factor,
/// completes on the sign-in page although the local sign-in is closed
/// there: it is the continuation of a return the issuer admitted, not a
/// local start. Bug prevented: the closed local branch refusing the
/// returned sign-in's factor, so the user was sent back to Central.
#[tokio::test]
async fn an_accepted_return_completes_where_the_local_sign_in_is_closed() {
    let seed = sid_authn::generate_secret();
    let admission = Arc::new(AdmittedAt {
        origin: SIGN_IN_ORIGIN,
        admitted: std::sync::atomic::AtomicBool::new(false),
    });
    let (svc, _policy, profile_id) = admitting_services(&seed, admission).await;
    let profile = svc.storage.get_profile(profile_id).await.unwrap().unwrap();
    let assignment = common::federated_assignment(svc.storage.as_ref(), profile_id).await;
    let pending = svc
        .auth
        .complete_admitted_sign_in(
            &svc.issuer,
            &Request::new(()),
            &profile,
            assignment,
            None,
            &sid_core::models::session::SessionAuthentication {
                assurance_level: AuthLevel::Basic,
                elevation: None,
                authenticated_at: jiff::Timestamp::now(),
                amr: vec!["pwd".to_string()],
            },
            None,
            Some(sid_server::grpc::auth_service::AdmittedCompletion {
                operation: "own-return-1",
                deadline: jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10),
                continuation: "https://sid.example.com/oauth2/authorize?request=1",
                own_profile: true,
                disclosure: None,
                repeat_only: false,
                held_from: None,
                invitation: None,
            }),
        )
        .await
        .expect("the return is kept pending for the account's TOTP");
    let sid_authn::sign_in_delivery::Delivery::Cookie(set) = &pending.signed_in.delivery else {
        panic!("the browser gets the pending sign-in's cookie");
    };
    let pending_cookie = set.split(';').next().unwrap().to_owned();
    let csrf = pending.browser_csrf.expect("the continuation's CSRF token");

    let verify = browser_verify(
        sid_authn::generate_current_totp(&seed),
        &pending_cookie,
        Some(&csrf),
    );
    let completed = svc
        .auth
        .verify_totp(addressed(&svc, verify, SIGN_IN_ORIGIN))
        .await
        .expect("the accepted return completes");
    assert_ne!(cookie_of(&completed), pending_cookie);
}

/// A pending local sign-in completes only while its page may still take the
/// local sign-in: withdrawn after the password, the second factor is
/// refused as a sign-in refusal and no session is installed. Bug prevented:
/// a withdrawn delegation stopping only those who had not yet given their
/// first factor.
#[tokio::test]
async fn a_withdrawn_admission_completes_no_pending_local_sign_in() {
    let seed = sid_authn::generate_secret();
    let admission = Arc::new(AdmittedAt {
        origin: SIGN_IN_ORIGIN,
        admitted: std::sync::atomic::AtomicBool::new(true),
    });
    let (svc, _policy, profile) = admitting_services(&seed, admission.clone()).await;
    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let first = svc
        .auth
        .opaque_login_finish(addressed(&svc, Request::new(finish), SIGN_IN_ORIGIN))
        .await
        .expect("pending context");
    let pending_cookie = cookie_of(&first);
    let csrf = first
        .into_inner()
        .browser_csrf
        .expect("the CSRF token of the continuation");

    admission
        .admitted
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let verify = browser_verify(
        sid_authn::generate_current_totp(&seed),
        &pending_cookie,
        Some(&csrf),
    );
    let refused = svc
        .auth
        .verify_totp(addressed(&svc, verify, SIGN_IN_ORIGIN))
        .await
        .unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("SIGN_IN_REFUSED"));
    assert_eq!(
        svc.mock_storage.sessions_of(profile),
        1,
        "still the pending one"
    );
}

/// A VerifyTotp from the sign-in page carrying `cookie` and `csrf`.
fn browser_verify(code: String, cookie: &str, csrf: Option<&str>) -> Request<VerifyTotpRequest> {
    let mut request = Request::new(VerifyTotpRequest { code });
    let metadata = request.metadata_mut();
    metadata.insert("origin", SIGN_IN_ORIGIN.parse().unwrap());
    metadata.insert("cookie", cookie.parse().unwrap());
    if let Some(csrf) = csrf {
        metadata.insert("x-csrf-token", csrf.parse().unwrap());
    }
    request
}

/// The `name=value` of the cookie `response` sets.
fn cookie_of<T>(response: &Response<T>) -> String {
    response
        .metadata()
        .get("set-cookie")
        .expect("a cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

/// `message` from the sign-in page carrying `cookie` and, when given, `csrf`.
fn from_sign_in_page<T>(message: T, cookie: &str, csrf: Option<&str>) -> Request<T> {
    let mut request = Request::new(message);
    let metadata = request.metadata_mut();
    metadata.insert("origin", SIGN_IN_ORIGIN.parse().unwrap());
    metadata.insert("cookie", cookie.parse().unwrap());
    if let Some(csrf) = csrf {
        metadata.insert("x-csrf-token", csrf.parse().unwrap());
    }
    request
}

/// The sign-in page of a password-only account owing a factor enrolls its
/// first from the pending context, with the context's cookie, its exact
/// Origin and its CSRF token, before any application session exists. Without
/// the token the start and the finish are refused as a missing CSRF token
/// (the cookie is live), and from another origin nothing is enrolled; the
/// same cookie opens no other credential binding (a passkey); enrolling
/// elevates nothing, and a separate verify with the new factor completes the
/// sign-in with a new session cookie. RPC calls with the page's metadata.
#[tokio::test]
async fn the_sign_in_page_enrolls_its_first_factor_with_its_cookie_and_csrf() {
    let (svc, _policy, profile) = services(None).await;
    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let first = common::opaque_client::finish_with_origins(&svc, finish, &[SIGN_IN_ORIGIN])
        .await
        .expect("pending context");
    let pending_cookie = cookie_of(&first);
    let body = first.into_inner();
    assert_eq!(body.enrollable_factors, [StepUpMethod::Totp as i32]);
    let csrf = body
        .browser_csrf
        .expect("the CSRF token of the continuation");

    // Without the token the page is told so, as on its verify, not asked to
    // sign in again: its cookie is live.
    let refused = svc
        .auth
        .start_totp_enrollment(from_sign_in_page(
            StartTotpEnrollmentRequest {},
            &pending_cookie,
            None,
        ))
        .await
        .unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("CSRF_TOKEN_INVALID"));
    let refused = svc
        .auth
        .finish_totp_enrollment(from_sign_in_page(
            FinishTotpEnrollmentRequest {
                code: "000000".into(),
            },
            &pending_cookie,
            None,
        ))
        .await
        .unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("CSRF_TOKEN_INVALID"));
    let mut elsewhere =
        from_sign_in_page(StartTotpEnrollmentRequest {}, &pending_cookie, Some(&csrf));
    elsewhere
        .metadata_mut()
        .insert("origin", "https://evil.example.com".parse().unwrap());
    assert!(svc.auth.start_totp_enrollment(elsewhere).await.is_err());
    assert!(
        svc.auth
            .web_authn_registration_start(from_sign_in_page(
                WebAuthnRegistrationStartRequest::default(),
                &pending_cookie,
                Some(&csrf),
            ))
            .await
            .is_err(),
        "the pending cookie binds no passkey"
    );

    let seed = svc
        .auth
        .start_totp_enrollment(from_sign_in_page(
            StartTotpEnrollmentRequest {},
            &pending_cookie,
            Some(&csrf),
        ))
        .await
        .expect("the first enrollment starts from the sign-in page")
        .into_inner()
        .shared_secret;
    let mut foreign_finish = from_sign_in_page(
        FinishTotpEnrollmentRequest {
            code: sid_authn::generate_current_totp(&seed),
        },
        &pending_cookie,
        Some(&csrf),
    );
    foreign_finish
        .metadata_mut()
        .insert("origin", "https://evil.example.com".parse().unwrap());
    assert!(
        svc.auth
            .finish_totp_enrollment(foreign_finish)
            .await
            .is_err()
    );
    let finished = svc
        .auth
        .finish_totp_enrollment(from_sign_in_page(
            FinishTotpEnrollmentRequest {
                code: sid_authn::generate_current_totp(&seed),
            },
            &pending_cookie,
            Some(&csrf),
        ))
        .await
        .expect("the first enrollment commits from the sign-in page");
    assert!(
        finished.metadata().get("set-cookie").is_none(),
        "enrolling installs no session"
    );
    assert!(!finished.into_inner().recovery_codes.is_empty());
    assert_eq!(
        svc.mock_storage.sessions_of(profile),
        1,
        "still the pending one"
    );

    let completed = svc
        .auth
        .verify_totp(browser_verify(
            sid_authn::generate_next_totp(&seed),
            &pending_cookie,
            Some(&csrf),
        ))
        .await
        .expect("the new factor completes the sign-in");
    let session_cookie = cookie_of(&completed);
    assert_ne!(session_cookie, pending_cookie);
    let secret = svc
        .auth
        .browser_cookie()
        .secret([session_cookie.as_str()])
        .unwrap();
    let session = svc
        .storage
        .get_session_by_browser_secret(&svc.auth.browser_cookie().session_hash(&secret))
        .await
        .unwrap()
        .expect("the new cookie names the session");
    assert!(!session.is_provisional);
    assert!(session.amr.iter().any(|m| m == "otp"), "{:?}", session.amr);
}

/// The sign-in page completes the pending context with its cookie and the
/// CSRF token it was given, and gets a new session cookie; without the
/// token, or from another origin, it completes nothing.
#[tokio::test]
async fn the_sign_in_page_completes_it_with_its_cookie_and_csrf() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(Some(&seed)).await;
    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let first = common::opaque_client::finish_with_origins(&svc, finish, &[SIGN_IN_ORIGIN])
        .await
        .expect("pending context");
    let pending_cookie = cookie_of(&first);
    let body = first.into_inner();
    assert_eq!(body.second_factors, [StepUpMethod::Totp as i32]);
    let csrf = body
        .browser_csrf
        .expect("the CSRF token of the continuation");

    let code = sid_authn::generate_current_totp(&seed);
    let refused = svc
        .auth
        .verify_totp(browser_verify(code.clone(), &pending_cookie, None))
        .await
        .unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("CSRF_TOKEN_INVALID"));
    let mut elsewhere = browser_verify(code.clone(), &pending_cookie, Some(&csrf));
    elsewhere
        .metadata_mut()
        .insert("origin", "https://evil.example.com".parse().unwrap());
    assert!(svc.auth.verify_totp(elsewhere).await.is_err());

    let completed = svc
        .auth
        .verify_totp(browser_verify(code, &pending_cookie, Some(&csrf)))
        .await
        .expect("completed with the cookie");
    assert!(completed.metadata().get("authorization").is_none());
    let session_cookie = cookie_of(&completed);
    assert_ne!(session_cookie, pending_cookie);
    let secret = svc
        .auth
        .browser_cookie()
        .secret([session_cookie.as_str()])
        .unwrap();
    let session = svc
        .storage
        .get_session_by_browser_secret(&svc.auth.browser_cookie().session_hash(&secret))
        .await
        .unwrap()
        .expect("the new cookie names the session");
    assert!(!session.is_provisional);
    assert!(session.amr.iter().any(|m| m == "otp"));
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);
}

/// A live browser session of `profile` authenticated `age` ago, as a
/// completed sign-in stores it: the `Cookie` header naming it, its encoded
/// CSRF token and its id.
async fn live_browser_session(
    svc: &TestServices,
    profile: ProfileId,
    age: jiff::SignedDuration,
) -> (String, String, sid_core::models::SessionId) {
    let secret = sid_authn::browser_session::BrowserSecret::generate();
    let csrf = sid_authn::browser_session::BrowserCsrf::generate();
    let mut session = sid_core::models::Session::new(
        profile,
        None,
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    );
    session.browser_secret_hash = Some(svc.auth.browser_cookie().session_hash(&secret));
    session.browser_csrf = Some(csrf);
    session.authenticated_at = jiff::Timestamp::now() - age;
    svc.storage
        .create_session(&session, AuditEntry::system("test", "session").into())
        .await
        .unwrap();
    let cookie = svc
        .auth
        .browser_cookie()
        .set(&secret, 3600)
        .split(';')
        .next()
        .unwrap()
        .to_string();
    (
        cookie,
        sid_authn::browser_session::BrowserCsrf::encode(&csrf),
        session.id,
    )
}

/// The session `cookie` names, if any.
async fn session_named(svc: &TestServices, cookie: &str) -> Option<sid_core::models::Session> {
    let secret = svc.auth.browser_cookie().secret([cookie]).unwrap();
    svc.storage
        .get_session_by_browser_secret(&svc.auth.browser_cookie().session_hash(&secret))
        .await
        .unwrap()
}

fn totp_step_up(code: String) -> CompleteStepUpRequest {
    CompleteStepUpRequest {
        method: StepUpMethod::Totp as i32,
        challenge_id: None,
        proof: Some(complete_step_up_request::Proof::TotpCode(code)),
    }
}

/// The sign-in page steps the browser's live session up with its cookie and
/// CSRF token: the challenge request reads the cookie, the completion
/// elevates the same session in place and replaces its cookie, delivered as
/// Set-Cookie and never in the message or `authorization` metadata. The
/// cookie that asked no longer names the session; asked again with its CSRF
/// token after a lost response it receives the same new cookie, without the
/// token nothing. With only the body lost, the new cookie and the step-up's
/// token receive that step-up's result, no cookie set, but no ordinary
/// action, and another session nothing. Without the token, or from another
/// origin, nothing is elevated. Bug
/// prevented: an elevation the old cookie (perhaps stolen before it) also
/// gains, or a step-up the page cannot finish without a whole new sign-in.
#[tokio::test]
async fn the_sign_in_page_steps_its_live_session_up() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(Some(&seed)).await;
    let (cookie, csrf, id) = live_browser_session(&svc, profile, jiff::SignedDuration::ZERO).await;

    let challenge = svc
        .auth
        .request_step_up(from_sign_in_page(
            RequestStepUpRequest {
                method: StepUpMethod::Totp as i32,
            },
            &cookie,
            Some(&csrf),
        ))
        .await
        .expect("the cookie asks for its step-up")
        .into_inner();
    assert_eq!(challenge.method, StepUpMethod::Totp as i32);

    let code = sid_authn::generate_current_totp(&seed);
    let refused = svc
        .auth
        .complete_step_up(from_sign_in_page(totp_step_up(code.clone()), &cookie, None))
        .await
        .unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("CSRF_TOKEN_INVALID"));
    let mut elsewhere = from_sign_in_page(totp_step_up(code.clone()), &cookie, Some(&csrf));
    elsewhere
        .metadata_mut()
        .insert("origin", "https://evil.example.com".parse().unwrap());
    assert!(svc.auth.complete_step_up(elsewhere).await.is_err());
    assert!(
        session_named(&svc, &cookie)
            .await
            .is_some_and(|s| !s.amr.iter().any(|m| m == "otp")),
        "the refused attempts elevated nothing"
    );

    let completed = svc
        .auth
        .complete_step_up(from_sign_in_page(
            totp_step_up(code.clone()),
            &cookie,
            Some(&csrf),
        ))
        .await
        .expect("the step-up completes with the cookie");
    assert!(completed.metadata().get("authorization").is_none());
    let rotated = cookie_of(&completed);
    assert_ne!(rotated, cookie);
    let body = completed.into_inner();
    assert_eq!(body.acr, "urn:sid:acr:standard");
    assert!(body.amr.iter().any(|m| m == "otp"), "{:?}", body.amr);

    let elevated = session_named(&svc, &rotated)
        .await
        .expect("the new cookie names the session");
    assert_eq!(elevated.id, id, "elevated in place");
    assert_eq!(elevated.assurance_level, AuthLevel::Standard);
    assert!(elevated.amr.iter().any(|m| m == "otp"));
    assert!(
        session_named(&svc, &cookie).await.is_none(),
        "the cookie that asked no longer names the session"
    );
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);

    let again = svc
        .auth
        .complete_step_up(from_sign_in_page(
            totp_step_up(code.clone()),
            &cookie,
            Some(&csrf),
        ))
        .await
        .expect("a lost response is answered again");
    assert_eq!(cookie_of(&again), rotated, "the same new cookie");
    assert_eq!(again.into_inner(), body);
    assert!(
        svc.auth
            .complete_step_up(from_sign_in_page(
                totp_step_up(code.clone()),
                &cookie,
                Some("not-the-token"),
            ))
            .await
            .is_err(),
        "the old cookie without its token receives nothing"
    );
    // Only the body was lost: the page holds the new cookie and the step-up's
    // own token. It receives that step-up's result again, with no cookie set
    // and nothing elevated or spent a second time.
    let installed = svc
        .auth
        .complete_step_up(from_sign_in_page(
            totp_step_up(code.clone()),
            &rotated,
            Some(&csrf),
        ))
        .await
        .expect("the installed cookie receives its step-up's result");
    assert!(installed.metadata().get("set-cookie").is_none());
    assert_eq!(installed.into_inner(), body);
    assert_eq!(
        session_named(&svc, &rotated).await.unwrap().amr,
        elevated.amr
    );
    // The step-up's token authorizes no ordinary action of the session.
    let ordinary = svc
        .auth
        .request_step_up(from_sign_in_page(
            RequestStepUpRequest {
                method: StepUpMethod::Totp as i32,
            },
            &rotated,
            Some(&csrf),
        ))
        .await
        .unwrap_err();
    assert_eq!(ordinary.code(), Code::Unauthenticated, "{ordinary:?}");
    // Another live session presented with that token is no result of it.
    let (other, _, _) = live_browser_session(&svc, profile, jiff::SignedDuration::ZERO).await;
    let foreign = svc
        .auth
        .complete_step_up(from_sign_in_page(totp_step_up(code), &other, Some(&csrf)))
        .await
        .unwrap_err();
    assert_eq!(reason(&foreign).as_deref(), Some("CSRF_TOKEN_INVALID"));
}

/// A page on an origin the host admits for the local sign-in steps the
/// browser's live session up with its cookie and CSRF token, as the
/// configured sign-in page does; once the admission is withdrawn, the same
/// page is asked nothing and elevates nothing. Bug prevented: a delegated
/// login host offered the local branch but unable to step an existing
/// session up, so every higher-assurance request forced a new sign-in.
#[tokio::test]
async fn an_admitted_page_steps_its_live_session_up() {
    let seed = sid_authn::generate_secret();
    let admission = Arc::new(AdmittedAt {
        origin: DELEGATED_ORIGIN,
        admitted: std::sync::atomic::AtomicBool::new(true),
    });
    let (svc, _policy, profile) = admitting_services(&seed, admission.clone()).await;
    let (cookie, csrf, id) = live_browser_session(&svc, profile, jiff::SignedDuration::ZERO).await;
    let page = |message| {
        addressed(
            &svc,
            from_sign_in_page(message, &cookie, Some(&csrf)),
            DELEGATED_ORIGIN,
        )
    };

    svc.auth
        .request_step_up(page(RequestStepUpRequest {
            method: StepUpMethod::Totp as i32,
        }))
        .await
        .expect("the admitted page asks for its step-up");
    let completed = svc
        .auth
        .complete_step_up(addressed(
            &svc,
            from_sign_in_page(
                totp_step_up(sid_authn::generate_current_totp(&seed)),
                &cookie,
                Some(&csrf),
            ),
            DELEGATED_ORIGIN,
        ))
        .await
        .expect("the admitted page completes its step-up");
    let elevated = session_named(&svc, &cookie_of(&completed))
        .await
        .expect("the new cookie names the session");
    assert_eq!(elevated.id, id, "elevated in place");
    assert!(elevated.amr.iter().any(|m| m == "otp"));

    let (cookie, csrf, _) = live_browser_session(&svc, profile, jiff::SignedDuration::ZERO).await;
    admission
        .admitted
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        svc.auth
            .request_step_up(addressed(
                &svc,
                from_sign_in_page(
                    RequestStepUpRequest {
                        method: StepUpMethod::Totp as i32,
                    },
                    &cookie,
                    Some(&csrf),
                ),
                DELEGATED_ORIGIN,
            ))
            .await
            .is_err(),
        "a withdrawn page is asked nothing"
    );
}

/// The configured sign-in page itself steps no live session up once the
/// host withdraws its local sign-in: the step-up is a local ceremony and
/// follows the same admission as every other. Bug prevented: a page whose
/// admitted branches exclude the local sign-in still elevating a session
/// with a local factor because it is the configured page.
#[tokio::test]
async fn a_withdrawn_configured_page_steps_no_session_up() {
    let seed = sid_authn::generate_secret();
    let admission = Arc::new(AdmittedAt {
        origin: SIGN_IN_ORIGIN,
        admitted: std::sync::atomic::AtomicBool::new(false),
    });
    let (svc, _policy, profile) = admitting_services(&seed, admission).await;
    let (cookie, csrf, _) = live_browser_session(&svc, profile, jiff::SignedDuration::ZERO).await;
    let refused = svc
        .auth
        .request_step_up(addressed(
            &svc,
            from_sign_in_page(
                RequestStepUpRequest {
                    method: StepUpMethod::Totp as i32,
                },
                &cookie,
                Some(&csrf),
            ),
            SIGN_IN_ORIGIN,
        ))
        .await
        .unwrap_err();
    assert_eq!(reason(&refused).as_deref(), Some("SIGN_IN_REFUSED"));
    assert!(
        session_named(&svc, &cookie)
            .await
            .is_some_and(|s| !s.amr.iter().any(|m| m == "otp")),
        "nothing elevated"
    );
}

/// The sign-in page's step-up is judged by its session's decay: a session
/// signed in five hours ago may step up only with a passkey, so its valid
/// TOTP code is refused and the session keeps its cookie, unelevated. Bug
/// prevented: the cookie completion, needing no challenge for TOTP, skipped
/// the decay rule the challenge request enforces.
#[tokio::test]
async fn the_sign_in_page_steps_up_no_further_than_its_sessions_decay_allows() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(Some(&seed)).await;
    let (cookie, csrf, id) =
        live_browser_session(&svc, profile, jiff::SignedDuration::from_hours(5)).await;

    let refused = svc
        .auth
        .complete_step_up(from_sign_in_page(
            totp_step_up(sid_authn::generate_current_totp(&seed)),
            &cookie,
            Some(&csrf),
        ))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition, "{refused:?}");
    let session = session_named(&svc, &cookie)
        .await
        .expect("the cookie still names the session");
    assert_eq!(session.id, id);
    assert!(!session.amr.iter().any(|m| m == "otp"), "{:?}", session.amr);
}
