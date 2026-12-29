// SPDX-License-Identifier: AGPL-3.0-only
//! An installation without a WebAuthn relying party, as one reached only at
//! an IP address runs: password and TOTP work, passkeys are neither offered
//! nor started, and a policy that needs a passkey is not lowered.

use crate::common;

use common::TestServices;
use common::mock_storage::MockStorage;
use common::opaque_client::{bearer, finish_with_origins, register, start_login};
use sid_core::models::security_policy::{EnforcementMode, PasskeyPromptMode};
use sid_core::models::session::AuthLevel;
use sid_core::models::{
    AuditEntry, Credential, CredentialData, CredentialType, ProfileId, SecurityPolicy,
};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::identity_service_server::IdentityService;
use sid_proto::sid::v1::*;
use tonic::{Request, Response, Status};
use tonic_types::StatusExt;

const PRINCIPAL: &str = "no-passkeys@sid.example.com";
const PASSWORD: &[u8] = b"no-passkeys-password-2026";

/// Services without a relying party under `policy`, with one account signing
/// in by password.
async fn services(policy: &SecurityPolicy) -> (TestServices, ProfileId) {
    let svc = TestServices::without_passkeys(MockStorage::new(), policy);
    register(&svc, &svc, PRINCIPAL, PASSWORD).await;
    let profile = svc
        .storage
        .get_profile_by_email(PRINCIPAL)
        .await
        .unwrap()
        .unwrap()
        .id;
    (svc, profile)
}

/// Give `profile` an active credential of `kind` holding `data`.
async fn enroll(svc: &TestServices, profile: ProfileId, kind: CredentialType, data: Vec<u8>) {
    let credential = Credential::new(profile, kind, CredentialData::new(data), None);
    svc.storage
        .create_credential(&credential, AuditEntry::system("test", "enroll").into())
        .await
        .unwrap();
}

/// Enroll an authenticator of `seed` for `profile`.
async fn enroll_totp(svc: &TestServices, profile: ProfileId, seed: &[u8]) {
    let sealed = common::sealed_totp_seed(profile, seed).await;
    enroll(svc, profile, CredentialType::Totp, sealed).await;
}

async fn sign_in(svc: &TestServices) -> Result<Response<OpaqueLoginFinishResponse>, Status> {
    let finish = start_login(svc, PRINCIPAL, PASSWORD).await;
    svc.auth.opaque_login_finish(Request::new(finish)).await
}

/// `message` presented with the bearer `token`.
fn authed<T>(message: T, token: &str) -> Request<T> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    request
}

/// Assert `status` names passkeys as what this installation lacks.
#[track_caller]
fn assert_not_configured(status: &Status) {
    let info = status.get_details_error_info().expect("ErrorInfo");
    assert_eq!(info.reason, "FEATURE_NOT_CONFIGURED", "{status:?}");
    assert_eq!(info.metadata["feature"], "passkeys", "{status:?}");
}

fn requiring_a_passkey(enforcement: EnforcementMode) -> SecurityPolicy {
    let mut policy = SecurityPolicy::ce_default();
    policy.passkey_prompt.mode = PasskeyPromptMode::Required;
    policy.enforcement.mode = enforcement;
    policy
}

/// Password and then TOTP sign the account in, and only the methods that can
/// run are named.
/// Bug prevented: a page offered a passkey whose ceremony cannot start.
#[tokio::test]
async fn password_and_totp_sign_in_and_no_passkey_is_offered() {
    let (svc, profile) = services(&SecurityPolicy::ce_default()).await;
    let methods = svc
        .auth
        .resolve_principal(Request::new(ResolvePrincipalRequest {
            principal: PRINCIPAL.to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .available_methods;
    assert_eq!(methods, ["opaque", "magic_link"]);

    let full = sign_in(&svc).await.expect("the password signs in");
    assert!(full.into_inner().second_factors.is_empty());

    let seed = sid_authn::generate_secret();
    enroll_totp(&svc, profile, &seed).await;
    let pending = sign_in(&svc).await.expect("a pending sign-in");
    let token = bearer(&pending);
    assert_eq!(
        pending.into_inner().second_factors,
        [StepUpMethod::Totp as i32]
    );
    let code = sid_authn::generate_current_totp(&seed);
    svc.auth
        .verify_totp(authed(VerifyTotpRequest { code }, &token))
        .await
        .expect("the code completes the sign-in");
}

/// The signed-in account is not asked to add a passkey, whatever the policy
/// says of it: with an audited requirement the password signs in too.
/// Bug prevented: a prompt whose "Set up passkey" can only be refused.
#[tokio::test]
async fn no_passkey_is_prompted_for() {
    for policy in [
        SecurityPolicy::ce_default(),
        requiring_a_passkey(EnforcementMode::Audit),
    ] {
        let (svc, _) = services(&policy).await;
        let token = bearer(&sign_in(&svc).await.unwrap());
        let state = svc
            .identity
            .get_passkey_prompt_state(authed(GetPasskeyPromptStateRequest {}, &token))
            .await
            .unwrap()
            .into_inner()
            .state
            .unwrap();
        assert_eq!(state.decision, "none");
        assert_eq!(state.mode(), sid_proto::sid::v1::PasskeyPromptMode::None);
    }
}

/// Every passkey ceremony is refused by what the installation lacks, before
/// it issues a challenge or mails a code for a registration a passkey ends.
#[tokio::test]
async fn no_passkey_ceremony_starts() {
    let (svc, _) = services(&SecurityPolicy::ce_default()).await;
    let token = bearer(&sign_in(&svc).await.unwrap());

    let sign_in = svc
        .auth
        .web_authn_authentication_start(Request::new(WebAuthnAuthenticationStartRequest {
            principal: None,
        }))
        .await
        .unwrap_err();
    assert_not_configured(&sign_in);

    let binding = svc
        .auth
        .web_authn_registration_start(authed(WebAuthnRegistrationStartRequest::default(), &token))
        .await
        .unwrap_err();
    assert_not_configured(&binding);

    let step_up = svc
        .auth
        .request_step_up(authed(
            RequestStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_not_configured(&step_up);

    let registration = svc
        .auth
        .start_email_registration(Request::new(StartEmailRegistrationRequest {
            principal: "new@sid.example.com".to_string(),
            ..Default::default()
        }))
        .await
        .unwrap_err();
    assert_not_configured(&registration);
}

/// A policy requiring a passkey keeps requiring it: the password sign-in is
/// refused by the missing capability, with no cookie and no session, also
/// for an account whose TOTP would come first.
/// Bug prevented: the sign-in left waiting for a registration that cannot
/// run, or the requirement dropped because it cannot be met.
#[tokio::test]
async fn a_required_passkey_refuses_the_sign_in() {
    for enforcement in [EnforcementMode::Hard, EnforcementMode::Soft] {
        for totp in [false, true] {
            let (svc, profile) = services(&requiring_a_passkey(enforcement)).await;
            if totp {
                enroll_totp(&svc, profile, &sid_authn::generate_secret()).await;
            }
            let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
            let refused = finish_with_origins(&svc, finish, &[common::SIGN_IN_ORIGIN])
                .await
                .unwrap_err();
            assert_not_configured(&refused);
            assert!(refused.metadata().get("set-cookie").is_none());
            assert!(refused.metadata().get("authorization").is_none());
            assert_eq!(svc.mock_storage.sessions_of(profile), 0);
        }
    }
}

/// Audit enforcement only reports the requirement, here as everywhere.
#[tokio::test]
async fn an_audited_passkey_requirement_admits_the_password() {
    let (svc, _) = services(&requiring_a_passkey(EnforcementMode::Audit)).await;
    sign_in(&svc).await.expect("audit refuses nothing");
}

/// A passkey enrolled while the installation had a relying party still
/// protects the account: the password alone does not sign in, and the answer
/// says why the passkey cannot be used. With TOTP enrolled too, that factor
/// completes the sign-in and the passkey is not offered for a step-up.
#[tokio::test]
async fn an_enrolled_passkey_keeps_protecting_the_account() {
    let (svc, profile) = services(&SecurityPolicy::ce_default()).await;
    enroll(&svc, profile, CredentialType::WebAuthn, vec![1]).await;
    let refused = sign_in(&svc).await.unwrap_err();
    assert_not_configured(&refused);
    assert_eq!(svc.mock_storage.sessions_of(profile), 0);

    let seed = sid_authn::generate_secret();
    enroll_totp(&svc, profile, &seed).await;
    let pending = bearer(&sign_in(&svc).await.expect("TOTP completes it"));
    let code = sid_authn::generate_current_totp(&seed);
    let session = bearer(
        &svc.auth
            .verify_totp(authed(VerifyTotpRequest { code }, &pending))
            .await
            .expect("signed in"),
    );
    let offered = svc
        .auth
        .request_step_up(authed(
            RequestStepUpRequest {
                method: StepUpMethod::Unspecified as i32,
            },
            &session,
        ))
        .await
        .unwrap()
        .into_inner()
        .allowed_methods;
    assert_eq!(offered, [StepUpMethod::Totp as i32]);
}

/// A level only a passkey reaches is refused by the missing capability; one
/// TOTP reaches keeps its own answer.
#[tokio::test]
async fn an_assurance_only_a_passkey_reaches_names_the_missing_capability() {
    let mut policy = SecurityPolicy::ce_default();
    policy.auth.min_acr = AuthLevel::Elevated;
    policy.enforcement.mode = EnforcementMode::Hard;
    let (svc, _) = services(&policy).await;
    assert_not_configured(&sign_in(&svc).await.unwrap_err());

    policy.auth.min_acr = AuthLevel::Standard;
    let (svc, _) = services(&policy).await;
    let pending = sign_in(&svc).await.expect("TOTP may be enrolled");
    assert_eq!(
        pending.into_inner().enrollable_factors,
        [StepUpMethod::Totp as i32]
    );
}
