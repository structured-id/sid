// SPDX-License-Identifier: AGPL-3.0-only
//! Passkey sign-in with a software authenticator: what a successful assertion
//! records on the stored credential, which credentials may sign in, and how a
//! discoverable assertion finds its account only through the stored
//! user-handle association.

use crate::common;

use common::TestServices;
use common::mock_storage::MockStorage;
use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
use sid_core::models::{AuditEntry, Credential, CredentialType, Principal, PrincipalType, Profile};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use tonic::{Request, Status};

const ORIGIN: &str = "https://sid.example.com";
const RP: &str = "sid.example.com";
const EMAIL: &str = "passkey@sid.example.com";

/// `msg` as one new command of `bearer`'s (a method that promises a safe
/// retry takes an operation key).
fn authed<T>(msg: T, bearer: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    common::name_new_command(req.metadata_mut());
    req
}

/// Register a passkey on `key` for `profile`, from a fresh session strong
/// enough to add one next to an existing passkey.
async fn register(svc: &TestServices, profile: &Profile, key: &mut SoftAuthenticator) {
    let session = common::authenticated_session(profile, sid_core::models::AuthLevel::Standard, 0);
    let bearer = common::stored_session_token(svc, profile, session).await;
    let start = svc
        .auth
        .web_authn_registration_start(authed(Default::default(), &bearer))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(start.challenge, common::challenge_of(&start.options));
    svc.auth
        .web_authn_registration_finish(authed(
            WebAuthnRegistrationFinishRequest {
                credential: key.register(&start.options),
                ..Default::default()
            },
            &bearer,
        ))
        .await
        .unwrap();
}

/// An account whose email principal signs in with one registered passkey.
async fn account_with_passkey() -> (TestServices, Profile, SoftAuthenticator) {
    let profile = Profile::new(Some("passkey_user"));
    let svc = TestServices::new(MockStorage::new().with_profile(profile.clone()));
    svc.storage
        .save_principal(
            &Principal::new(profile.id, PrincipalType::Email, EMAIL),
            AuditEntry::system("test", "principal").into(),
        )
        .await
        .unwrap();
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    register(&svc, &profile, &mut key).await;
    (svc, profile, key)
}

async fn login(
    svc: &TestServices,
    key: &mut SoftAuthenticator,
) -> Result<WebAuthnAuthenticationFinishResponse, Status> {
    let start = svc
        .auth
        .web_authn_authentication_start(Request::new(WebAuthnAuthenticationStartRequest {
            principal: Some(EMAIL.to_string()),
        }))
        .await?
        .into_inner();
    svc.auth
        .web_authn_authentication_finish(Request::new(WebAuthnAuthenticationFinishRequest {
            credential: key.assert(&start.options),
        }))
        .await
        .map(|r| r.into_inner())
}

/// A sign-in that names no account: the browser picks a discoverable
/// credential and returns its user handle.
async fn discoverable_login(
    svc: &TestServices,
    key: &mut SoftAuthenticator,
) -> Result<WebAuthnAuthenticationFinishResponse, Status> {
    let start = svc
        .auth
        .web_authn_authentication_start(Request::new(WebAuthnAuthenticationStartRequest {
            principal: None,
        }))
        .await?
        .into_inner();
    svc.auth
        .web_authn_authentication_finish(Request::new(WebAuthnAuthenticationFinishRequest {
            credential: key.assert(&start.options),
        }))
        .await
        .map(|r| r.into_inner())
}

async fn passkeys(svc: &TestServices, profile: &Profile) -> Vec<Credential> {
    svc.storage
        .get_credentials_by_profile(profile.id, Some(CredentialType::WebAuthn))
        .await
        .unwrap()
}

async fn passkey(svc: &TestServices, profile: &Profile) -> Credential {
    let mut creds = passkeys(svc, profile).await;
    assert_eq!(creds.len(), 1);
    creds.remove(0)
}

async fn signed_in_profile(
    svc: &TestServices,
    signed_in: &WebAuthnAuthenticationFinishResponse,
) -> sid_core::models::ProfileId {
    let id = sid_ids_proto::required(signed_in.session_id.as_ref()).unwrap();
    svc.storage
        .get_session(id)
        .await
        .unwrap()
        .unwrap()
        .profile_id
}

/// A native passkey sign-in proving the application key over the bytes of the
/// ceremony's challenge gets a refresh generation, in both the identifier and
/// the discoverable flow; the start answers the same bytes its options carry.
/// A proof over anything else, the challenge's Base64URL text included, is
/// refused before the ceremony is consumed: the same assertion then completes
/// with the right proof. Bug prevented: a start answering the text as if it
/// were the challenge, and a finish refusing a proof over the real bytes.
#[tokio::test]
async fn a_passkey_sign_in_proving_its_key_gets_a_refresh_generation() {
    use base64::Engine as _;
    use common::native_client::{Binds, generation, proof, rpc_uri, with_proof};
    let (svc, _profile, mut key) = account_with_passkey().await;
    for principal in [Some(EMAIL.to_string()), None] {
        let start = svc
            .auth
            .web_authn_authentication_start(Request::new(WebAuthnAuthenticationStartRequest {
                principal,
            }))
            .await
            .unwrap()
            .into_inner();
        let finish = WebAuthnAuthenticationFinishRequest {
            credential: key.assert(&start.options),
        };
        let finish_with = |reference: &[u8]| {
            with_proof(
                finish.clone(),
                &proof(
                    &rpc_uri("WebAuthnAuthenticationFinish"),
                    Binds::Ceremony(reference),
                ),
            )
        };
        let challenge = common::challenge_of(&start.options);
        let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&challenge);
        for other in [&b"another ceremony"[..], text.as_bytes()] {
            let refused = svc
                .auth
                .web_authn_authentication_finish(finish_with(other))
                .await
                .unwrap_err();
            assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        }

        assert_eq!(start.challenge, challenge);
        let signed_in = svc
            .auth
            .web_authn_authentication_finish(finish_with(&challenge))
            .await
            .expect("signed in");
        let set = generation(&signed_in).expect("a refresh generation");
        assert_eq!(set.refresh_credentials.len(), 2);
    }
}

/// Each sign-in stores the authenticator's signature counter and when the
/// credential was used; without it the counter check compares against the
/// registration value forever and a cloned authenticator is never noticed.
#[tokio::test]
async fn test_login_records_counter_and_last_use() {
    let (svc, profile, mut key) = account_with_passkey().await;
    let registered = passkey(&svc, &profile).await;

    login(&svc, &mut key).await.unwrap();
    let after_first = passkey(&svc, &profile).await;
    assert_ne!(
        after_first.data.expose(),
        registered.data.expose(),
        "the counter of the assertion was not stored"
    );
    assert!(after_first.last_used_at.is_some(), "last use not recorded");

    login(&svc, &mut key).await.unwrap();
    assert_ne!(
        passkey(&svc, &profile).await.data.expose(),
        after_first.data.expose()
    );
}

async fn session_amr(
    svc: &TestServices,
    signed_in: &WebAuthnAuthenticationFinishResponse,
) -> Vec<String> {
    let id = sid_ids_proto::required(signed_in.session_id.as_ref()).unwrap();
    svc.storage.get_session(id).await.unwrap().unwrap().amr
}

fn amr(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

/// A passkey is recorded as a hardware-bound key (`hwk`, RFC 8176 §2) only
/// with evidence that it is one; a synced passkey is a software-secured key
/// (`swk`), so a site that requires `hwk` is not satisfied by it. The
/// authenticator verified the user, which SID records as `mfa` next to proof
/// of possession (`pop`), never as a biometric or PIN method it did not see.
#[tokio::test]
async fn test_synced_passkey_is_swk() {
    let (svc, _profile, mut key) = account_with_passkey().await;
    let signed_in = login(&svc, &mut key).await.unwrap();
    assert_eq!(
        session_amr(&svc, &signed_in).await,
        amr(&["swk", "pop", "mfa"])
    );
}

/// A device-bound key reached over USB is a hardware-secured key (`hwk`).
#[tokio::test]
async fn test_device_bound_usb_passkey_is_hwk() {
    let profile = Profile::new(Some("passkey_user"));
    let svc = TestServices::new(MockStorage::new().with_profile(profile.clone()));
    svc.storage
        .save_principal(
            &Principal::new(profile.id, PrincipalType::Email, EMAIL),
            AuditEntry::system("test", "principal").into(),
        )
        .await
        .unwrap();
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    key.behavior.transports = vec!["usb"];
    key.behavior.backup_eligible = false;
    key.behavior.backed_up = false;
    key.behavior.attachment = "cross-platform";
    register(&svc, &profile, &mut key).await;

    let signed_in = login(&svc, &mut key).await.unwrap();
    assert_eq!(
        session_amr(&svc, &signed_in).await,
        amr(&["hwk", "pop", "mfa"])
    );
}

/// An assertion whose counter is not above the stored one comes from a copy
/// of the key (WebAuthn Level 3 §7.2 step 22): the sign-in is refused.
#[tokio::test]
async fn test_counter_regression_is_refused() {
    let (svc, _profile, mut key) = account_with_passkey().await;
    key.behavior.counter = Some(10);
    login(&svc, &mut key).await.unwrap();
    key.behavior.counter = Some(3);
    let refused = login(&svc, &mut key).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unauthenticated);
}

/// The account keeps a way to sign in: a TOTP next to the only passkey does
/// not make the passkey removable through either RPC.
#[tokio::test]
async fn test_last_passkey_is_not_removed() {
    use sid_proto::sid::v1::identity_service_server::IdentityService;

    let (svc, profile, _key) = account_with_passkey().await;
    let totp = Credential::new(profile.id, CredentialType::Totp, vec![7], None);
    svc.storage
        .create_credential(&totp, AuditEntry::system("test", "totp").into())
        .await
        .unwrap();
    let only = passkey(&svc, &profile).await;
    // Signed in with the passkey: enough to remove it, were it not the last.
    let session = common::authenticated_session(&profile, sid_core::models::AuthLevel::Standard, 0);
    let bearer = common::stored_session_token(&svc, &profile, session).await;

    let refused = svc
        .identity
        .revoke_credential(authed(
            RevokeCredentialRequest {
                credential_id: Some(common::wire_credential_id(only.id)),
            },
            &bearer,
        ))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert!(passkey(&svc, &profile).await.status.is_active());

    // The TOTP itself can go.
    svc.identity
        .revoke_credential(authed(
            RevokeCredentialRequest {
                credential_id: Some(common::wire_credential_id(totp.id)),
            },
            &bearer,
        ))
        .await
        .unwrap();
}

/// What is tested: the owner removes its only passkey. The next listing of
/// its own sign-in methods, which names no Profile, and an administrator's
/// name the password alone; the owner is offered a passkey again as the
/// policy says and may register one from a password session. The record of
/// the removed passkey is kept.
/// Bug prevented: the removed passkey stayed listed with nothing telling it
/// apart, so the owner's security page showed it, counted it into the
/// account's protection and offered to remove it again.
#[tokio::test]
async fn a_removed_passkey_is_gone_for_its_owner() {
    use sid_core::models::AuthLevel;
    use sid_proto::sid::v1::identity_service_server::IdentityService;

    let (svc, profile, mut key) = account_with_passkey().await;
    let mut password = Credential::new(profile.id, CredentialType::Opaque, vec![7], None);
    password.opaque_curve = Some(sid_plugin::crypto::CurveId::P256 as u8);
    svc.storage
        .create_credential(&password, AuditEntry::system("test", "password").into())
        .await
        .unwrap();
    let removed = passkey(&svc, &profile).await;
    let session = common::authenticated_session(&profile, AuthLevel::Standard, 0);
    let owner = common::stored_session_token(&svc, &profile, session).await;
    let listed = async |profile_id, bearer: &str| {
        svc.identity
            .list_credentials(authed(ListCredentialsRequest { profile_id }, bearer))
            .await
            .unwrap()
            .into_inner()
            .credentials
            .into_iter()
            .map(|c| c.id.unwrap())
            .collect::<Vec<_>>()
    };
    let prompt = async |bearer: &str| {
        svc.identity
            .get_passkey_prompt_state(authed(GetPasskeyPromptStateRequest {}, bearer))
            .await
            .unwrap()
            .into_inner()
            .state
            .unwrap()
    };
    assert_eq!(listed(None, &owner).await.len(), 2);
    assert!(prompt(&owner).await.has_passkey);

    svc.identity
        .revoke_credential(authed(
            RevokeCredentialRequest {
                credential_id: Some(common::wire_credential_id(removed.id)),
            },
            &owner,
        ))
        .await
        .unwrap();

    let mut session = common::authenticated_session(&profile, AuthLevel::Basic, 0);
    session.amr = amr(&["pwd"]);
    let owner = common::stored_session_token(&svc, &profile, session).await;
    let left = [common::wire_credential_id(password.id)];
    assert_eq!(listed(None, &owner).await, left);
    let admin = common::administrator_token(&svc.jwt, svc.storage.as_ref()).await;
    assert_eq!(listed(Some(profile.id.into()), &admin).await, left);
    let offered = prompt(&owner).await;
    assert!(!offered.has_passkey);
    assert_eq!(offered.decision, "banner");
    let start = svc
        .auth
        .web_authn_registration_start(authed(Default::default(), &owner))
        .await
        .unwrap()
        .into_inner();
    svc.auth
        .web_authn_registration_finish(authed(
            WebAuthnRegistrationFinishRequest {
                credential: key.register(&start.options),
                ..Default::default()
            },
            &owner,
        ))
        .await
        .unwrap();
    assert_eq!(listed(None, &owner).await.len(), 2);

    let kept = svc.storage.get_credential(removed.id).await.unwrap();
    assert!(!kept.expect("the record is kept").status.is_active());
}

/// A revoked passkey no longer signs in, by identifier or discoverable.
#[tokio::test]
async fn test_revoked_passkey_cannot_sign_in() {
    let (svc, profile, mut key) = account_with_passkey().await;
    let mut stored = passkey(&svc, &profile).await;
    stored.status = sid_core::models::credential::CredentialStatus::Revoked;
    svc.mock_storage.set_credential(&stored);

    assert!(
        login(&svc, &mut key).await.is_err(),
        "a revoked passkey signed in"
    );
    assert!(
        discoverable_login(&svc, &mut key).await.is_err(),
        "a revoked passkey signed in"
    );
}

/// The host's login requirements: `otp` on top of whatever the first factor
/// gives.
struct RequiresOtp;

#[async_trait::async_trait]
impl sid_authn::login_policy::LoginPolicySource for RequiresOtp {
    async fn requirements(
        &self,
        _client_id: Option<&str>,
    ) -> Result<
        sid_authn::login_policy::LoginRequirements,
        sid_authn::login_policy::LoginPolicyUnavailable,
    > {
        Ok(sid_authn::login_policy::LoginRequirements {
            min_acr: sid_core::models::AuthLevel::Basic,
            required_amr: ["otp".to_string()].into(),
            max_authentication_age: None,
            enforcement: sid_core::models::security_policy::EnforcementMode::Hard,
            new_device: sid_authn::anomaly::RuleReaction::StepUp,
            fence: None,
            mfa: sid_core::models::security_policy::MfaEnforcement::Optional,
            passkey_satisfies_mfa: true,
            account_protection: sid_core::models::AuthLevel::Basic,
            passkey_enrollment: false,
        })
    }
}

/// A passkey sign-in owing its second factor completes nothing once that
/// passkey is revoked: the completion is fenced by the asserting key, as the
/// password's is by the password. Before, no proof of the passkey was kept and
/// the revoked first factor still signed in.
#[tokio::test]
async fn a_passkey_revoked_before_the_second_factor_signs_nobody_in() {
    let profile = Profile::new(Some("passkey_user"));
    let svc = TestServices::with_login_policy(
        MockStorage::new().with_profile(profile.clone()),
        std::sync::Arc::new(RequiresOtp),
    );
    svc.storage
        .save_principal(
            &Principal::new(profile.id, PrincipalType::Email, EMAIL),
            AuditEntry::system("test", "principal").into(),
        )
        .await
        .unwrap();
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    register(&svc, &profile, &mut key).await;
    let seed = sid_authn::generate_secret();
    svc.storage
        .create_credential(
            &Credential::new(
                profile.id,
                CredentialType::Totp,
                sid_core::models::CredentialData::new(
                    common::sealed_totp_seed(profile.id, &seed).await,
                ),
                None,
            ),
            AuditEntry::system("test", "totp").into(),
        )
        .await
        .unwrap();

    let start = svc
        .auth
        .web_authn_authentication_start(Request::new(WebAuthnAuthenticationStartRequest {
            principal: Some(EMAIL.to_string()),
        }))
        .await
        .unwrap()
        .into_inner();
    let first = svc
        .auth
        .web_authn_authentication_finish(Request::new(WebAuthnAuthenticationFinishRequest {
            credential: key.assert(&start.options),
        }))
        .await
        .expect("the pending context");
    let pending_token = common::opaque_client::bearer(&first);
    assert_eq!(
        first.into_inner().second_factors,
        [StepUpMethod::Totp as i32]
    );

    let mut stored = passkey(&svc, &profile).await;
    stored.status = sid_core::models::credential::CredentialStatus::Revoked;
    svc.mock_storage.set_credential(&stored);

    let refused = svc
        .auth
        .verify_totp(authed(
            VerifyTotpRequest {
                code: sid_authn::generate_current_totp(&seed),
            },
            &pending_token,
        ))
        .await
        .expect_err("a revoked first factor completes nothing");
    assert_eq!(refused.code(), tonic::Code::Unauthenticated, "{refused:?}");
}

/// A discoverable passkey signs in its own profile, found through the user
/// handle association at this RP.
#[tokio::test]
async fn test_discoverable_login_finds_the_profile() {
    let (svc, profile, mut key) = account_with_passkey().await;
    let signed_in = discoverable_login(&svc, &mut key).await.unwrap();
    assert_eq!(signed_in_profile(&svc, &signed_in).await, profile.id);
}

/// A returned handle no account holds authenticates nobody and creates no
/// association; another account's handle with this credential is refused.
#[tokio::test]
async fn test_discoverable_login_refuses_unknown_or_other_handles() {
    let (svc, _profile, mut key) = account_with_passkey().await;
    key.behavior.user_handle = Some(vec![0xee; 16]);
    let refused = discoverable_login(&svc, &mut key).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unauthenticated);
    assert_eq!(
        svc.storage
            .get_profile_by_webauthn_user_handle(
                RP,
                sid_core::models::WebAuthnUserHandle([0xee; 16])
            )
            .await
            .unwrap(),
        None
    );

    // A second account with its own passkey: its handle is real, but this
    // credential is not its.
    let other = Profile::new(Some("other_user"));
    svc.storage
        .create_profile(&other, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let mut other_key = SoftAuthenticator::new(ORIGIN, RP);
    register(&svc, &other, &mut other_key).await;
    key.behavior.user_handle = Some(other_key.credentials[0].user_handle.clone());
    let refused = discoverable_login(&svc, &mut key).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unauthenticated);
}

/// A second account on `svc` signing in by `email`, without a passkey.
async fn keyless_account(svc: &TestServices, username: &str, email: &str) -> Profile {
    let profile = Profile::new(Some(username));
    svc.storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    svc.storage
        .save_principal(
            &Principal::new(profile.id, PrincipalType::Email, email),
            AuditEntry::system("test", "principal").into(),
        )
        .await
        .unwrap();
    profile
}

/// The public request options of a named start, without the challenge.
async fn named_start(svc: &TestServices, login: &str) -> Result<serde_json::Value, Status> {
    let start = svc
        .auth
        .web_authn_authentication_start(Request::new(WebAuthnAuthenticationStartRequest {
            principal: Some(login.to_string()),
        }))
        .await?
        .into_inner();
    Ok(serde_json::from_slice(&start.options).unwrap())
}

/// What is tested: a public start for a login with a passkey, a login whose
/// account has none and a login no account holds answers alike: discoverable
/// request options with a fresh challenge and no credential list. Bug
/// prevented: the start looked the login up, listed the account's passkeys
/// and refused the other two, telling anyone which logins exist and which
/// have keys before any proof.
#[tokio::test]
async fn a_public_start_reveals_nothing_about_the_login() {
    let (svc, _profile, _key) = account_with_passkey().await;
    let keyless = "keyless@sid.example.com";
    keyless_account(&svc, "keyless_user", keyless).await;
    let mut challenges = std::collections::HashSet::new();
    let mut shapes = Vec::new();
    for login in [EMAIL, keyless, "nobody@sid.example.com"] {
        let mut options = named_start(&svc, login)
            .await
            .unwrap_or_else(|e| panic!("start for {login}: {e:?}"));
        let request = &mut options["publicKey"];
        let listed = request
            .get("allowCredentials")
            .and_then(|l| l.as_array())
            .map_or(0, Vec::len);
        assert_eq!(listed, 0, "credentials listed for {login}");
        let challenge = request["challenge"].take();
        assert!(
            challenges.insert(challenge.to_string()),
            "a fresh challenge"
        );
        shapes.push(options);
    }
    assert!(shapes.windows(2).all(|w| w[0] == w[1]), "{shapes:?}");
}

/// What is tested: a sign-in started for one login finishes only for that
/// login's account. Another account's real assertion, which the browser
/// offers for the discoverable request, is refused like an invalid proof and
/// that account gets no session. Bug prevented: the finish chose the account
/// from a login sent with it, so a request without one signed in whoever the
/// asserting key belonged to.
#[tokio::test]
async fn a_named_sign_in_finishes_only_for_its_login() {
    let (svc, _profile, _key) = account_with_passkey().await;
    let other_email = "other@sid.example.com";
    let other = keyless_account(&svc, "other_user", other_email).await;
    let mut other_key = SoftAuthenticator::new(ORIGIN, RP);
    register(&svc, &other, &mut other_key).await;
    let before = svc.storage.list_sessions(&other.id).await.unwrap().len();

    let options = named_start(&svc, EMAIL).await.unwrap();
    let refused = svc
        .auth
        .web_authn_authentication_finish(Request::new(WebAuthnAuthenticationFinishRequest {
            credential: other_key.assert(&serde_json::to_vec(&options).unwrap()),
        }))
        .await
        .expect_err("another account's key for this login");
    assert_eq!(
        common::error_reason(&refused).as_deref(),
        Some("AUTHENTICATION_FAILED"),
        "{refused:?}"
    );
    assert_eq!(
        svc.storage.list_sessions(&other.id).await.unwrap().len(),
        before,
        "the other account signed in"
    );
}

/// Every passkey of a profile carries the same user handle, and two
/// profiles never share one.
#[tokio::test]
async fn test_user_handle_is_one_per_profile() {
    let (svc, profile, key) = account_with_passkey().await;
    let mut second = SoftAuthenticator::new(ORIGIN, RP);
    register(&svc, &profile, &mut second).await;
    assert_eq!(passkeys(&svc, &profile).await.len(), 2);
    assert_eq!(
        key.credentials[0].user_handle,
        second.credentials[0].user_handle
    );
    assert_ne!(
        key.credentials[0].user_handle,
        profile.id.into_uuid().as_bytes().to_vec(),
        "the handle is not the profile id"
    );

    let other = Profile::new(Some("other_user"));
    svc.storage
        .create_profile(&other, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    let mut other_key = SoftAuthenticator::new(ORIGIN, RP);
    register(&svc, &other, &mut other_key).await;
    assert_ne!(
        key.credentials[0].user_handle,
        other_key.credentials[0].user_handle
    );
}

/// Two enrollments started concurrently for one profile get the same user
/// handle.
#[tokio::test]
async fn test_concurrent_enrollments_share_the_handle() {
    let profile = Profile::new(Some("passkey_user"));
    let svc = TestServices::new(MockStorage::new().with_profile(profile.clone()));
    let bearer = common::fresh_token(&svc, &profile).await;
    let (a, b) = tokio::join!(
        svc.auth
            .web_authn_registration_start(authed(Default::default(), &bearer)),
        svc.auth
            .web_authn_registration_start(authed(Default::default(), &bearer)),
    );
    let user_id = |options: &[u8]| {
        let options: serde_json::Value = serde_json::from_slice(options).unwrap();
        options["publicKey"]["user"]["id"].clone()
    };
    assert_eq!(
        user_id(&a.unwrap().into_inner().options),
        user_id(&b.unwrap().into_inner().options)
    );
}
