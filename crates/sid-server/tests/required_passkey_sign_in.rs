// SPDX-License-Identifier: AGPL-3.0-only
//! A sign-in under a policy requiring the account to hold a passkey before a
//! full session: an account without one registers it within the pending
//! sign-in, after the factors the requirements ask, and that registration
//! completes the sign-in once. The registration is never a level of its own.

use crate::common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::TestServices;
use common::mock_storage::MockStorage;
use common::opaque_client::{bearer, register, start_login};
use sid_authn::login_policy::{LoginPolicySource, LoginPolicyUnavailable, LoginRequirements};
use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
use sid_core::models::security_policy::EnforcementMode;
use sid_core::models::session::AuthLevel;
use sid_core::models::{AuditEntry, Credential, CredentialData, CredentialType, ProfileId};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::*;
use tonic::{Code, Request, Response, Status};
use tonic_types::StatusExt;

const PRINCIPAL: &str = "required-passkey@sid.example.com";
const PASSWORD: &[u8] = b"required-passkey-password-2026";
const ORIGIN: &str = "https://sid.example.com";
const RP: &str = "sid.example.com";

/// The host policy, changed by the test.
struct HostPolicy(
    Mutex<LoginRequirements>,
    Mutex<Option<(usize, LoginRequirements)>>,
);

impl HostPolicy {
    /// The next `reads` requirement reads answer as now, every later one
    /// `then`: a policy change committed between two reads of one request.
    fn change_after(&self, reads: usize, then: LoginRequirements) {
        *self.1.lock().unwrap() = Some((reads, then));
    }
}

#[async_trait]
impl LoginPolicySource for HostPolicy {
    async fn requirements(
        &self,
        _client_id: Option<&str>,
    ) -> Result<LoginRequirements, LoginPolicyUnavailable> {
        let mut pending = self.1.lock().unwrap();
        match pending.take() {
            Some((0, then)) => *self.0.lock().unwrap() = then,
            Some((reads, then)) => *pending = Some((reads - 1, then)),
            None => {}
        }
        Ok(self.0.lock().unwrap().clone())
    }
}

/// Requirements of a basic level with `amr`, owing a passkey when `passkey`.
fn requiring(amr: &[&str], passkey: bool) -> LoginRequirements {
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
        passkey_enrollment: passkey,
    }
}

/// Services with one registered account under `requirements`; with `totp`,
/// the account has an enrolled authenticator of that seed.
async fn services(
    requirements: LoginRequirements,
    totp: Option<&[u8]>,
) -> (TestServices, Arc<HostPolicy>, ProfileId) {
    let policy = Arc::new(HostPolicy(
        Mutex::new(requiring(&[], false)),
        Mutex::new(None),
    ));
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
    *policy.0.lock().unwrap() = requirements;
    (svc, policy, profile)
}

/// A native password sign-in.
async fn sign_in(svc: &TestServices) -> Result<Response<OpaqueLoginFinishResponse>, Status> {
    let finish = start_login(svc, PRINCIPAL, PASSWORD).await;
    svc.auth.opaque_login_finish(Request::new(finish)).await
}

/// The installation's own pages: its sign-in page.
struct SignInPage;

#[async_trait]
impl sid_infra::authn::access::AdmittedOrigins for SignInPage {
    async fn admits(&self, origin: &str) -> bool {
        origin == common::SIGN_IN_ORIGIN
    }
}

/// The auth service behind the access guard as the server runs it, on a
/// loopback port, and a client of it: every call here passes the guard.
async fn guarded(
    svc: &TestServices,
) -> sid_proto::sid::v1::auth_service_client::AuthServiceClient<tonic::transport::Channel> {
    guarded_at(svc, None).await
}

/// [`guarded`], admitting calls by the maintenance level `projection` holds.
async fn guarded_at(
    svc: &TestServices,
    projection: Option<Arc<sid_infra::authn::access::MaintenanceProjection>>,
) -> sid_proto::sid::v1::auth_service_client::AuthServiceClient<tonic::transport::Channel> {
    use sid_infra::authn::access::{Access, AccessRules, BrowserSessions};
    use sid_proto::sid::v1::auth_service_server::AuthServiceServer;
    let rules = AccessRules::from_descriptors(sid_proto::FILE_DESCRIPTOR_SET).unwrap();
    // As the server wires it: the sign-in page's cookie is known to the guard.
    let access = Access::new(
        Arc::new(rules),
        svc.jwt.shared_verifier(),
        svc.revocation_cache.clone(),
        svc.storage.clone(),
        svc.revocation_cache.clone(),
    )
    .with_browser_sessions(BrowserSessions {
        cookie: svc.auth.browser_cookie().clone(),
        origins: Arc::new(SignInPage),
    });
    let access = Arc::new(match projection {
        Some(projection) => access.with_maintenance(projection),
        None => access,
    });
    let service = access
        .guard(AuthServiceServer::from_arc(svc.auth.clone()))
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    sid_proto::sid::v1::auth_service_client::AuthServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap()
}

type Client = sid_proto::sid::v1::auth_service_client::AuthServiceClient<tonic::transport::Channel>;

/// `message` presenting the pending context `token`, nothing else: the
/// guard decides it is a step of that pending sign-in.
fn pending_step<T>(token: &str, message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    request
}

/// Register a passkey on `key` within the pending sign-in `token`, through
/// the guard.
async fn register_within(
    client: &mut Client,
    token: &str,
    key: &mut SoftAuthenticator,
) -> Result<Response<WebAuthnRegistrationFinishResponse>, Status> {
    let start = client
        .web_authn_registration_start(pending_step(token, Default::default()))
        .await?
        .into_inner();
    client
        .web_authn_registration_finish(pending_step(
            token,
            WebAuthnRegistrationFinishRequest {
                credential: key.register(&start.options),
                ..Default::default()
            },
        ))
        .await
}

/// The account's active passkeys.
async fn passkeys(svc: &TestServices, profile: ProfileId) -> usize {
    svc.storage
        .get_credentials_by_profile(profile, Some(CredentialType::WebAuthn))
        .await
        .unwrap()
        .iter()
        .filter(|c| c.status.is_active())
        .count()
}

/// A policy asking a second factor too: the factor comes first and answers
/// with the registration as the next step, its proof kept; the registration
/// then completes the sign-in at the factor's level, without the factor
/// given again.
#[tokio::test]
async fn the_required_factor_comes_first_and_the_registration_completes() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(requiring(&["otp"], true), Some(&seed)).await;
    let mut client = guarded(&svc).await;

    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    assert_eq!(
        first.into_inner().second_factors,
        [StepUpMethod::Totp as i32]
    );

    // The registration is not owed yet: the factor is.
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let early = client
        .web_authn_registration_start(pending_step(&pending_token, Default::default()))
        .await
        .unwrap_err();
    assert_eq!(early.code(), Code::FailedPrecondition);

    let mut verify = Request::new(VerifyTotpRequest {
        code: sid_authn::generate_current_totp(&seed),
    });
    verify.metadata_mut().insert(
        "authorization",
        format!("Bearer {pending_token}").parse().unwrap(),
    );
    let verified = svc
        .auth
        .verify_totp(verify)
        .await
        .expect("the code is verified")
        .into_inner();
    assert!(verified.verified);
    assert!(
        verified.session_id.is_none(),
        "no session before the passkey"
    );
    assert_eq!(verified.enrollable_factors, [StepUpMethod::Webauthn as i32]);

    let completed = register_within(&mut client, &pending_token, &mut key)
        .await
        .expect("the registration completes the sign-in")
        .into_inner();
    let session_id = sid_ids_proto::required(completed.session_id.as_ref()).unwrap();
    let session = svc.storage.get_session(session_id).await.unwrap().unwrap();
    // The registration adds no method and no level of its own.
    assert_eq!(session.amr, vec!["pwd".to_string(), "otp".to_string()]);
    assert_eq!(session.assurance_level, AuthLevel::Standard);
    assert!(completed.expires_in.is_some());
    assert_eq!(passkeys(&svc, profile).await, 1);
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);

    // The same Finish again, its answer lost: the same session, and no
    // second passkey.
    let again = client
        .web_authn_registration_finish(pending_step(
            &pending_token,
            WebAuthnRegistrationFinishRequest {
                credential: Vec::new(),
                ..Default::default()
            },
        ))
        .await
        .expect("the completed sign-in is delivered again")
        .into_inner();
    assert_eq!(
        sid_ids_proto::required(again.session_id.as_ref()).unwrap(),
        session_id
    );
    assert!(again.credential_id.is_none());
    assert_eq!(passkeys(&svc, profile).await, 1);
}

/// A factor verified and kept with the context proves the sign-in only while
/// it still holds: the authenticator removed before the registration that
/// completes the sign-in leaves no session and no passkey from it.
/// Bug prevented: a sign-in completed on a second factor the account no
/// longer held, minutes after its verification.
#[tokio::test]
async fn a_kept_factor_revoked_before_the_registration_completes_nothing() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(requiring(&["otp"], true), Some(&seed)).await;
    let mut client = guarded(&svc).await;

    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    let mut verify = Request::new(VerifyTotpRequest {
        code: sid_authn::generate_current_totp(&seed),
    });
    verify.metadata_mut().insert(
        "authorization",
        format!("Bearer {pending_token}").parse().unwrap(),
    );
    let verified = svc
        .auth
        .verify_totp(verify)
        .await
        .expect("the code is verified")
        .into_inner();
    assert!(verified.session_id.is_none(), "the passkey is owed");

    // The authenticator is removed while the registration is under way.
    let mut totp = svc
        .storage
        .get_credentials_by_profile(profile, Some(CredentialType::Totp))
        .await
        .unwrap()
        .remove(0);
    totp.status = sid_core::models::credential::CredentialStatus::Revoked;
    svc.mock_storage.set_credential(&totp);

    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let refused = register_within(&mut client, &pending_token, &mut key)
        .await
        .expect_err("the kept factor no longer holds");
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    // Only the pending context itself: no session came of it.
    let sessions = svc.storage.list_sessions(&profile).await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert!(sessions[0].awaits_second_factor());
    assert_eq!(passkeys(&svc, profile).await, 0, "nothing was bound");
}

/// The kept factor revoked between the registration's Start and its Finish:
/// the Finish is refused as unauthenticated, as the Start would be, binds no
/// passkey and gives no session. Bug prevented: a revoked factor answered as
/// "no registration owed", hiding that the sign-in's proof no longer holds.
#[tokio::test]
async fn a_kept_factor_revoked_after_the_start_completes_nothing() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(requiring(&["otp"], true), Some(&seed)).await;
    let mut client = guarded(&svc).await;

    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    let mut verify = Request::new(VerifyTotpRequest {
        code: sid_authn::generate_current_totp(&seed),
    });
    verify.metadata_mut().insert(
        "authorization",
        format!("Bearer {pending_token}").parse().unwrap(),
    );
    svc.auth
        .verify_totp(verify)
        .await
        .expect("the code is verified");

    let start = client
        .web_authn_registration_start(pending_step(&pending_token, Default::default()))
        .await
        .expect("the registration starts while the factor holds")
        .into_inner();
    let mut totp = svc
        .storage
        .get_credentials_by_profile(profile, Some(CredentialType::Totp))
        .await
        .unwrap()
        .remove(0);
    totp.status = sid_core::models::credential::CredentialStatus::Revoked;
    svc.mock_storage.set_credential(&totp);

    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let refused = client
        .web_authn_registration_finish(pending_step(
            &pending_token,
            WebAuthnRegistrationFinishRequest {
                credential: key.register(&start.options),
                ..Default::default()
            },
        ))
        .await
        .expect_err("the kept factor no longer holds");
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    let sessions = svc.storage.list_sessions(&profile).await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert!(sessions[0].awaits_second_factor());
    assert_eq!(passkeys(&svc, profile).await, 0, "nothing was bound");
}

/// A pending sign-in that verified its TOTP and owes a passkey, with `upset`
/// committed to the credential of `kind` at the very write of the passkey,
/// after every check before it: the refusal and what is left.
async fn registration_upset_at_the_write(
    kind: CredentialType,
    upset: common::mock_storage::Upset,
) -> (Status, usize, Vec<sid_core::models::Session>) {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(requiring(&["otp"], true), Some(&seed)).await;
    let mut client = guarded(&svc).await;

    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    let mut verify = Request::new(VerifyTotpRequest {
        code: sid_authn::generate_current_totp(&seed),
    });
    verify.metadata_mut().insert(
        "authorization",
        format!("Bearer {pending_token}").parse().unwrap(),
    );
    svc.auth
        .verify_totp(verify)
        .await
        .expect("the code is verified");

    let upset_credential = svc
        .storage
        .get_credentials_by_profile(profile, Some(kind))
        .await
        .unwrap()
        .remove(0);
    svc.mock_storage
        .upset_before_next_passkey_write(upset_credential.id, upset);
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let refused = register_within(&mut client, &pending_token, &mut key)
        .await
        .expect_err("the proof changed at the write");
    (
        refused,
        passkeys(&svc, profile).await,
        svc.storage.list_sessions(&profile).await.unwrap(),
    )
}

/// The kept TOTP revoked at the very write of the passkey: the write is the
/// completion's, which holds the kept factor as it proved, so no passkey is
/// stored and no session given. Bug prevented: an active passkey stored on
/// the strength of an authenticator removed just before the write.
#[tokio::test]
async fn a_kept_factor_revoked_at_the_write_binds_nothing() {
    let (refused, passkeys, sessions) =
        registration_upset_at_the_write(CredentialType::Totp, common::mock_storage::Upset::Revoke)
            .await;
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    assert_eq!(passkeys, 0, "nothing was bound");
    assert_eq!(sessions.len(), 1);
    assert!(sessions[0].awaits_second_factor());
}

/// The password the first factor proved replaced at the very write of the
/// passkey, a TOTP kept beside it: the completion holds the first factor as
/// it proved too, so no passkey is stored and no session given. Bug
/// prevented: a passkey bound on the strength of a password changed (by a
/// password change that did not end the pending sign-in) after the checks.
#[tokio::test]
async fn a_password_replaced_at_the_write_binds_nothing() {
    let (refused, passkeys, sessions) = registration_upset_at_the_write(
        CredentialType::Opaque,
        common::mock_storage::Upset::Replace,
    )
    .await;
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    assert_eq!(passkeys, 0, "nothing was bound");
    // The pending context ends with its first factor's proof; no session of
    // the account signs anyone in.
    assert!(
        sessions.iter().all(|s| s.awaits_second_factor()),
        "a session was given"
    );
}

/// A policy change committed between the Finish's check that only the
/// registration is owed and its completion's decision (the authentication
/// now too old): the decision asks a fresh authentication, not the new
/// passkey's assertion, so nothing is bound and no session given. Bug
/// prevented: any step-up of the completion read as the first passkey's
/// assertion and the passkey stored on an authentication the account no
/// longer accepts.
#[tokio::test]
async fn a_requirement_changed_at_the_decision_binds_nothing() {
    let seed = sid_authn::generate_secret();
    let (svc, policy, profile) = services(requiring(&["otp"], true), Some(&seed)).await;
    let mut client = guarded(&svc).await;

    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    let mut verify = Request::new(VerifyTotpRequest {
        code: sid_authn::generate_current_totp(&seed),
    });
    verify.metadata_mut().insert(
        "authorization",
        format!("Bearer {pending_token}").parse().unwrap(),
    );
    svc.auth
        .verify_totp(verify)
        .await
        .expect("the code is verified");
    let start = client
        .web_authn_registration_start(pending_step(&pending_token, Default::default()))
        .await
        .expect("the registration starts")
        .into_inner();

    // The Finish's own check reads the policy as it was; its decision the
    // policy that now asks an authentication younger than this one.
    let aged = LoginRequirements {
        max_authentication_age: Some(std::time::Duration::ZERO),
        ..requiring(&["otp"], true)
    };
    policy.change_after(1, aged);
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let refused = client
        .web_authn_registration_finish(pending_step(
            &pending_token,
            WebAuthnRegistrationFinishRequest {
                credential: key.register(&start.options),
                ..Default::default()
            },
        ))
        .await
        .expect_err("the authentication is too old now");
    assert_ne!(refused.code(), Code::Ok);
    assert_eq!(passkeys(&svc, profile).await, 0, "nothing was bound");
    let sessions = svc.storage.list_sessions(&profile).await.unwrap();
    assert!(
        sessions.iter().all(|s| s.awaits_second_factor()),
        "a session was given"
    );
}

/// `message` arriving from `ip` on the device `user_agent` names.
fn from_device<T>(ip: &str, user_agent: &str, message: T) -> Request<T> {
    let mut request = Request::new(message);
    request
        .extensions_mut()
        .insert(tonic::transport::server::TcpConnectInfo {
            local_addr: None,
            remote_addr: Some(std::net::SocketAddr::new(ip.parse().unwrap(), 40000)),
        });
    request
        .metadata_mut()
        .insert("user-agent", user_agent.parse().unwrap());
    request
}

/// A new device asks a second factor whatever the requirements; an account
/// without one gets a pending context offering its first enrollment. A
/// registration Finish within that context, with no passkey owed and none
/// registered in it, completes nothing: the anomaly's factor is still owed.
/// Bug prevented: a pending sign-in completed by a registration Finish that
/// registered nothing, skipping the factor the anomaly asked.
#[tokio::test]
async fn a_finish_registering_nothing_skips_no_factor_an_anomaly_asks() {
    let (svc, _policy, profile) = services(requiring(&[], false), None).await;
    let mut client = guarded(&svc).await;
    let known = start_login(&svc, PRINCIPAL, PASSWORD).await;
    svc.auth
        .opaque_login_finish(from_device("198.51.100.23", "known-device", known))
        .await
        .expect("the first device signs in");
    let sessions = svc.mock_storage.sessions_of(profile);

    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let first = svc
        .auth
        .opaque_login_finish(from_device("203.0.113.45", "another-device", finish))
        .await
        .expect("a pending context for the new device");
    let pending_token = bearer(&first);
    assert_eq!(
        first.into_inner().enrollable_factors,
        [StepUpMethod::Totp as i32]
    );

    let refused = client
        .web_authn_registration_finish(pending_step(
            &pending_token,
            WebAuthnRegistrationFinishRequest {
                credential: Vec::new(),
                ..Default::default()
            },
        ))
        .await
        .expect_err("nothing registered completes nothing");
    assert_eq!(refused.code(), Code::FailedPrecondition, "{refused:?}");
    assert_eq!(svc.mock_storage.sessions_of(profile), sessions + 1);
    assert_eq!(passkeys(&svc, profile).await, 0);
}

/// Whether a pending sign-in may enroll the account's first TOTP is judged
/// by the policy in force, not the installation's built-in setting: under a
/// policy where a passkey is no second factor, an account holding only a
/// passkey has no factor that answers the owed one, and its password
/// sign-in enrolls the TOTP. Bug prevented: the built-in "a passkey
/// satisfies MFA" counting the passkey as the account's protection, so the
/// enrollment the policy owed was refused and the sign-in could not finish.
#[tokio::test]
async fn first_enrollment_follows_the_passkey_rule_in_force() {
    let (svc, _policy, profile) = services(
        LoginRequirements {
            passkey_satisfies_mfa: false,
            ..requiring(&["otp"], false)
        },
        None,
    )
    .await;
    svc.storage
        .create_credential(
            &Credential::new(
                profile,
                CredentialType::WebAuthn,
                CredentialData::new(b"the account's passkey".to_vec()),
                Some("Passkey".into()),
            ),
            AuditEntry::system("test", "passkey").into(),
        )
        .await
        .unwrap();
    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    assert_eq!(
        first.into_inner().enrollable_factors,
        [StepUpMethod::Totp as i32]
    );

    svc.auth
        .start_totp_enrollment(pending_step(&pending_token, StartTotpEnrollmentRequest {}))
        .await
        .expect("the owed factor's first enrollment starts");
}

/// A passkey registered for the account in another context after this
/// sign-in began is not this sign-in's registration: a Finish that
/// registers nothing completes nothing, under a policy a password meets that
/// only owed the passkey. Bug prevented: a pending sign-in completed by
/// another context's registration, taken for its own lost Finish.
#[tokio::test]
async fn another_contexts_passkey_completes_no_pending_sign_in() {
    let (svc, _policy, profile) = services(
        LoginRequirements {
            passkey_satisfies_mfa: false,
            ..requiring(&[], true)
        },
        None,
    )
    .await;
    let mut client = guarded(&svc).await;
    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);

    // The account's own session elsewhere registers a passkey meanwhile.
    svc.storage
        .create_credential(
            &Credential::new(
                profile,
                CredentialType::WebAuthn,
                CredentialData::new(b"another context's passkey".to_vec()),
                Some("Elsewhere".into()),
            ),
            AuditEntry::system("test", "passkey").into(),
        )
        .await
        .unwrap();

    let refused = client
        .web_authn_registration_finish(pending_step(
            &pending_token,
            WebAuthnRegistrationFinishRequest {
                credential: Vec::new(),
                ..Default::default()
            },
        ))
        .await
        .expect_err("another context's passkey is no registration of this sign-in");
    assert_eq!(refused.code(), Code::FailedPrecondition, "{refused:?}");
    assert_eq!(
        svc.mock_storage.sessions_of(profile),
        1,
        "only the pending context"
    );
}

/// A sign-in from a new device, under a policy that a password meets but that
/// requires a passkey (one that does not count as a second factor), owes the
/// anomaly rule's step-up first: the passkey registration is refused until a
/// factor answers it, and no session is given. The same sign-in then enrolls
/// and gives its first factor, registers the passkey and completes once, at
/// that factor's level. Bug prevented: a sign-in whose decision owed a
/// step-up registering the passkey straight away, the registration standing
/// in for the factor the rule asked.
#[tokio::test]
async fn an_anomaly_step_up_comes_before_the_required_passkey() {
    let (svc, policy, profile) = services(requiring(&[], false), None).await;
    let mut client = guarded(&svc).await;
    let known = start_login(&svc, PRINCIPAL, PASSWORD).await;
    svc.auth
        .opaque_login_finish(from_device("198.51.100.23", "known-device", known))
        .await
        .expect("the first device signs in");
    *policy.0.lock().unwrap() = LoginRequirements {
        passkey_satisfies_mfa: false,
        ..requiring(&[], true)
    };
    let sessions = svc.mock_storage.sessions_of(profile);

    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let first = svc
        .auth
        .opaque_login_finish(from_device("203.0.113.45", "another-device", finish))
        .await
        .expect("a pending context for the new device");
    let pending_token = bearer(&first);
    assert!(first.into_inner().second_factors.is_empty());

    let early = client
        .web_authn_registration_start(pending_step(&pending_token, Default::default()))
        .await
        .expect_err("the step-up comes before the registration");
    assert_eq!(early.code(), Code::FailedPrecondition, "{early:?}");
    assert_eq!(passkeys(&svc, profile).await, 0);
    assert_eq!(svc.mock_storage.sessions_of(profile), sessions + 1);

    // The first factor, enrolled and given within the same sign-in.
    let seed = svc
        .auth
        .start_totp_enrollment(pending_step(&pending_token, StartTotpEnrollmentRequest {}))
        .await
        .expect("the first enrollment starts")
        .into_inner()
        .shared_secret;
    svc.auth
        .finish_totp_enrollment(pending_step(
            &pending_token,
            FinishTotpEnrollmentRequest {
                code: sid_authn::generate_current_totp(&seed),
            },
        ))
        .await
        .expect("the first enrollment commits");
    let verified = svc
        .auth
        .verify_totp(pending_step(
            &pending_token,
            VerifyTotpRequest {
                code: sid_authn::generate_next_totp(&seed),
            },
        ))
        .await
        .expect("the factor answers the step-up")
        .into_inner();
    assert!(verified.verified && verified.session_id.is_none());
    assert_eq!(verified.enrollable_factors, [StepUpMethod::Webauthn as i32]);

    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let completed = register_within(&mut client, &pending_token, &mut key)
        .await
        .expect("the registration completes the same sign-in")
        .into_inner();
    let session_id = sid_ids_proto::required(completed.session_id.as_ref()).unwrap();
    let session = svc.storage.get_session(session_id).await.unwrap().unwrap();
    assert!(!session.is_provisional);
    assert_eq!(session.assurance_level, AuthLevel::Standard);
    assert_eq!(passkeys(&svc, profile).await, 1);
}

/// The recovery codes `profile` holds unused.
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

/// A recovery code that answers the factor of a sign-in owing a passkey is
/// verified and kept, not spent: the answer names the registration and
/// counts the code as unused. The registration's Finish binds the passkey,
/// spends the code and signs in, in one commit; the same Finish again, its
/// answer lost, receives that session with no second passkey or spend. Bug
/// prevented: a code reported (and spent) before the commit it pays for, or
/// a passkey bound on its strength alone.
#[tokio::test]
async fn a_recovery_code_pays_for_the_passkey_its_completion_binds() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(requiring(&[], true), Some(&seed)).await;
    let codes: Vec<String> = ["AAAA-1111", "BBBB-2222"]
        .iter()
        .map(|code| sid_authn::hash_code(&sid_authn::normalize_code(code)))
        .collect();
    svc.storage
        .create_credential(
            &Credential::new(
                profile,
                CredentialType::Recovery,
                CredentialData::new(serde_json::to_vec(&codes).unwrap()),
                None,
            ),
            AuditEntry::system("test", "recovery").into(),
        )
        .await
        .unwrap();
    let mut client = guarded(&svc).await;
    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);

    let verified = svc
        .auth
        .verify_recovery_code(pending_step(
            &pending_token,
            VerifyRecoveryCodeRequest {
                code: "AAAA-1111".to_string(),
            },
        ))
        .await
        .expect("the code is verified")
        .into_inner();
    assert!(verified.verified && verified.session_id.is_none());
    assert_eq!(verified.enrollable_factors, [StepUpMethod::Webauthn as i32]);
    assert_eq!(verified.remaining_codes, Some(2), "nothing spent yet");
    assert_eq!(codes_left(&svc, profile).await, 2);
    assert_eq!(passkeys(&svc, profile).await, 0);

    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let completed = register_within(&mut client, &pending_token, &mut key)
        .await
        .expect("the registration completes the sign-in")
        .into_inner();
    let session_id = sid_ids_proto::required(completed.session_id.as_ref()).unwrap();
    assert_eq!(codes_left(&svc, profile).await, 1, "spent by the commit");
    assert_eq!(passkeys(&svc, profile).await, 1);
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);

    let again = client
        .web_authn_registration_finish(pending_step(
            &pending_token,
            WebAuthnRegistrationFinishRequest {
                credential: Vec::new(),
                ..Default::default()
            },
        ))
        .await
        .expect("the completed sign-in is delivered again")
        .into_inner();
    assert_eq!(
        sid_ids_proto::required(again.session_id.as_ref()).unwrap(),
        session_id
    );
    assert_eq!(codes_left(&svc, profile).await, 1);
    assert_eq!(passkeys(&svc, profile).await, 1);
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);
}

/// A verification whose answer was lost, repeated with the same code, gets
/// the same next step (the registration) and judges no code again: the
/// factor was kept with the context, a TOTP step is used once, and a retry
/// must not count as a failed sign-in. Bug prevented: a client retrying a
/// successful verification refused and pushed towards lockout.
#[tokio::test]
async fn a_repeated_verification_gets_the_registration_step_again() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, _profile) = services(requiring(&["otp"], true), Some(&seed)).await;
    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    let code = sid_authn::generate_current_totp(&seed);
    let verify = |code: String| {
        let mut request = Request::new(VerifyTotpRequest { code });
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {pending_token}").parse().unwrap(),
        );
        svc.auth.verify_totp(request)
    };

    let verified = verify(code.clone()).await.expect("verified").into_inner();
    assert_eq!(verified.enrollable_factors, [StepUpMethod::Webauthn as i32]);
    let again = verify(code)
        .await
        .expect("the same next step after a lost answer")
        .into_inner();
    assert!(again.verified && again.session_id.is_none());
    assert_eq!(again.enrollable_factors, [StepUpMethod::Webauthn as i32]);
}

/// A sign-in begun with a password replaced since registers no passkey, at
/// the start or the finish of the ceremony: its proof no longer holds, and a
/// passkey of its choosing would stay a way into the account after the
/// password that authorized it was replaced. Bug prevented: a passkey stored
/// by a pending sign-in whose completion is then refused.
#[tokio::test]
async fn a_replaced_password_registers_no_passkey_from_its_older_sign_in() {
    let (svc, _policy, profile) = services(requiring(&[], true), None).await;
    let mut client = guarded(&svc).await;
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

    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    let start = client
        .web_authn_registration_start(pending_step(&pending_token, Default::default()))
        .await
        .expect("the proof holds at the start")
        .into_inner();
    replace_password().await;

    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let refused = client
        .web_authn_registration_finish(pending_step(
            &pending_token,
            WebAuthnRegistrationFinishRequest {
                credential: key.register(&start.options),
                ..Default::default()
            },
        ))
        .await
        .expect_err("the proof no longer holds at the finish");
    assert_eq!(refused.code(), Code::Unauthenticated, "{refused:?}");
    client
        .web_authn_registration_start(pending_step(&pending_token, Default::default()))
        .await
        .expect_err("nor at a new start");
    assert_eq!(passkeys(&svc, profile).await, 0, "nothing was bound");
}

/// A pending sign-in owing no passkey registers none through it: the step is
/// refused, and nothing is stored.
#[tokio::test]
async fn a_sign_in_owing_no_passkey_registers_none_within_it() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(requiring(&["otp"], false), Some(&seed)).await;
    let mut client = guarded(&svc).await;
    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);

    let refused = client
        .web_authn_registration_start(pending_step(&pending_token, Default::default()))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition);
    assert_eq!(
        refused.get_details_error_info().map(|i| i.reason),
        Some("INVALID_STATE".to_string())
    );
    assert_eq!(passkeys(&svc, profile).await, 0);
}

/// A password sign-in of an account without a passkey registers the passkey
/// its policy requires; the passkey raises the account's protection above the
/// password, so the registration does not complete the sign-in: it is
/// answered with the step still owed, and the passkey is stored. The same
/// Finish again, its answer lost, registers nothing more and names that step
/// again. The same pending sign-in then learns its methods and completes by a
/// real assertion of the new passkey (RequestStepUp, CompleteStepUp), into a
/// session with the passkey's evidence. Bug prevented: a sign-in left with a
/// stored passkey and no way to complete, or completed on a registration's
/// strength alone.
#[tokio::test]
async fn a_password_sign_in_registers_then_asserts_the_required_passkey() {
    use sid_proto::sid::v1::{
        CompleteStepUpRequest, RequestStepUpRequest, complete_step_up_request, step_up_challenge,
    };
    let (svc, _policy, profile) = services(requiring(&[], true), None).await;
    let mut client = guarded(&svc).await;
    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    let body = first.into_inner();
    assert!(body.second_factors.is_empty());
    assert_eq!(body.enrollable_factors, [StepUpMethod::Webauthn as i32]);

    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let owed = register_within(&mut client, &pending_token, &mut key)
        .await
        .expect_err("the password alone does not meet the passkey's protection");
    assert_eq!(owed.code(), Code::FailedPrecondition, "{owed:?}");
    assert_eq!(
        owed.get_details_error_info().map(|i| i.reason),
        Some("STEP_UP_REQUIRED".to_string())
    );
    assert_eq!(passkeys(&svc, profile).await, 1, "the passkey is stored");

    // The answer lost: the same Finish registers nothing and names the step.
    let again = client
        .web_authn_registration_finish(pending_step(
            &pending_token,
            WebAuthnRegistrationFinishRequest {
                credential: Vec::new(),
                ..Default::default()
            },
        ))
        .await
        .unwrap_err();
    assert_eq!(
        again.get_details_error_info().map(|i| i.reason),
        Some("STEP_UP_REQUIRED".to_string())
    );
    assert_eq!(passkeys(&svc, profile).await, 1);

    let methods = client
        .request_step_up(pending_step(
            &pending_token,
            RequestStepUpRequest {
                method: StepUpMethod::Unspecified as i32,
            },
        ))
        .await
        .expect("the pending sign-in's methods")
        .into_inner();
    assert!(
        methods
            .allowed_methods
            .contains(&(StepUpMethod::Webauthn as i32)),
        "{methods:?}"
    );
    let challenge = client
        .request_step_up(pending_step(
            &pending_token,
            RequestStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
            },
        ))
        .await
        .expect("a passkey challenge for the pending sign-in")
        .into_inner();
    let Some(step_up_challenge::Challenge::WebauthnOptions(options)) = challenge.challenge else {
        panic!("a passkey challenge");
    };
    let completed = client
        .complete_step_up(pending_step(
            &pending_token,
            CompleteStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
                challenge_id: challenge.challenge_id,
                proof: Some(complete_step_up_request::Proof::WebauthnAssertion(
                    key.assert(&options),
                )),
            },
        ))
        .await
        .expect("the assertion completes the pending sign-in");
    let token = bearer(&completed);
    assert_ne!(token, pending_token);
    let claims = svc.jwt.validate_access_token(&token).unwrap();
    assert!(claims.amr.iter().any(|m| m == "pwd"), "{:?}", claims.amr);
    assert!(claims.amr.iter().any(|m| m == "mfa"), "{:?}", claims.amr);
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);
}

/// `message` from the sign-in page with the pending sign-in's `cookie` and
/// `csrf` token.
fn from_sign_in_page<T>(message: T, cookie: &str, csrf: &str) -> Request<T> {
    let mut request = Request::new(message);
    let metadata = request.metadata_mut();
    metadata.insert("origin", common::SIGN_IN_ORIGIN.parse().unwrap());
    metadata.insert("cookie", cookie.parse().unwrap());
    metadata.insert("x-csrf-token", csrf.parse().unwrap());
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

/// The sign-in page walks the same path as the native client, by its
/// pending cookie and CSRF token through the guard: the registration owes
/// the assertion, which completes the sign-in and answers with the new
/// session cookie. The pending cookie then opens nothing more. Bug
/// prevented: a browser sign-in left with a stored passkey and a pending
/// cookie no step-up accepted.
#[tokio::test]
async fn the_sign_in_page_registers_then_asserts_the_required_passkey() {
    use sid_proto::sid::v1::{
        CompleteStepUpRequest, RequestStepUpRequest, complete_step_up_request, step_up_challenge,
    };
    let (svc, _policy, profile) = services(requiring(&[], true), None).await;
    let mut client = guarded(&svc).await;
    let finish = start_login(&svc, PRINCIPAL, PASSWORD).await;
    let first = common::opaque_client::finish_with_origins(&svc, finish, &[common::SIGN_IN_ORIGIN])
        .await
        .expect("pending context");
    let cookie = cookie_of(&first);
    let body = first.into_inner();
    assert_eq!(body.enrollable_factors, [StepUpMethod::Webauthn as i32]);
    let csrf = body.browser_csrf.expect("the pending sign-in's CSRF token");

    // The relying party's WebAuthn origin, as the issuer configures it.
    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let start = client
        .web_authn_registration_start(from_sign_in_page(Default::default(), &cookie, &csrf))
        .await
        .expect("the page starts the owed registration")
        .into_inner();
    let owed = client
        .web_authn_registration_finish(from_sign_in_page(
            WebAuthnRegistrationFinishRequest {
                credential: key.register(&start.options),
                ..Default::default()
            },
            &cookie,
            &csrf,
        ))
        .await
        .expect_err("the password alone does not meet the passkey's protection");
    assert_eq!(
        owed.get_details_error_info().map(|i| i.reason),
        Some("STEP_UP_REQUIRED".to_string())
    );
    assert_eq!(passkeys(&svc, profile).await, 1);

    let challenge = client
        .request_step_up(from_sign_in_page(
            RequestStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
            },
            &cookie,
            &csrf,
        ))
        .await
        .expect("a passkey challenge for the pending sign-in")
        .into_inner();
    let Some(step_up_challenge::Challenge::WebauthnOptions(options)) = challenge.challenge else {
        panic!("a passkey challenge");
    };
    let completed = client
        .complete_step_up(from_sign_in_page(
            CompleteStepUpRequest {
                method: StepUpMethod::Webauthn as i32,
                challenge_id: challenge.challenge_id,
                proof: Some(complete_step_up_request::Proof::WebauthnAssertion(
                    key.assert(&options),
                )),
            },
            &cookie,
            &csrf,
        ))
        .await
        .expect("the assertion completes the pending sign-in");
    let session_cookie = cookie_of(&completed);
    assert_ne!(session_cookie, cookie);
    assert!(completed.metadata().get("authorization").is_none());
    assert_eq!(svc.mock_storage.sessions_of(profile), 1);

    // The pending cookie is spent: it starts no other registration.
    assert!(
        client
            .web_authn_registration_start(from_sign_in_page(Default::default(), &cookie, &csrf))
            .await
            .is_err()
    );
}

/// Under a backup's maintenance the registration a pending sign-in owes is a
/// step of signing in at both phases and at its commit: it registers the
/// passkey and completes the sign-in. The same registration from the
/// account's own session is a change, refused as maintenance before any
/// effect. Bug prevented: a sign-in the policy leads to its required
/// registration stalled by a backup, or an account change let through it.
#[tokio::test]
async fn a_backup_keeps_the_sign_in_s_registration_and_refuses_the_account_s() {
    use sid_core::models::{MaintenanceLevel, MaintenanceTransition};
    let seed = sid_authn::generate_secret();
    let (svc, _policy, profile) = services(requiring(&["otp"], true), Some(&seed)).await;
    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);
    let mut verify = Request::new(VerifyTotpRequest {
        code: sid_authn::generate_current_totp(&seed),
    });
    verify.metadata_mut().insert(
        "authorization",
        format!("Bearer {pending_token}").parse().unwrap(),
    );
    svc.auth
        .verify_totp(verify)
        .await
        .expect("the code is verified");

    let current = svc.storage.maintenance_state().await.unwrap();
    let moved = svc
        .storage
        .set_maintenance_state(
            MaintenanceLevel::Backup,
            current.revision,
            None,
            AuditEntry::system("test", "maintenance").into(),
        )
        .await
        .unwrap();
    assert!(matches!(moved, MaintenanceTransition::Set(_)));
    let projection = sid_infra::authn::access::MaintenanceProjection::load(svc.storage.as_ref())
        .await
        .unwrap();
    let mut client = guarded_at(&svc, Some(projection)).await;

    let owner = svc.storage.get_profile(profile).await.unwrap().unwrap();
    let session = common::fresh_token(&svc, &owner).await;
    let refused = client
        .web_authn_registration_start(pending_step(&session, Default::default()))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
    assert_eq!(
        refused.get_details_error_info().map(|i| i.reason),
        Some("SERVICE_MAINTENANCE".to_string())
    );

    let mut key = SoftAuthenticator::new(ORIGIN, RP);
    let completed = register_within(&mut client, &pending_token, &mut key)
        .await
        .expect("the sign-in's registration goes on under the backup")
        .into_inner();
    assert!(completed.session_id.is_some());
    assert_eq!(passkeys(&svc, profile).await, 1);
}

/// The pending context is a step of the two registration methods that
/// declare it, and no credential of any other protected method: the guard
/// refuses it there before the handler. Bug prevented: a pending sign-in
/// admitted to the account API as if it were the account's session.
#[tokio::test]
async fn a_pending_sign_in_reaches_no_other_protected_method() {
    let seed = sid_authn::generate_secret();
    let (svc, _policy, _profile) = services(requiring(&["otp"], true), Some(&seed)).await;
    let mut client = guarded(&svc).await;
    let first = sign_in(&svc).await.expect("pending context");
    let pending_token = bearer(&first);

    let refused = client
        .get_password_change_requirement(pending_step(&pending_token, ()))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::Unauthenticated);
}
