// SPDX-License-Identifier: AGPL-3.0-only
//! First administrator through the instance claim (enrollment-policy.md,
//! First Administrator): the installation prepares one administrative
//! account; while it has no administrator, the only registration accepted
//! presents the claim token from the service log and enrolls that account's
//! sign-in, which makes it administrator. A signed-in profile presenting
//! the token starts the same registration for that account and keeps its
//! own.

use crate::common;

use common::mock_storage::MockStorage;
use common::opaque_client::{login, try_register};
use common::{TestServices, fresh_token, test_key_manager, zkpp_client};
use secrecy::{ExposeSecret, SecretString};
use sid_core::models::{AdministrativeWork, Profile, ProfileId, ProfileType};
use sid_proto::sid::v1::admin::AdministratorClaim;
use sid_proto::sid::v1::admin::enrollment_service_server::EnrollmentService;
use sid_proto::sid::v1::admin_service_server::AdminService;
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::claim_instance_request::Start;
use sid_proto::sid::v1::claim_instance_response::Continuation;
use sid_proto::sid::v1::{
    ClaimInstanceRequest, ListProfileMetadataRequest, OpaqueZkppRegistrationFinishRequest,
    OpaqueZkppRegistrationStartRequest,
};
use sid_server::grpc::enrollment_service::EnrollmentServiceImpl;
use tonic::{Code, Request};

const PASSWORD: &[u8] = b"a long enough first administrator password";

async fn claim_token(svc: &TestServices) -> SecretString {
    sid_authn::admin_claim::open_claim(svc.storage.as_ref(), test_key_manager().as_ref())
        .await
        .unwrap()
        .expect("an unclaimed installation opens a claim")
}

/// The account the installation prepared, and whether it is claimed.
async fn work(svc: &TestServices) -> AdministrativeWork {
    svc.storage
        .administrative_work()
        .await
        .unwrap()
        .expect("the installation prepared its administrative account")
}

async fn account(svc: &TestServices, principal: &str) -> Option<ProfileId> {
    svc.storage
        .get_principal_by_value(sid_core::models::PrincipalType::Username, principal)
        .await
        .unwrap()
        .and_then(|p| p.assigned_profile_id)
}

async fn is_admin(svc: &TestServices, principal: &str) -> bool {
    administers(svc, account(svc, principal).await.expect("registered")).await
}

async fn administers(svc: &TestServices, profile: ProfileId) -> bool {
    sid_authn::account_roles::administers_installation(svc.storage.as_ref(), profile)
        .await
        .unwrap()
}

/// The claim state `GetInstanceStatus` reports.
async fn claim_state(svc: &TestServices) -> AdministratorClaim {
    let enrollment = EnrollmentServiceImpl::new(
        svc.storage.clone(),
        svc.jwt.shared_verifier(),
        svc.revocation_cache.clone(),
    );
    enrollment
        .get_instance_status(Request::new(()))
        .await
        .unwrap()
        .into_inner()
        .claim()
}

async fn claimed(svc: &TestServices) -> bool {
    claim_state(svc).await == AdministratorClaim::Claimed
}

/// `message` sent under `bearer`, when there is one.
fn signed<T>(message: T, bearer: Option<&str>) -> Request<T> {
    let mut request = Request::new(message);
    if let Some(bearer) = bearer {
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    }
    request
}

/// A signed-in claim that starts a password registration of `principal`
/// with `token`; the client state to finish it with.
fn password_claim(principal: &str, token: &str) -> (ClaimInstanceRequest, zkpp_client::Started) {
    let started = zkpp_client::start(PASSWORD);
    let request = ClaimInstanceRequest {
        start: Some(Start::Password(OpaqueZkppRegistrationStartRequest {
            principal: principal.to_string(),
            registration_request: started.request.clone(),
            claim_token: Some(token.to_string()),
            invite_code: None,
            mailbox_proof: None,
        })),
    };
    (request, started)
}

/// The regular finish of the registration a claim's `response` continues.
fn finish_of(
    response: sid_proto::sid::v1::ClaimInstanceResponse,
    started: zkpp_client::Started,
) -> OpaqueZkppRegistrationFinishRequest {
    let Some(Continuation::Password(prepared)) = response.continuation else {
        panic!("a password start is continued as one");
    };
    OpaqueZkppRegistrationFinishRequest {
        operation_id: prepared.history.expect("the history context").operation_id,
        registration_record: zkpp_client::finish(
            started,
            PASSWORD,
            &prepared.registration_response,
        ),
        proof: None,
    }
}

/// Whether the holder of `bearer` may do what only an administrator may.
async fn acts_as_admin(svc: &TestServices, bearer: &str) -> Result<(), Code> {
    svc.admin
        .list_profile_metadata(signed(
            ListProfileMetadataRequest {
                profile_id: Some(ProfileId::generate().into()),
            },
            Some(bearer),
        ))
        .await
        .map(|_| ())
        .map_err(|e| e.code())
}

/// Before the claim nobody registers, whatever the mode; the claim token
/// enrolls the account the installation prepared, once; afterwards
/// registration is ordinary and the spent token grants nothing.
#[tokio::test]
async fn unclaimed_installation_registers_only_its_first_administrator() {
    let svc = TestServices::new(MockStorage::unclaimed());
    let token = claim_token(&svc).await;
    assert_eq!(claim_state(&svc).await, AdministratorClaim::Open);
    let prepared = work(&svc).await;
    assert!(!prepared.claimed);

    let err = try_register(&svc, &svc, "squatter", PASSWORD, None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{}", err.message());

    let err = try_register(&svc, &svc, "guesser", PASSWORD, Some("sidclaim_guess"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{}", err.message());

    try_register(&svc, &svc, "owner", PASSWORD, Some(token.expose_secret()))
        .await
        .unwrap();
    assert!(is_admin(&svc, "owner").await);
    assert!(claimed(&svc).await);
    // The registration enrolled the prepared account: its identifier is the
    // one the installation held before the claim, a Corporate Profile.
    assert_eq!(account(&svc, "owner").await, Some(prepared.profile));
    assert_eq!(
        work(&svc).await,
        AdministrativeWork {
            claimed: true,
            ..prepared
        }
    );
    assert_eq!(
        svc.storage
            .get_profile(prepared.profile)
            .await
            .unwrap()
            .unwrap()
            .profile_type,
        ProfileType::Corporate
    );
    // It signs in locally and administers the installation.
    let owner = login(&svc, "owner", PASSWORD).await.unwrap();
    assert_eq!(acts_as_admin(&svc, &owner.access_token).await, Ok(()));

    try_register(&svc, &svc, "member", PASSWORD, None)
        .await
        .unwrap();
    assert!(!is_admin(&svc, "member").await);
    assert_ne!(account(&svc, "member").await, Some(prepared.profile));
    try_register(&svc, &svc, "late", PASSWORD, Some(token.expose_secret()))
        .await
        .unwrap();
    assert!(
        !is_admin(&svc, "late").await,
        "a spent claim made an administrator"
    );
    assert_eq!(work(&svc).await.profile, prepared.profile);
}

/// A self-managed installation with no administrator and no stored claim
/// (lost, or never written) is not open to anyone: a registration presenting
/// any token is refused like one without, never taken as an ordinary account.
#[tokio::test]
async fn unclaimed_installation_without_a_stored_claim_registers_nobody() {
    let svc = TestServices::new(MockStorage::unclaimed());

    for token in [None, Some("sidclaim_guess")] {
        let err = try_register(&svc, &svc, "walk_in", PASSWORD, token)
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            Code::PermissionDenied,
            "{token:?}: {}",
            err.message()
        );
    }
    assert!(account(&svc, "walk_in").await.is_none());
}

/// A centrally managed installation offers no local claim
/// (enrollment-policy.md, First Administrator): its status says so without a
/// local administrator, no token is opened, and a token stored before makes
/// no administrator through registration or the signed-in claim. Ordinary
/// registration follows the enrollment policy, not trapped behind the
/// missing administrator.
#[tokio::test]
async fn centrally_managed_installation_offers_no_claim() {
    let bob = Profile::new(Some("central_bob"));
    let svc = TestServices::new(MockStorage::unclaimed().with_profile(bob.clone()));
    let stale = claim_token(&svc).await;
    svc.storage
        .adopt_central_management(
            sid_core::models::AuditEntry::system("test", "bootstrap_policy").into(),
        )
        .await
        .unwrap();
    assert_eq!(claim_state(&svc).await, AdministratorClaim::Unavailable);
    assert!(
        sid_authn::admin_claim::open_claim(svc.storage.as_ref(), test_key_manager().as_ref())
            .await
            .unwrap()
            .is_none()
    );

    try_register(
        &svc,
        &svc,
        "stale_holder",
        PASSWORD,
        Some(stale.expose_secret()),
    )
    .await
    .unwrap();
    assert!(!is_admin(&svc, "stale_holder").await);
    try_register(&svc, &svc, "provisioned", PASSWORD, None)
        .await
        .unwrap();
    assert!(!is_admin(&svc, "provisioned").await);

    let bearer = fresh_token(&svc, &bob).await;
    let (request, _) = password_claim("central_admin", stale.expose_secret());
    let err = svc
        .admin
        .claim_instance(signed(request, Some(&bearer)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{}", err.message());
    assert!(account(&svc, "central_admin").await.is_none());
    assert!(!administers(&svc, bob.id).await);
    assert!(!svc.storage.admin_exists().await.unwrap());
    assert_eq!(claim_state(&svc).await, AdministratorClaim::Unavailable);
}

/// A signed-in profile presenting the token starts the registration of the
/// installation's administrative account and finishes it with the regular
/// finish: the account the installation prepared gets the sign-in and the
/// administrator assignment, and it signs in and administers. The presenter
/// keeps their own account and gets no role. A wrong token and an anonymous
/// caller get nothing; nothing is claimed before the finish; a repeated
/// finish is answered as before.
#[tokio::test]
async fn signed_in_profile_claims_the_installation() {
    let alice = Profile::new(Some("alice"));
    let bob = Profile::new(Some("bob"));
    let storage = MockStorage::unclaimed()
        .with_profile(alice.clone())
        .with_profile(bob.clone());
    let svc = TestServices::new(storage);
    let token = claim_token(&svc).await;
    let prepared = work(&svc).await;
    assert_ne!(prepared.profile, alice.id);

    let (request, _) = password_claim("site_admin", token.expose_secret());
    let err = svc
        .admin
        .claim_instance(signed(request, None))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);

    let bob_token = fresh_token(&svc, &bob).await;
    let (request, _) = password_claim("site_admin", "sidclaim_guess");
    let err = svc
        .admin
        .claim_instance(signed(request, Some(&bob_token)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{}", err.message());

    // The start claims nothing: no account, no role, the claim still open.
    let alice_token = fresh_token(&svc, &alice).await;
    let (request, started) = password_claim("site_admin", token.expose_secret());
    let response = svc
        .admin
        .claim_instance(signed(request, Some(&alice_token)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(claim_state(&svc).await, AdministratorClaim::Open);
    assert_eq!(work(&svc).await, prepared);
    assert!(account(&svc, "site_admin").await.is_none());
    assert!(!administers(&svc, alice.id).await);

    // The regular finish completes it for the prepared account.
    let finish = finish_of(response, started);
    let first = svc
        .auth
        .opaque_zkpp_registration_finish(Request::new(finish.clone()))
        .await
        .unwrap()
        .into_inner();
    assert!(claimed(&svc).await);
    assert_eq!(
        work(&svc).await,
        AdministrativeWork {
            claimed: true,
            ..prepared
        }
    );
    assert_eq!(account(&svc, "site_admin").await, Some(prepared.profile));
    assert!(administers(&svc, prepared.profile).await);
    assert_eq!(
        svc.storage
            .get_profile(prepared.profile)
            .await
            .unwrap()
            .unwrap()
            .profile_type,
        ProfileType::Corporate
    );

    // The presenter is the account they were, with no role of the claim's.
    let kept = svc.storage.get_profile(alice.id).await.unwrap().unwrap();
    assert_eq!(kept.profile_type, alice.profile_type);
    assert_eq!(kept.username, alice.username);
    assert!(!administers(&svc, alice.id).await);
    assert_eq!(
        acts_as_admin(&svc, &alice_token).await,
        Err(Code::PermissionDenied)
    );

    // The administrative account signs in locally and administers.
    let admin = login(&svc, "site_admin", PASSWORD).await.unwrap();
    assert_eq!(acts_as_admin(&svc, &admin.access_token).await, Ok(()));

    // The finish repeated, as after a lost answer, is answered as before
    // and installs nothing again.
    let again = svc
        .auth
        .opaque_zkpp_registration_finish(Request::new(finish))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.credential_id, first.credential_id);
    assert_eq!(account(&svc, "site_admin").await, Some(prepared.profile));

    // The claim is closed for everyone else.
    let (request, _) = password_claim("second_admin", token.expose_secret());
    let err = svc
        .admin
        .claim_instance(signed(request, Some(&bob_token)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{}", err.message());
    assert!(account(&svc, "second_admin").await.is_none());
    assert!(!administers(&svc, bob.id).await);
}

/// The claim alone admits a signed-in presenter's ceremony, up to its
/// commit: when another registration completes the claim first, the
/// presenter's finish is refused and creates no account, although ordinary
/// registration is open by then.
#[tokio::test]
async fn a_claim_ceremony_never_becomes_an_ordinary_registration() {
    let alice = Profile::new(Some("alice"));
    let svc = TestServices::new(MockStorage::unclaimed().with_profile(alice.clone()));
    let token = claim_token(&svc).await;
    let prepared = work(&svc).await;

    let alice_token = fresh_token(&svc, &alice).await;
    let (request, started) = password_claim("slow_admin", token.expose_secret());
    let response = svc
        .admin
        .claim_instance(signed(request, Some(&alice_token)))
        .await
        .unwrap()
        .into_inner();

    // Another holder of the token completes the claim meanwhile.
    try_register(&svc, &svc, "owner", PASSWORD, Some(token.expose_secret()))
        .await
        .unwrap();
    assert_eq!(account(&svc, "owner").await, Some(prepared.profile));
    // Ordinary registration is admitted now.
    try_register(&svc, &svc, "member", PASSWORD, None)
        .await
        .unwrap();

    let err = svc
        .auth
        .opaque_zkpp_registration_finish(Request::new(finish_of(response, started)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{}", err.message());
    assert!(account(&svc, "slow_admin").await.is_none());
    assert_eq!(account(&svc, "owner").await, Some(prepared.profile));
    assert!(!administers(&svc, alice.id).await);
    // The late finish changed nothing: the winner signs in and administers.
    let owner = login(&svc, "owner", PASSWORD).await.unwrap();
    assert_eq!(acts_as_admin(&svc, &owner.access_token).await, Ok(()));
    assert!(login(&svc, "slow_admin", PASSWORD).await.is_err());
}

/// A signed-in profile presenting the token starts the email registration of
/// the administrative account: the mailed code and a first passkey, through
/// the registration's own steps, complete the claim for the account the
/// installation prepared, which then signs in with that passkey.
#[tokio::test]
async fn signed_in_profile_claims_with_an_email_code_and_a_passkey() {
    use sid_authn::webauthn::soft_authenticator::SoftAuthenticator;
    use sid_core::models::{CredentialType, PrincipalType, WorkKind};
    use sid_proto::sid::v1::{
        PasskeyRegistrationFinishRequest, PasskeyRegistrationStartRequest,
        StartEmailRegistrationRequest, VerifyEmailRegistrationRequest,
        WebAuthnAuthenticationFinishRequest, WebAuthnAuthenticationStartRequest,
    };

    let alice = Profile::new(Some("alice"));
    let svc = TestServices::new(MockStorage::unclaimed().with_profile(alice.clone()));
    let token = claim_token(&svc).await;
    let prepared = work(&svc).await;
    let bearer = fresh_token(&svc, &alice).await;
    let address = "siteadmin@sid.example.com";

    let response = svc
        .admin
        .claim_instance(signed(
            ClaimInstanceRequest {
                start: Some(Start::Email(StartEmailRegistrationRequest {
                    principal: address.to_string(),
                    invite_code: None,
                    claim_token: Some(token.expose_secret().to_string()),
                })),
            },
            Some(&bearer),
        ))
        .await
        .unwrap()
        .into_inner();
    let Some(Continuation::Email(started)) = response.continuation else {
        panic!("an email start is continued as one");
    };
    assert_eq!(claim_state(&svc).await, AdministratorClaim::Open);

    // The code the registration mailed, read from the mail work it owes.
    let session = sid_ids_proto::required(started.otp_session_id.as_ref())
        .unwrap()
        .into_uuid();
    let codes = sid_authn::otp::OtpService::new(
        svc.storage.clone(),
        sid_authn::otp::CodeDelivery {
            keys: test_key_manager(),
        },
    );
    let owed = svc
        .storage
        .claim_work(
            &[WorkKind::new(sid_authn::otp::OTP_EMAIL_KIND).unwrap()],
            "test",
            1000,
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap();
    let mail = owed
        .iter()
        .find(|work| work.payload[..16] == *session.as_bytes())
        .expect("the registration's code is mailed");
    let issue = uuid::Uuid::from_slice(&mail.payload[16..]).unwrap();
    let code = codes
        .pending_delivery(session, issue, jiff::Timestamp::now())
        .await
        .unwrap()
        .expect("the code to deliver")
        .code
        .expose_secret()
        .to_owned();

    // The registration's own steps, as a native client takes them.
    let verified = svc
        .auth
        .verify_email_registration(Request::new(VerifyEmailRegistrationRequest {
            otp_session_id: started.otp_session_id.clone(),
            code,
            invitation: None,
        }))
        .await
        .unwrap();
    let context = verified
        .metadata()
        .get("authorization")
        .expect("the registration context")
        .to_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    assert_eq!(
        work(&svc).await,
        prepared,
        "nothing is claimed before the passkey"
    );

    let mut key = SoftAuthenticator::new("https://sid.example.com", "sid.example.com");
    let options = svc
        .auth
        .passkey_registration_start(signed(
            PasskeyRegistrationStartRequest::default(),
            Some(&context),
        ))
        .await
        .unwrap()
        .into_inner()
        .options;
    svc.auth
        .passkey_registration_finish(signed(
            PasskeyRegistrationFinishRequest {
                credential: key.register(&options),
                label: Some("First key".to_string()),
            },
            Some(&context),
        ))
        .await
        .expect("the claim commits with the first passkey");

    // The prepared account holds the address, the passkey and the role.
    assert!(claimed(&svc).await);
    assert_eq!(
        work(&svc).await,
        AdministrativeWork {
            claimed: true,
            ..prepared
        }
    );
    let holder = svc
        .storage
        .get_principal_by_value(PrincipalType::Email, address)
        .await
        .unwrap()
        .and_then(|p| p.assigned_profile_id);
    assert_eq!(holder, Some(prepared.profile));
    assert!(administers(&svc, prepared.profile).await);
    assert_eq!(
        svc.storage
            .get_credentials_by_profile(prepared.profile, Some(CredentialType::WebAuthn))
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(!administers(&svc, alice.id).await);

    // It signs in with that passkey as the prepared account.
    let start = svc
        .auth
        .web_authn_authentication_start(Request::new(WebAuthnAuthenticationStartRequest {
            principal: Some(address.to_string()),
        }))
        .await
        .unwrap()
        .into_inner();
    let finished = svc
        .auth
        .web_authn_authentication_finish(Request::new(WebAuthnAuthenticationFinishRequest {
            credential: key.assert(&start.options),
        }))
        .await
        .expect("the first passkey signs in")
        .into_inner();
    let signed_in = sid_ids_proto::required(finished.session_id.as_ref()).unwrap();
    assert_eq!(
        svc.storage
            .get_session(signed_in)
            .await
            .unwrap()
            .unwrap()
            .profile_id,
        prepared.profile
    );
}

/// Two password starts for the one prepared account may stay open together:
/// a start left unfinished (a closed tab, a mistyped login) does not hold up
/// a second one with another login, whichever is finished first. The first
/// finish committed wins; the other writes no login, credential or role; the
/// winner's finish repeated is answered as before.
#[tokio::test]
async fn open_claim_starts_do_not_hold_each_other_up() {
    for first_wins in [false, true] {
        let alice = Profile::new(Some("alice"));
        let svc = TestServices::new(MockStorage::unclaimed().with_profile(alice.clone()));
        let token = claim_token(&svc).await;
        let prepared = work(&svc).await;
        let bearer = fresh_token(&svc, &alice).await;

        let mut finishes = Vec::new();
        for principal in ["mistyped_admin", "site_admin"] {
            let (request, started) = password_claim(principal, token.expose_secret());
            let response = svc
                .admin
                .claim_instance(signed(request, Some(&bearer)))
                .await
                .unwrap_or_else(|e| panic!("{principal}: {}", e.message()))
                .into_inner();
            finishes.push((principal, finish_of(response, started)));
        }
        assert_eq!(work(&svc).await, prepared);
        if !first_wins {
            finishes.reverse();
        }
        let ((winner, winning), (loser, losing)) = (finishes[0].clone(), finishes[1].clone());

        let first = svc
            .auth
            .opaque_zkpp_registration_finish(Request::new(winning.clone()))
            .await
            .unwrap_or_else(|e| panic!("{winner}: {}", e.message()))
            .into_inner();
        let err = svc
            .auth
            .opaque_zkpp_registration_finish(Request::new(losing))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied, "{}", err.message());

        assert_eq!(account(&svc, winner).await, Some(prepared.profile));
        assert!(account(&svc, loser).await.is_none());
        let credentials = svc
            .storage
            .get_credentials_by_profile(
                prepared.profile,
                Some(sid_core::models::CredentialType::Opaque),
            )
            .await
            .unwrap();
        assert_eq!(credentials.len(), 1, "{winner} won");
        let admin = login(&svc, winner, PASSWORD).await.unwrap();
        assert_eq!(acts_as_admin(&svc, &admin.access_token).await, Ok(()));
        assert!(login(&svc, loser, PASSWORD).await.is_err());

        let again = svc
            .auth
            .opaque_zkpp_registration_finish(Request::new(winning))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again.credential_id, first.credential_id);
    }
}
