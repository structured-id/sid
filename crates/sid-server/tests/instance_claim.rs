// SPDX-License-Identifier: AGPL-3.0-only
//! First administrator through the instance claim (enrollment-policy.md,
//! First Administrator): while an installation has no administrator, the only
//! registration accepted presents the claim token from the service log, and it
//! makes the registrant administrator; a signed-in profile may claim instead.

mod common;

use common::mock_storage::MockStorage;
use common::opaque_client::try_register;
use common::{TestServices, fresh_token, test_key_manager};
use secrecy::{ExposeSecret, SecretString};
use sid_core::models::Profile;
use sid_proto::sid::v1::ClaimInstanceRequest;
use sid_proto::sid::v1::admin::AdministratorClaim;
use sid_proto::sid::v1::admin::enrollment_service_server::EnrollmentService;
use sid_proto::sid::v1::admin_service_server::AdminService;
use sid_server::grpc::enrollment_service::EnrollmentServiceImpl;
use tonic::{Code, Request};

const PASSWORD: &[u8] = b"a long enough first administrator password";

async fn claim_token(svc: &TestServices) -> SecretString {
    sid_authn::admin_claim::open_claim(svc.storage.as_ref(), test_key_manager().as_ref())
        .await
        .unwrap()
        .expect("an unclaimed installation opens a claim")
}

async fn is_admin(svc: &TestServices, principal: &str) -> bool {
    let profile_id = svc
        .storage
        .get_principal_by_value(sid_core::models::PrincipalType::Username, principal)
        .await
        .unwrap()
        .and_then(|p| p.assigned_profile_id)
        .expect("registered");
    administers(svc, profile_id).await
}

async fn administers(svc: &TestServices, profile: sid_core::models::ProfileId) -> bool {
    sid_authn::account_roles::administers_installation(svc.storage.as_ref(), profile)
        .await
        .unwrap()
}

/// The claim state `GetInstanceStatus` reports.
async fn claim_state(svc: &TestServices) -> AdministratorClaim {
    let enrollment = EnrollmentServiceImpl::new(
        svc.storage.clone(),
        svc.jwt.clone(),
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

/// Before the claim nobody registers, whatever the mode; the claim token makes
/// the registrant administrator once; afterwards registration is ordinary and
/// the spent token grants nothing.
#[tokio::test]
async fn unclaimed_installation_registers_only_its_first_administrator() {
    let svc = TestServices::new(MockStorage::unclaimed());
    let token = claim_token(&svc).await;
    assert_eq!(claim_state(&svc).await, AdministratorClaim::Open);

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
    // The installation records the account this registration created.
    let owner = svc
        .storage
        .get_principal_by_value(sid_core::models::PrincipalType::Username, "owner")
        .await
        .unwrap()
        .and_then(|p| p.assigned_profile_id);
    assert!(owner.is_some());
    assert_eq!(svc.storage.administrative_work().await.unwrap(), owner);

    try_register(&svc, &svc, "member", PASSWORD, None)
        .await
        .unwrap();
    assert!(!is_admin(&svc, "member").await);
    assert_eq!(svc.storage.administrative_work().await.unwrap(), owner);
    try_register(&svc, &svc, "late", PASSWORD, Some(token.expose_secret()))
        .await
        .unwrap();
    assert!(
        !is_admin(&svc, "late").await,
        "a spent claim made an administrator"
    );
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
    assert!(
        svc.storage
            .get_principal_by_value(sid_core::models::PrincipalType::Username, "walk_in")
            .await
            .unwrap()
            .is_none()
    );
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

    let mut request = Request::new(ClaimInstanceRequest {
        claim_token: stale.expose_secret().to_string(),
    });
    let bearer = fresh_token(&svc, &bob).await;
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    let err = svc.admin.claim_instance(request).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{}", err.message());
    assert!(!administers(&svc, bob.id).await);
    assert!(!svc.storage.admin_exists().await.unwrap());
    assert_eq!(claim_state(&svc).await, AdministratorClaim::Unavailable);
}

/// A signed-in profile claims with the token, once; a wrong token and an
/// anonymous caller get nothing.
#[tokio::test]
async fn signed_in_profile_claims_the_installation() {
    let alice = Profile::new(Some("alice"));
    let bob = Profile::new(Some("bob"));
    let storage = MockStorage::unclaimed()
        .with_profile(alice.clone())
        .with_profile(bob.clone());
    let svc = TestServices::new(storage);
    let token = claim_token(&svc).await;
    let request = |bearer: Option<&str>, claim: &str| {
        let mut req = Request::new(ClaimInstanceRequest {
            claim_token: claim.to_string(),
        });
        if let Some(bearer) = bearer {
            req.metadata_mut()
                .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
        }
        req
    };

    let err = svc
        .admin
        .claim_instance(request(None, token.expose_secret()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);

    let bob_token = fresh_token(&svc, &bob).await;
    let err = svc
        .admin
        .claim_instance(request(Some(&bob_token), "sidclaim_guess"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    let alice_token = fresh_token(&svc, &alice).await;
    svc.admin
        .claim_instance(request(Some(&alice_token), token.expose_secret()))
        .await
        .unwrap();
    assert!(administers(&svc, alice.id).await);
    // The installation records the account its claim made, and that
    // profile is the one it was: an ordinary one, of the same type.
    assert_eq!(
        svc.storage.administrative_work().await.unwrap(),
        Some(alice.id)
    );
    assert_eq!(
        svc.storage
            .get_profile(alice.id)
            .await
            .unwrap()
            .unwrap()
            .profile_type,
        alice.profile_type
    );

    let err = svc
        .admin
        .claim_instance(request(Some(&bob_token), token.expose_secret()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(!administers(&svc, bob.id).await);

    // The claimant repeating the claim, as after a lost answer, is answered
    // as before, and the recorded account is the same.
    svc.admin
        .claim_instance(request(Some(&alice_token), token.expose_secret()))
        .await
        .expect("the repeat answers the claim's result");
    assert_eq!(
        svc.storage.administrative_work().await.unwrap(),
        Some(alice.id)
    );
}
