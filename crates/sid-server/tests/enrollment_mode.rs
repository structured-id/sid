// SPDX-License-Identifier: AGPL-3.0-only
//! The enrollment mode in force (enrollment-policy.md): an administrator
//! stores it, and self-registration follows it at its start and again at
//! its commit.

use crate::common;

use common::mock_storage::MockStorage;
use common::opaque_client::{try_register, try_register_invited};
use common::{TestServices, fresh_token, zkpp_client};
use sid_core::models::{PrincipalType, Profile};
use sid_proto::sid::v1::admin::enrollment_service_server::EnrollmentService;
use sid_proto::sid::v1::admin::{
    EnrollmentMode as ProtoMode, EnrollmentPolicy as ProtoPolicy, InviteConfig,
    UpdateEnrollmentPolicyRequest,
};
use sid_proto::sid::v1::auth_service_server::AuthService;
use sid_proto::sid::v1::{OpaqueZkppRegistrationFinishRequest, OpaqueZkppRegistrationStartRequest};
use sid_server::grpc::enrollment_service::EnrollmentServiceImpl;
use tonic::{Code, Request};
use tonic_types::StatusExt;

const PASSWORD: &[u8] = b"a long enough password for enrollment tests";

fn administrator() -> Profile {
    let mut admin = Profile::new(Some("enrollment_admin"));
    admin.roles.push("admin".to_string());
    admin
}

fn enrollment(svc: &TestServices) -> EnrollmentServiceImpl {
    EnrollmentServiceImpl::new(
        svc.storage.clone(),
        svc.jwt.shared_verifier(),
        svc.revocation_cache.clone(),
    )
}

fn policy(mode: ProtoMode, domains: &[&str]) -> ProtoPolicy {
    ProtoPolicy {
        mode: mode.into(),
        invite: Some(InviteConfig {
            default_max_uses: 1,
            default_expiry_hours: 72,
        }),
        allowed_domains: domains.iter().map(|d| (*d).to_string()).collect(),
        track_source: true,
    }
}

async fn update(
    svc: &TestServices,
    service: &EnrollmentServiceImpl,
    caller: &Profile,
    policy: ProtoPolicy,
) -> Result<ProtoPolicy, tonic::Status> {
    let mut request = Request::new(UpdateEnrollmentPolicyRequest {
        policy: Some(policy),
    });
    let bearer = fresh_token(svc, caller).await;
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    // One new command: the update takes an operation key.
    common::name_new_command(request.metadata_mut());
    service
        .update_enrollment_policy(request)
        .await
        .map(|r| r.into_inner())
}

async fn registered(svc: &TestServices, principal: &str) -> bool {
    svc.storage
        .get_principal_by_value(PrincipalType::Username, principal)
        .await
        .unwrap()
        .is_some()
}

/// The refusal names the requirement the registration missed.
fn requirement(err: &tonic::Status) -> String {
    let details = err.get_error_details();
    let info = details.error_info().expect("ErrorInfo");
    assert_eq!(info.reason, "REGISTRATION_RESTRICTED");
    info.metadata
        .get("requirement")
        .cloned()
        .expect("requirement")
}

/// An administrator's stored mode applies to the next registration on every
/// replica sharing the store, and opening it again admits registration.
#[tokio::test]
async fn stored_mode_applies_to_registration() {
    let admin = administrator();
    let svc = TestServices::new(MockStorage::new().with_profile(admin.clone()));
    let service = enrollment(&svc);

    let stored = update(&svc, &service, &admin, policy(ProtoMode::AdminOnly, &[]))
        .await
        .unwrap();
    assert_eq!(stored.mode(), ProtoMode::AdminOnly);
    let current = service
        .get_enrollment_policy(Request::new(()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(current.mode(), ProtoMode::AdminOnly);
    let replica = svc.restarted().await;
    let err = try_register(&replica, &replica, "early", PASSWORD, None)
        .await
        .unwrap_err();
    assert_eq!(requirement(&err), "admin_only");

    update(&svc, &service, &admin, policy(ProtoMode::Open, &[]))
        .await
        .unwrap();
    try_register(&replica, &replica, "later", PASSWORD, None)
        .await
        .unwrap();
    assert!(registered(&svc, "later").await);
}

/// A registration started while open is not committed once the mode is
/// closed before it finishes: the policy is checked again at the commit.
#[tokio::test]
async fn mode_closed_mid_registration_refuses_its_commit() {
    let admin = administrator();
    let svc = TestServices::new(MockStorage::new().with_profile(admin.clone()));
    let service = enrollment(&svc);

    let started = zkpp_client::start(PASSWORD);
    let prepared = svc
        .auth
        .opaque_zkpp_registration_start(Request::new(OpaqueZkppRegistrationStartRequest {
            principal: "in_flight".to_string(),
            registration_request: started.request.clone(),
            claim_token: None,
            invite_code: None,
            mailbox_proof: None,
        }))
        .await
        .unwrap()
        .into_inner();

    update(&svc, &service, &admin, policy(ProtoMode::AdminOnly, &[]))
        .await
        .unwrap();

    let err = svc
        .auth
        .opaque_zkpp_registration_finish(Request::new(OpaqueZkppRegistrationFinishRequest {
            operation_id: prepared.history.unwrap().operation_id,
            registration_record: zkpp_client::finish(
                started,
                PASSWORD,
                &prepared.registration_response,
            ),
            proof: None,
        }))
        .await
        .unwrap_err();
    assert_eq!(requirement(&err), "admin_only");
    assert!(!registered(&svc, "in_flight").await);
}

/// Only an administrator stores a policy; a domain-restricted policy needs a
/// valid domain, and domains are stored as registration compares them.
#[tokio::test]
async fn update_is_an_administrator_action_and_validated() {
    let admin = administrator();
    let member = Profile::new(Some("enrollment_member"));
    let svc = TestServices::new(
        MockStorage::new()
            .with_profile(admin.clone())
            .with_profile(member.clone()),
    );
    let service = enrollment(&svc);

    let err = update(&svc, &service, &member, policy(ProtoMode::AdminOnly, &[]))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{}", err.message());
    let err = service
        .update_enrollment_policy(Request::new(UpdateEnrollmentPolicyRequest {
            policy: Some(policy(ProtoMode::AdminOnly, &[])),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert_eq!(svc.storage.enrollment_policy().await.unwrap(), None);

    for bad in [
        policy(ProtoMode::DomainRestricted, &[]),
        policy(ProtoMode::DomainRestricted, &["not a domain"]),
        policy(ProtoMode::Unspecified, &[]),
        ProtoPolicy {
            invite: None,
            ..policy(ProtoMode::Open, &[])
        },
    ] {
        let err = update(&svc, &service, &admin, bad.clone())
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            Code::InvalidArgument,
            "{bad:?}: {}",
            err.message()
        );
    }
    assert_eq!(svc.storage.enrollment_policy().await.unwrap(), None);

    let stored = update(
        &svc,
        &service,
        &admin,
        policy(
            ProtoMode::DomainRestricted,
            &[" Acme.Example ", "acme.example"],
        ),
    )
    .await
    .unwrap();
    assert_eq!(stored.allowed_domains, vec!["acme.example"]);
}

/// Regression: under a closed policy the start answered a held identifier
/// with a decoy and refused a free one, so a single request told whether an
/// account exists. Both are now refused alike.
#[tokio::test]
async fn closed_policy_refuses_held_and_free_identifiers_alike() {
    let admin = administrator();
    let svc = TestServices::new(MockStorage::new().with_profile(admin.clone()));
    let service = enrollment(&svc);
    try_register(&svc, &svc, "held_name", PASSWORD, None)
        .await
        .unwrap();
    update(&svc, &service, &admin, policy(ProtoMode::AdminOnly, &[]))
        .await
        .unwrap();

    let start = |principal: &'static str| {
        let started = zkpp_client::start(PASSWORD);
        Request::new(OpaqueZkppRegistrationStartRequest {
            principal: principal.to_string(),
            registration_request: started.request,
            claim_token: None,
            invite_code: None,
            mailbox_proof: None,
        })
    };
    let held = svc
        .auth
        .opaque_zkpp_registration_start(start("held_name"))
        .await
        .unwrap_err();
    let free = svc
        .auth
        .opaque_zkpp_registration_start(start("free_name"))
        .await
        .unwrap_err();
    assert_eq!(held.code(), free.code());
    assert_eq!(requirement(&held), "admin_only");
    assert_eq!(requirement(&free), "admin_only");
}

/// Regression: a registration started while open and finished after the
/// policy closed answered ALREADY_EXISTS for a held identifier and
/// REGISTRATION_RESTRICTED for a free one. Both finishes are now refused
/// alike.
#[tokio::test]
async fn policy_closed_mid_registration_refuses_held_and_free_alike() {
    let admin = administrator();
    let svc = TestServices::new(MockStorage::new().with_profile(admin.clone()));
    let service = enrollment(&svc);
    try_register(&svc, &svc, "held_late", PASSWORD, None)
        .await
        .unwrap();

    let mut started = Vec::new();
    for principal in ["held_late", "free_late"] {
        let client = zkpp_client::start(PASSWORD);
        let response = svc
            .auth
            .opaque_zkpp_registration_start(Request::new(OpaqueZkppRegistrationStartRequest {
                principal: principal.to_string(),
                registration_request: client.request.clone(),
                claim_token: None,
                invite_code: None,
                mailbox_proof: None,
            }))
            .await
            .unwrap()
            .into_inner();
        started.push((client, response));
    }
    update(&svc, &service, &admin, policy(ProtoMode::AdminOnly, &[]))
        .await
        .unwrap();

    for (client, response) in started {
        let err = svc
            .auth
            .opaque_zkpp_registration_finish(Request::new(OpaqueZkppRegistrationFinishRequest {
                operation_id: response.history.unwrap().operation_id,
                registration_record: zkpp_client::finish(
                    client,
                    PASSWORD,
                    &response.registration_response,
                ),
                proof: None,
            }))
            .await
            .unwrap_err();
        assert_eq!(requirement(&err), "admin_only");
    }
}

/// An invite cannot ask for more uses than an invite stores.
#[tokio::test]
async fn invite_use_limit_beyond_storage_is_refused() {
    let admin = administrator();
    let svc = TestServices::new(MockStorage::new().with_profile(admin.clone()));
    let service = enrollment(&svc);
    let err = create_invite(
        &svc,
        &service,
        &admin,
        sid_proto::sid::v1::admin::CreateInviteRequest {
            max_uses: u32::MAX,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

/// An invite an administrator created, as the API creates it.
async fn invite(
    svc: &TestServices,
    service: &EnrollmentServiceImpl,
    admin: &Profile,
    max_uses: u32,
) -> sid_proto::sid::v1::admin::Invite {
    create_invite(
        svc,
        service,
        admin,
        sid_proto::sid::v1::admin::CreateInviteRequest {
            max_uses,
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

async fn create_invite(
    svc: &TestServices,
    service: &EnrollmentServiceImpl,
    admin: &Profile,
    body: sid_proto::sid::v1::admin::CreateInviteRequest,
) -> Result<sid_proto::sid::v1::admin::Invite, tonic::Status> {
    let mut request = Request::new(body);
    let bearer = fresh_token(svc, admin).await;
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    // One new command: the creation takes an operation key.
    common::name_new_command(request.metadata_mut());
    service.create_invite(request).await.map(|r| r.into_inner())
}

/// Regression: an invite-only installation refused every self-registration,
/// since none could carry an invite. A valid invite admits one registration
/// per use; a used-up, unknown or missing code is refused, with nothing
/// stored.
#[tokio::test]
async fn invite_only_admits_a_registration_per_invite_use() {
    let admin = administrator();
    let svc = TestServices::new(MockStorage::new().with_profile(admin.clone()));
    let service = enrollment(&svc);
    update(&svc, &service, &admin, policy(ProtoMode::InviteOnly, &[]))
        .await
        .unwrap();
    let code = invite(&svc, &service, &admin, 1).await.code;

    try_register_invited(&svc, &svc, "invited", PASSWORD, None, Some(&code))
        .await
        .unwrap();
    assert!(registered(&svc, "invited").await);

    for (who, presented) in [
        ("second", Some(code.as_str())),
        ("guesser", Some("ZZZZ9999")),
        ("uninvited", None),
    ] {
        let err = try_register_invited(&svc, &svc, who, PASSWORD, None, presented)
            .await
            .unwrap_err();
        assert_eq!(requirement(&err), "invite", "{who}");
        assert!(!registered(&svc, who).await, "{who}");
    }
}

/// Two registrations started with a single-use invite while it was unused:
/// the account committed first spends it, the other is refused at its commit.
#[tokio::test]
async fn single_use_invite_admits_one_of_two_in_flight() {
    let admin = administrator();
    let svc = TestServices::new(MockStorage::new().with_profile(admin.clone()));
    let service = enrollment(&svc);
    update(&svc, &service, &admin, policy(ProtoMode::InviteOnly, &[]))
        .await
        .unwrap();
    let code = invite(&svc, &service, &admin, 1).await.code;

    let start = |principal: &'static str| {
        let started = zkpp_client::start(PASSWORD);
        let request = OpaqueZkppRegistrationStartRequest {
            principal: principal.to_string(),
            registration_request: started.request.clone(),
            claim_token: None,
            invite_code: Some(code.clone()),
            mailbox_proof: None,
        };
        (started, request)
    };
    let mut prepared = Vec::new();
    for principal in ["first_in", "second_in"] {
        let (started, request) = start(principal);
        let response = svc
            .auth
            .opaque_zkpp_registration_start(Request::new(request))
            .await
            .unwrap()
            .into_inner();
        prepared.push((principal, started, response));
    }
    let mut outcomes = Vec::new();
    for (principal, started, response) in prepared {
        let outcome = svc
            .auth
            .opaque_zkpp_registration_finish(Request::new(OpaqueZkppRegistrationFinishRequest {
                operation_id: response.history.unwrap().operation_id,
                registration_record: zkpp_client::finish(
                    started,
                    PASSWORD,
                    &response.registration_response,
                ),
                proof: None,
            }))
            .await;
        outcomes.push((principal, outcome));
    }
    assert!(outcomes[0].1.is_ok());
    let err = outcomes[1].1.as_ref().unwrap_err();
    assert_eq!(requirement(err), "invite");
    assert!(registered(&svc, "first_in").await);
    assert!(!registered(&svc, "second_in").await);
}

/// Regression: the stored invite defaults were ignored; an invite created
/// without its own limits got one use and no expiry whatever was stored.
#[tokio::test]
async fn new_invites_take_the_stored_defaults() {
    let admin = administrator();
    let svc = TestServices::new(MockStorage::new().with_profile(admin.clone()));
    let service = enrollment(&svc);
    let mut defaults = policy(ProtoMode::InviteOnly, &[]);
    defaults.invite = Some(InviteConfig {
        default_max_uses: 5,
        default_expiry_hours: 48,
    });
    update(&svc, &service, &admin, defaults).await.unwrap();

    let created = invite(&svc, &service, &admin, 0).await;
    assert_eq!(created.max_uses, 5);
    let expires = created.expires_at.expect("the default expiry").seconds;
    let in_48h = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(48)).as_second();
    assert!((expires - in_48h).abs() <= 60, "{expires} vs {in_48h}");

    // The request's own limit wins over the default.
    assert_eq!(invite(&svc, &service, &admin, 2).await.max_uses, 2);

    // An unlimited invite stays reachable under a default limit, and asking
    // for both a limit and none is refused.
    let unlimited = create_invite(
        &svc,
        &service,
        &admin,
        sid_proto::sid::v1::admin::CreateInviteRequest {
            unlimited_uses: true,
            application_id: None,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(unlimited.max_uses, 0);
    let err = create_invite(
        &svc,
        &service,
        &admin,
        sid_proto::sid::v1::admin::CreateInviteRequest {
            unlimited_uses: true,
            application_id: None,
            max_uses: 3,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // A never-expiring invite stays reachable under a default expiry, and
    // asking for both an expiry and none is refused.
    let forever = create_invite(
        &svc,
        &service,
        &admin,
        sid_proto::sid::v1::admin::CreateInviteRequest {
            never_expires: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(forever.expires_at.is_none());
    let err = create_invite(
        &svc,
        &service,
        &admin,
        sid_proto::sid::v1::admin::CreateInviteRequest {
            never_expires: true,
            expires_at: Some(prost_types::Timestamp {
                seconds: (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).as_second(),
                nanos: 0,
            }),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

/// The public UI settings follow the stored mode: the policy an
/// administrator commits is what the pages read next, with no restart and no
/// wait for the periodic read; a new subscriber starts with the current
/// projection and then receives the next one.
/// Bug prevented: the registration link shown under a mode that admits no
/// visitor, because the projection was never told of the change.
#[tokio::test]
async fn public_settings_follow_the_stored_mode() {
    use sid::public_settings::{PublicSettings, Served};
    use sid_proto::sid::v1::ui::public_ui_settings_service_server::PublicUiSettingsService;
    use sid_server::grpc::public_ui_settings_service::PublicUiSettingsServiceImpl;
    use tokio_stream::StreamExt;

    let admin = administrator();
    let svc = TestServices::new(MockStorage::new().with_profile(admin.clone()));
    let public = PublicSettings::open(
        svc.storage.clone(),
        Served {
            registration: true,
            password_reset: false,
            passkeys: true,
        },
    )
    .await
    .unwrap();
    let service = enrollment(&svc).projected_to(public.clone());
    let addresses = sid::public_settings::PasskeyAddresses::new(
        common::test_webauthn(svc.storage.clone()),
        None,
    );
    let pages = PublicUiSettingsServiceImpl::new(public, Some(std::sync::Arc::new(addresses)));
    let read = || async {
        pages
            .get_public_ui_settings(Request::new(()))
            .await
            .unwrap()
            .into_inner()
    };

    update(&svc, &service, &admin, policy(ProtoMode::Open, &[]))
        .await
        .unwrap();
    let open = read().await;
    assert!(open.registration_open);
    assert_eq!(open.sign_in_methods, ["opaque", "webauthn"]);
    // This composition serves no reset mail.
    assert!(!open.password_reset_open);

    // A browser page reads what holds at its own origin.
    for (origin, methods) in [
        ("https://sid.example.com", vec!["opaque", "webauthn"]),
        ("https://app.example.net", vec!["opaque"]),
    ] {
        let mut request = Request::new(());
        request
            .metadata_mut()
            .insert("origin", origin.parse().unwrap());
        let told = pages.get_public_ui_settings(request).await.unwrap();
        assert_eq!(told.into_inner().sign_in_methods, methods, "{origin}");
    }

    let mut watched = pages
        .watch_public_ui_settings(Request::new(()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(watched.next().await.unwrap().unwrap(), open);

    update(&svc, &service, &admin, policy(ProtoMode::InviteOnly, &[]))
        .await
        .unwrap();
    let closed = read().await;
    assert!(!closed.registration_open);
    assert!(closed.revision > open.revision);
    assert_eq!(watched.next().await.unwrap().unwrap(), closed);
}
