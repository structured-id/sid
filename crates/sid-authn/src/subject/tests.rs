use super::*;
use jiff::Timestamp;
use sid_core::models::oauth2_client::{
    ApplicationType, LoginStrategy, SubjectType, TokenEndpointAuthMethod,
};
use sid_core::models::oidc_issuer::IssuerHandle;
use sid_core::models::security_policy::EnforcementMode;
use sid_core::models::{BindingId, IssuerId, OrgId, Principal, Profile, ProfileType, ProjectId};
use sid_storage::sqlite::SqliteBackend;

fn org_a() -> OrgId {
    OrgId::parse("0192f3a4-7c1e-7b2a-8000-000000000001").unwrap()
}

fn org_b() -> OrgId {
    OrgId::parse("0192f3a5-1d2b-7c3d-8000-000000000002").unwrap()
}

/// The local issuer of an installation whose organization is `org`.
fn local_issuer(org: OrgId) -> OidcIssuer {
    let handle = IssuerHandle::generate();
    OidcIssuer {
        id: IssuerId::generate(),
        canonical_url: format!("https://sid.example.com/i/{handle}"),
        handle,
        authority: IssuerAuthority::Local,
        recipient_org: org,
        created_at: Timestamp::now(),
    }
}

async fn storage_with_profile() -> (SqliteBackend, Profile) {
    let storage = SqliteBackend::new_in_memory().await.unwrap();
    let profile = Profile::new(Some("subject-holder"));
    storage
        .create_profile(&profile, AuditEntry::system("test", "profile").into())
        .await
        .unwrap();
    (storage, profile)
}

fn make_client(subject_type: SubjectType) -> OAuth2Client {
    OAuth2Client {
        client_id: "test-client".to_string(),
        project_id: ProjectId::SYSTEM,
        application_id: sid_core::models::ApplicationId::generate(),
        default_resource: None,
        application_type: ApplicationType::Web,
        client_secret_hash: Some(b"hash".to_vec()),
        jwks: None,
        participant_admission: None,
        redirect_uris: vec!["https://app.sid.example.com/callback".to_string()],
        allowed_scopes: vec!["openid".into()],
        grant_types: vec!["authorization_code".into()],
        client_name: "Test".to_string(),
        logo_uri: None,
        active: true,
        token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretPost,
        response_types: vec!["code".into()],
        subject_type,
        id_token_signed_response_alg: sid_core::models::SigningAlgorithm::Rs256,
        sector_identifier_uri: None,
        contacts: vec![],
        client_id_issued_at: Timestamp::now(),
        client_secret_expires_at: None,
        registration_iat: None,
        registration_access_token_hash: None,
        required_acr: None,
        required_amr: vec![],
        enforcement_mode: EnforcementMode::Audit,
        min_device_assurance: None,
        require_verified_email: None,
        require_verified_phone: None,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: false,
        backchannel_logout_retries: sid_core::models::LogoutRetries::DEFAULT,
        post_logout_redirect_uris: vec![],
        dpop: Default::default(),
        claim_mappings: vec![],
        claim_requests: vec![],
        login_strategy: LoginStrategy::LocalFirst,
        show_federation_button: true,
        federation_timeout_ms: 500,
        unified_input: false,
        org_id: Some(org_a()),
        revision: 0,
        created_at: Timestamp::now(),
    }
}

async fn binding_sub(storage: &SqliteBackend, profile: &Profile, client: &OAuth2Client) -> String {
    resolve_subject(storage, profile, client, SubjectRule::OrganizationBinding)
        .await
        .unwrap()
}

/// A local issuer serves its installation's own organization, whose Profiles
/// it manages: the hop to that organization's application is the managed
/// Profile rule whatever subject type the client registered with.
#[test]
fn test_local_issuer_to_own_application_is_managed_profile() {
    let issuer = local_issuer(org_a());
    for subject_type in [SubjectType::Public, SubjectType::Pairwise] {
        assert_eq!(
            SubjectRule::for_hop(&issuer, &make_client(subject_type), org_a()).unwrap(),
            SubjectRule::ManagedProfile
        );
    }
}

/// An installation's issuer for another organization (its registered foreign
/// recipient) does not make that recipient internal: the hop to that
/// organization's application carries the Profile's Binding to it, never
/// the ProfileId, whatever subject type the client registered with. Bug
/// prevented: an installation that issues directly to a partner disclosing
/// its own Profile identifiers there because the issuing process is local.
#[tokio::test]
async fn test_local_issuer_to_a_foreign_recipient_is_its_binding() {
    let issuer = local_issuer(org_b());
    let mut client = make_client(SubjectType::Public);
    client.org_id = Some(org_b());
    for subject_type in [SubjectType::Public, SubjectType::Pairwise] {
        client.subject_type = subject_type;
        assert_eq!(
            SubjectRule::for_hop(&issuer, &client, org_a()).unwrap(),
            SubjectRule::OrganizationBinding
        );
    }
    assert_eq!(
        SubjectRule::for_resource(&issuer, org_a()),
        SubjectRule::OrganizationBinding
    );
    // What the token carries is the Binding to that organization.
    let (storage, profile) = storage_with_profile().await;
    let rule = SubjectRule::for_hop(&issuer, &client, org_a()).unwrap();
    let sub = resolve_subject(&storage, &profile, &client, rule)
        .await
        .unwrap();
    assert_ne!(sub, profile.id.to_string());
    let binding = storage
        .find_service_binding(profile.id, &binding_scope(&client).unwrap())
        .await
        .unwrap()
        .expect("the Binding to the foreign recipient");
    assert_eq!(sub, binding.binding_id.to_string());
}

/// A registered resource of a local issuer belongs to its organization: the
/// hop to it follows the same rule as the hop to that organization's clients.
#[test]
fn test_local_issuer_to_its_resource_is_managed_profile() {
    let issuer = local_issuer(org_a());
    assert_eq!(
        SubjectRule::for_resource(&issuer, org_a()),
        SubjectRule::for_hop(&issuer, &make_client(SubjectType::Public), org_a()).unwrap()
    );
    assert_eq!(
        SubjectRule::for_resource(&issuer, org_a()),
        SubjectRule::ManagedProfile
    );
}

/// A client of another organization, or of none, is not a recipient of the
/// issuer: no rule is guessed for it.
#[test]
fn test_client_outside_the_issuers_organization_has_no_rule() {
    let issuer = local_issuer(org_b());
    for managing in [org_a(), org_b()] {
        assert!(
            SubjectRule::for_hop(&issuer, &make_client(SubjectType::Public), managing).is_err()
        );
    }
    let mut orphan = make_client(SubjectType::Public);
    orphan.org_id = None;
    assert!(SubjectRule::for_hop(&local_issuer(org_a()), &orphan, org_a()).is_err());
}

/// The managed Profile rule gives the ProfileId and allocates no binding,
/// even for a client stored with pairwise metadata.
#[tokio::test]
async fn test_managed_profile_is_the_profile_id() {
    let (storage, profile) = storage_with_profile().await;
    let client = make_client(SubjectType::Pairwise);
    let sub = resolve_subject(&storage, &profile, &client, SubjectRule::ManagedProfile)
        .await
        .unwrap();
    assert_eq!(sub, profile.id.to_string());
    assert!(
        storage
            .find_service_binding(profile.id, &binding_scope(&client).unwrap())
            .await
            .unwrap()
            .is_none()
    );
}

/// The organization Binding rule gives the BindingId: a bare UUIDv7, never
/// the ProfileId, no prefix, and not derived from a secret, even for a client
/// stored with public metadata.
#[tokio::test]
async fn test_organization_binding_is_the_binding_id() {
    let (storage, profile) = storage_with_profile().await;
    let client = make_client(SubjectType::Public);
    let res = binding_sub(&storage, &profile, &client).await;

    let binding_id = BindingId::parse(&res).expect("the subject is a BindingId");
    assert_ne!(res, profile.id.to_string());
    let stored = storage
        .find_service_binding(profile.id, &binding_scope(&client).unwrap())
        .await
        .unwrap()
        .expect("the first visit allocated a binding");
    assert_eq!(stored.binding_id, binding_id);
}

#[tokio::test]
async fn test_binding_is_stable() {
    let (storage, profile) = storage_with_profile().await;
    let client = make_client(SubjectType::Public);
    let first = binding_sub(&storage, &profile, &client).await;
    let again = binding_sub(&storage, &profile, &client).await;
    assert_eq!(first, again, "same profile and organization, same sub");
}

/// Clients of different organizations see unlinkable subjects.
#[tokio::test]
async fn test_different_orgs_different_binding() {
    let (storage, profile) = storage_with_profile().await;
    let client_a = make_client(SubjectType::Public);
    let mut client_b = make_client(SubjectType::Public);
    client_b.org_id = Some(org_b());

    assert_ne!(
        binding_sub(&storage, &profile, &client_a).await,
        binding_sub(&storage, &profile, &client_b).await,
        "different organizations must produce different subs"
    );
}

/// The sector document a client registered with does not choose its
/// subjects: two clients of one organization with different sectors share
/// them, so a registrant cannot enter another organization's subject space
/// by naming its sector.
#[tokio::test]
async fn test_sector_does_not_choose_the_scope() {
    let (storage, profile) = storage_with_profile().await;
    let mut client_a = make_client(SubjectType::Public);
    client_a.client_id = "client-a".to_string();
    client_a.sector_identifier_uri = Some("https://a.sid.example.com/uris.json".to_string());
    let mut client_b = make_client(SubjectType::Public);
    client_b.client_id = "client-b".to_string();
    client_b.sector_identifier_uri = Some("https://b.sid.example.com/uris.json".to_string());

    assert_eq!(
        binding_sub(&storage, &profile, &client_a).await,
        binding_sub(&storage, &profile, &client_b).await,
    );
}

/// Looking up the subject a client knows allocates nothing: before the first
/// visit there is none, after it the same value the token carried; under the
/// managed Profile rule it is the ProfileId.
#[tokio::test]
async fn test_known_subject_allocates_nothing() {
    let (storage, profile) = storage_with_profile().await;
    let client = make_client(SubjectType::Public);
    let known = |rule| known_subject(&storage, &profile, &client, rule);
    assert_eq!(known(SubjectRule::OrganizationBinding).await.unwrap(), None);

    let issued = binding_sub(&storage, &profile, &client).await;
    assert_eq!(
        known(SubjectRule::OrganizationBinding).await.unwrap(),
        Some(issued)
    );
    assert_eq!(
        known(SubjectRule::ManagedProfile).await.unwrap(),
        Some(profile.id.to_string())
    );
}

/// A session's recorded subject stands only while the Profile's binding to
/// the recipient organization is that very binding. Under the organization
/// binding rule a recorded binding the store does not hold (removed, or never
/// this Profile's) does not stand and is not made anew by the check; the
/// binding the Profile does hold stands, and another value beside it does
/// not and leaves it as it was.
/// Bug prevented: an old grant resolving its subject again allocated a new
/// binding in place of the one it was issued.
#[tokio::test]
async fn test_a_recorded_binding_stands_only_while_it_is_the_profiles() {
    let (storage, profile) = storage_with_profile().await;
    let client = make_client(SubjectType::Pairwise);
    let rule = SubjectRule::OrganizationBinding;
    let scope = binding_scope(&client).unwrap();

    // The binding the session was issued is not held: it does not stand, and
    // the check allocates none.
    let gone = uuid::Uuid::now_v7();
    assert!(
        !subject_stands(&storage, &profile, &client, rule, gone)
            .await
            .unwrap()
    );
    assert!(
        storage
            .find_service_binding(profile.id, &scope)
            .await
            .unwrap()
            .is_none(),
        "the check allocated a binding for an old grant"
    );

    // The binding the Profile holds stands; another value does not, and the
    // held binding is unchanged.
    let held = uuid::Uuid::parse_str(&binding_sub(&storage, &profile, &client).await).unwrap();
    assert!(
        subject_stands(&storage, &profile, &client, rule, held)
            .await
            .unwrap()
    );
    assert!(
        !subject_stands(&storage, &profile, &client, rule, gone)
            .await
            .unwrap()
    );
    assert_eq!(
        storage
            .find_service_binding(profile.id, &scope)
            .await
            .unwrap()
            .map(|b| *b.binding_id.as_uuid()),
        Some(held)
    );

    // Under the managed Profile rule the ProfileId stands and nothing else.
    let managed = SubjectRule::ManagedProfile;
    assert!(
        subject_stands(&storage, &profile, &client, managed, *profile.id.as_uuid())
            .await
            .unwrap()
    );
    assert!(
        !subject_stands(&storage, &profile, &client, managed, held)
            .await
            .unwrap()
    );
}

/// The local reference record of an identity admitted through federation, and
/// the subject its trusted issuer named for this installation.
async fn storage_with_received_identity() -> (SqliteBackend, Profile, uuid::Uuid) {
    let storage = SqliteBackend::new_in_memory().await.unwrap();
    let received = uuid::Uuid::now_v7();
    let profile = register_received(&storage, received).await.unwrap();
    (storage, profile, received)
}

/// Register the reference record of the identity an upstream issuer names
/// `received` here, as federated admission does: the record, its assignment
/// and the subject it is issued under, in one transaction.
async fn register_received(
    storage: &SqliteBackend,
    received: uuid::Uuid,
) -> sid_core::Result<Profile> {
    let mut profile = Profile::new(None::<&str>);
    profile.profile_type = ProfileType::Federated;
    let registration = sid_core::models::NewRegistration {
        profile: profile.clone(),
        principal: Principal::new_federated_subject(
            profile.id,
            "https://upstream.sid.example.com/i/recipient",
            &received.to_string(),
        ),
        email: None,
        phone: None,
        credential: None,
        source: None,
        target: sid_core::models::RegistrationTarget::NewProfile,
        history: None,
        enrollment: None,
        source_recording: sid_core::models::SourceRecording::AsGiven,
        webauthn_user_handle: None,
    };
    storage
        .register_profile(&registration, AuditEntry::system("test", "record").into())
        .await?;
    Ok(profile)
}

/// A received identity's record whose assignment was released no longer
/// owns its subject: the installation's applications get nothing for it, and
/// a grant recorded under that subject no longer stands.
/// Bug prevented: a released assignment left the record issuing the subject
/// as a live authority.
#[tokio::test]
async fn test_a_released_assignment_issues_no_subject() {
    let (storage, profile, received) = storage_with_received_identity().await;
    let client = make_client(SubjectType::Public);
    let rule = SubjectRule::ManagedProfile;
    let assignment = storage
        .get_principals_by_profile(profile.id)
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("the record's assignment");
    assert!(
        storage
            .unbind_principal(
                assignment.id,
                profile.id,
                AuditEntry::system("test", "release").into()
            )
            .await
            .unwrap()
    );

    assert_eq!(storage.issued_subject_owner(received).await.unwrap(), None);
    assert!(
        resolve_subject(&storage, &profile, &client, rule)
            .await
            .is_err()
    );
    assert!(
        !subject_stands(&storage, &profile, &client, rule, received)
            .await
            .unwrap()
    );
}

/// A received subject that is already a local Profile's id is never issued
/// for a second account: the registration is refused with nothing written,
/// and the local Profile keeps its subject.
/// Bug prevented: two accounts answering to one `sub` at the installation's
/// own applications.
#[tokio::test]
async fn test_a_received_subject_held_by_a_local_profile_is_refused() {
    let (storage, local) = storage_with_profile().await;
    let taken = *local.id.as_uuid();

    assert!(matches!(
        register_received(&storage, taken).await,
        Err(sid_core::Error::Conflict(_))
    ));
    assert_eq!(
        storage.issued_subject_owner(taken).await.unwrap(),
        Some(local.id)
    );
}

/// An identity admitted through federation keeps, at the installation's own
/// applications, the opaque subject its trusted issuer named for this
/// installation: issuing locally does not make it a locally owned Profile.
/// Its token, its later lookups and a session recorded under it all agree on
/// that subject, and the record's row id is never one of them.
/// Bug prevented: the own-organization rule handed the reference record's
/// local row id to the installation's applications in place of the received
/// identity.
#[tokio::test]
async fn test_a_received_identity_keeps_its_received_subject() {
    let (storage, profile, received) = storage_with_received_identity().await;
    let client = make_client(SubjectType::Public);
    let rule = SubjectRule::for_hop(&local_issuer(org_a()), &client, org_a()).unwrap();

    let sub = resolve_subject(&storage, &profile, &client, rule)
        .await
        .unwrap();
    assert_eq!(sub, received.to_string());
    assert_ne!(sub, profile.id.to_string());
    assert_eq!(
        known_subject(&storage, &profile, &client, rule)
            .await
            .unwrap(),
        Some(received.to_string())
    );
    assert!(
        subject_stands(&storage, &profile, &client, rule, received)
            .await
            .unwrap()
    );
    assert!(
        !subject_stands(&storage, &profile, &client, rule, *profile.id.as_uuid())
            .await
            .unwrap()
    );
    assert!(
        storage
            .find_service_binding(profile.id, &binding_scope(&client).unwrap())
            .await
            .unwrap()
            .is_none(),
        "the received identity got a Binding of its own here"
    );
}

/// A received identity is not given a second organizational Binding by the
/// installation that admitted it: the hop to another organization has no
/// subject for it, and nothing is allocated.
#[tokio::test]
async fn test_a_received_identity_gets_no_second_binding() {
    let (storage, profile, _) = storage_with_received_identity().await;
    let mut foreign = make_client(SubjectType::Public);
    foreign.org_id = Some(org_b());
    let rule = SubjectRule::for_hop(&local_issuer(org_b()), &foreign, org_a()).unwrap();
    assert_eq!(rule, SubjectRule::OrganizationBinding);

    assert!(
        resolve_subject(&storage, &profile, &foreign, rule)
            .await
            .is_err()
    );
    assert_eq!(
        known_subject(&storage, &profile, &foreign, rule)
            .await
            .unwrap(),
        None
    );
    assert!(
        storage
            .find_service_binding(profile.id, &binding_scope(&foreign).unwrap())
            .await
            .unwrap()
            .is_none(),
        "a second Binding was allocated for the received identity"
    );
}

/// Projects do not split an organization's subjects: clients in two projects
/// of one organization see the same subject.
#[tokio::test]
async fn test_projects_of_one_org_share_the_binding() {
    let (storage, profile) = storage_with_profile().await;
    let client_a = make_client(SubjectType::Public);
    let mut client_b = make_client(SubjectType::Public);
    client_b.client_id = "other-project-client".to_string();
    client_b.project_id = ProjectId::generate();

    assert_eq!(
        binding_sub(&storage, &profile, &client_a).await,
        binding_sub(&storage, &profile, &client_b).await,
    );
}

/// The scope is the client's organization, never a host.
#[test]
fn test_scope_is_the_organization() {
    let mut client = make_client(SubjectType::Public);
    client.sector_identifier_uri =
        Some("https://sector.sid.example.com/redirect_uris.json".to_string());
    assert_eq!(
        binding_scope(&client).unwrap().as_str(),
        org_a().to_string()
    );
}

/// A client registered outside any organization gets no binding: its scope
/// is never guessed from a host or the client id, which anyone registering
/// could choose.
#[test]
fn test_client_without_org_has_no_scope() {
    let mut client = make_client(SubjectType::Public);
    client.org_id = None;
    assert!(binding_scope(&client).is_err());
}

#[tokio::test]
async fn test_org_id_stable_across_domain_rename() {
    let (storage, profile) = storage_with_profile().await;
    let mut before = make_client(SubjectType::Public);
    before.redirect_uris = vec!["https://old-domain.com/cb".to_string()];
    let mut after = before.clone();
    after.redirect_uris = vec!["https://new-domain.com/cb".to_string()];

    assert_eq!(
        binding_sub(&storage, &profile, &before).await,
        binding_sub(&storage, &profile, &after).await,
        "domain change must NOT affect sub when org_id is set"
    );
}

/// Several applications of one organization share its binding.
#[tokio::test]
async fn test_same_org_different_clients_same_binding() {
    let (storage, profile) = storage_with_profile().await;
    let mut client_a = make_client(SubjectType::Public);
    client_a.client_id = "client-alpha".to_string();
    client_a.redirect_uris = vec!["https://alpha.sid.example.com/cb".to_string()];
    let mut client_b = client_a.clone();
    client_b.client_id = "client-beta".to_string();
    client_b.redirect_uris = vec!["https://beta.sid.example.com/cb".to_string()];

    assert_eq!(
        binding_sub(&storage, &profile, &client_a).await,
        binding_sub(&storage, &profile, &client_b).await,
        "all clients in same org must produce the same binding"
    );
}
