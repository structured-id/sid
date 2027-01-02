use super::*;

/// A project and an initial access token travel as their identifiers'
/// bytes; the system project's nil identifier is read back as the system
/// project, and a malformed one is refused on its field.
#[test]
fn test_project_and_iat_wire_ids() {
    let project = ProjectId::generate();
    let wire: sid_ids_proto::ProjectId = project.into();
    assert_eq!(wire_id(Some(&wire), "project_id").unwrap(), project);
    let system: sid_ids_proto::ProjectId = ProjectId::SYSTEM.into();
    let read: ProjectId = wire_id(Some(&system), "project_id").unwrap();
    assert!(read.is_system());
    let bad = sid_ids_proto::ProjectId { value: vec![0; 3] };
    match ProjectError::from(
        wire_id::<sid_ids_proto::ProjectId>(Some(&bad), "project_id").unwrap_err(),
    ) {
        ProjectError::InvalidField { field, .. } => assert_eq!(field, "project_id"),
        other => panic!("refused as {other:?}"),
    }

    let iat = InitialAccessTokenId::generate();
    let wire: sid_ids_proto::InitialAccessTokenId = iat.into();
    assert_eq!(wire_id(Some(&wire), "id").unwrap(), iat);
}

#[test]
fn test_proto_to_app_type() {
    assert_eq!(
        proto_to_app_type(v1::ApplicationType::Web.into()),
        ApplicationType::Web
    );
    assert_eq!(
        proto_to_app_type(v1::ApplicationType::Native.into()),
        ApplicationType::Native
    );
    assert_eq!(
        proto_to_app_type(v1::ApplicationType::Api.into()),
        ApplicationType::Api
    );
    assert_eq!(
        proto_to_app_type(v1::ApplicationType::Spa.into()),
        ApplicationType::Spa
    );
    // Unspecified defaults to Web
    assert_eq!(
        proto_to_app_type(v1::ApplicationType::Unspecified.into()),
        ApplicationType::Web
    );
}

#[test]
fn test_generate_client_secret_length() {
    let secret = generate_client_secret();
    assert_eq!(secret.expose_secret().len(), 64); // 32 bytes * 2 hex chars
}

#[test]
fn test_generate_client_secret_unique() {
    let s1 = generate_client_secret();
    let s2 = generate_client_secret();
    assert_ne!(s1.expose_secret(), s2.expose_secret());
}

#[test]
fn test_hash_secret_produces_argon2_hash() {
    let secret = "test_secret_value";
    let hash = hash_secret(secret).unwrap();
    assert!(hash.starts_with("$argon2id$"));
}

#[test]
fn test_hash_secret_different_salts() {
    let secret = "same_secret";
    let h1 = hash_secret(secret).unwrap();
    let h2 = hash_secret(secret).unwrap();
    assert_ne!(h1, h2); // different salts
}

#[test]
fn test_application_type_mapping_roundtrip() {
    for app_type in [
        ApplicationType::Web,
        ApplicationType::Native,
        ApplicationType::Api,
        ApplicationType::Spa,
    ] {
        let proto_type = sid_authn::registered_client::application_type_to_proto(app_type);
        let back = proto_to_app_type(proto_type.into());
        assert_eq!(back, app_type);
    }
}

/// A refusal the registration rules give for its metadata keeps which check
/// refused it; an ended or used-up initial access token is its own refusal,
/// and any other failure of the rules is internal.
#[test]
fn test_dcr_refusals_keep_their_check() {
    let metadata = dcr::DcrError::InvalidRedirectUri("not a URI".into());
    assert!(metadata.metadata_error().is_some());
    match dcr_refusal(metadata, RegistrationCheck::TokenPolicy) {
        ProjectError::Registration { check, .. } => {
            assert_eq!(check, RegistrationCheck::TokenPolicy)
        }
        other => panic!("refused as {other:?}"),
    }
    assert!(matches!(
        dcr_refusal(dcr::DcrError::IatExpired, RegistrationCheck::Metadata),
        ProjectError::IatEnded
    ));
    assert!(matches!(
        dcr_refusal(dcr::DcrError::IatRevoked, RegistrationCheck::Metadata),
        ProjectError::IatEnded
    ));
    // A used-up token is unusable, as the registration transaction finds it.
    assert!(matches!(
        dcr_refusal(
            dcr::DcrError::IatClientLimitReached { max: 1 },
            RegistrationCheck::TokenPolicy
        ),
        ProjectError::IatUnusable
    ));
}

/// Projects of an installation over `keys`, with a project created.
pub(super) async fn installation_over(
    keys: Arc<dyn sid_keys::KeyManager>,
) -> (
    Projects,
    Caller,
    Option<sid_ids_proto::ProjectId>,
    Arc<dyn StorageBackend>,
) {
    use crate::test_support::{administrator, operation, storage, stored_profile};
    let storage: Arc<dyn StorageBackend> = storage().await;
    let org = sid_authn::instance_org::ensure(storage.as_ref())
        .await
        .unwrap();
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        org.id,
    )
    .await
    .unwrap();
    let signers = Arc::new(sid_authn::issuer::IssuerRegistry::new(
        storage.clone(),
        keys,
    ));
    let projects = Projects::new(storage.clone(), issuer, signers);
    let admin = administrator(stored_profile(storage.as_ref(), "admin").await);
    let created = projects
        .create_project(
            &admin,
            operation(storage.as_ref(), "project").await,
            CreateProjectRequest {
                name: "Apps".into(),
                description: String::new(),
                owner_profile_id: None,
            },
        )
        .await
        .unwrap();
    (projects, admin, created.id, storage)
}

/// Following the page tokens reads every project and every application of a
/// project once; a token no listing issued is refused on its field. Bug
/// prevented: an installation with more of them than one page holds showing
/// only the first page, with nothing saying there are more.
#[tokio::test]
async fn listings_are_read_page_by_page_to_the_end() {
    use crate::test_support::{keys, operation};
    let (projects, admin, project, storage) = installation_over(keys()).await;
    for name in ["One", "Two", "Three"] {
        projects
            .create_project(
                &admin,
                operation(storage.as_ref(), &format!("project {name}")).await,
                CreateProjectRequest {
                    name: name.into(),
                    description: String::new(),
                    owner_profile_id: None,
                },
            )
            .await
            .unwrap();
        projects
            .create_application(
                &admin,
                operation(storage.as_ref(), &format!("application {name}")).await,
                CreateApplicationRequest {
                    project_id: project.clone(),
                    name: name.into(),
                    client: Some(web_client(v1::IdTokenSigningAlgorithm::Unspecified)),
                    resource: None,
                    org_id: None,
                    operated_by_organization: false,
                    pages: None,
                },
            )
            .await
            .unwrap();
    }

    let mut applications = Vec::new();
    let mut page_token = String::new();
    loop {
        let page = projects
            .list_applications(
                &admin,
                ListApplicationsRequest {
                    project_id: project.clone(),
                    page_size: 2,
                    page_token,
                },
            )
            .await
            .unwrap();
        assert!(page.applications.len() <= 2);
        applications.extend(page.applications.into_iter().map(|a| a.name));
        page_token = page.next_page_token;
        if page_token.is_empty() {
            break;
        }
    }
    applications.sort();
    assert_eq!(applications, ["One", "Three", "Two"]);

    let whole = projects
        .list_projects(&admin, ListProjectsRequest::default())
        .await
        .unwrap();
    let mut read = Vec::new();
    let mut page_token = String::new();
    loop {
        let page = projects
            .list_projects(
                &admin,
                ListProjectsRequest {
                    page_size: 1,
                    page_token,
                },
            )
            .await
            .unwrap();
        read.extend(page.projects);
        page_token = page.next_page_token;
        if page_token.is_empty() {
            break;
        }
    }
    assert!(read.len() >= 4);
    assert_eq!(read, whole.projects);

    let refused = [
        projects
            .list_applications(
                &admin,
                ListApplicationsRequest {
                    project_id: project,
                    page_size: 2,
                    page_token: "-1".into(),
                },
            )
            .await
            .unwrap_err(),
        projects
            .list_projects(
                &admin,
                ListProjectsRequest {
                    page_size: 2,
                    page_token: "x".into(),
                },
            )
            .await
            .unwrap_err(),
    ];
    for refused in refused {
        match refused {
            ProjectError::InvalidField { field, .. } => assert_eq!(field, "page_token"),
            other => panic!("refused as {other:?}"),
        }
    }
}

/// A web client's settings agreeing `algorithm` for its ID tokens.
pub(super) fn web_client(algorithm: v1::IdTokenSigningAlgorithm) -> ClientRoleSettings {
    ClientRoleSettings {
        r#type: v1::ApplicationType::Web as i32,
        redirect_uris: vec!["https://app.sid.example.com/callback".into()],
        id_token_signed_response_alg: algorithm.into(),
        ..ClientRoleSettings::default()
    }
}

/// An administrator states that the organization operates an application, when
/// creating it or later; an edit that does not mention it leaves it, and
/// repeating an older edit answers that edit's result without restoring what a
/// later one withdrew. The installation's own integration follows its
/// deployment. Bug prevented: a retried request bringing back consentless
/// access an administrator had ended.
#[tokio::test]
async fn an_administrator_states_who_operates_an_application() {
    use crate::test_support::operation;
    let (projects, admin, project, storage) = installation_over(crate::test_support::keys()).await;
    let created = projects
        .create_application(
            &admin,
            operation(storage.as_ref(), "create").await,
            CreateApplicationRequest {
                project_id: project.clone(),
                name: "Payroll".into(),
                client: Some(web_client(v1::IdTokenSigningAlgorithm::Unspecified)),
                resource: None,
                org_id: None,
                operated_by_organization: true,
                pages: None,
            },
        )
        .await
        .unwrap()
        .response
        .application
        .unwrap();
    assert!(created.operated_by_organization);
    let id: ApplicationId = wire_id(created.id.as_ref(), "id").unwrap();

    let edit = |key: &'static str, name: Option<&str>, operated: Option<bool>| {
        let request = UpdateApplicationRequest {
            id: created.id.clone(),
            name: name.map(Into::into),
            operated_by_organization: operated,
            ..Default::default()
        };
        let (projects, admin, storage) = (&projects, &admin, &storage);
        async move {
            let operation = operation(storage.as_ref(), key).await;
            projects
                .update_application(admin, operation, request)
                .await
                .unwrap()
                .operated_by_organization
        }
    };
    let stored = || async {
        storage
            .get_application(id)
            .await
            .unwrap()
            .unwrap()
            .operated_by_organization
    };
    assert!(edit("rename", Some("Salaries"), None).await);
    assert!(!edit("withdraw", None, Some(false)).await);
    assert!(edit("state", None, Some(true)).await);
    assert!(!edit("withdraw-again", None, Some(false)).await);
    assert!(
        edit("state", None, Some(true)).await,
        "the retry answers the edit it repeats"
    );
    assert!(!stored().await, "and changes nothing");

    let system = model::Application {
        id: ApplicationId::generate(),
        system: Some(model::SystemIntegration::Account),
        operated_by_organization: true,
        pages: None,
        ..storage.get_application(id).await.unwrap().unwrap()
    };
    storage
        .create_application(
            &system,
            None,
            None,
            AuditEntry::system("test", "integration").into(),
        )
        .await
        .unwrap();
    let refused = projects
        .update_application(
            &admin,
            operation(storage.as_ref(), "integration").await,
            UpdateApplicationRequest {
                id: Some(system.id.into()),
                name: None,
                operated_by_organization: Some(false),
                ..Default::default()
            },
        )
        .await;
    assert!(
        matches!(&refused, Err(ProjectError::SystemManaged { application, .. }) if *application == system.id),
        "{refused:?}"
    );
}

/// On a host whose provider makes no RSA key, a client role that names no
/// algorithm agrees RS256 all the same and is refused, nothing created; one
/// that agrees EdDSA is created with it, and an OAuth client allowed no
/// `openid` is created with the default it never uses. On the default host
/// both agree. Bug prevented: a client silently given EdDSA for an RS256
/// default, promised RS256 by an issuer that cannot sign it, or an OAuth-only
/// client refused for an ID token it is never issued.
#[tokio::test]
async fn a_client_agrees_only_an_algorithm_its_issuer_signs() {
    use crate::test_support::operation;
    use v1::IdTokenSigningAlgorithm as Alg;
    let (projects, admin, project, storage) =
        installation_over(crate::test_support::rustcrypto_keys()).await;
    let create = |name: &'static str, algorithm: Alg| {
        let projects = &projects;
        let admin = &admin;
        let project = project.clone();
        let storage = storage.clone();
        async move {
            projects
                .create_application(
                    admin,
                    operation(storage.as_ref(), name).await,
                    CreateApplicationRequest {
                        operated_by_organization: false,
                        pages: None,
                        project_id: project,
                        name: name.into(),
                        client: Some(web_client(algorithm)),
                        resource: None,
                        org_id: None,
                    },
                )
                .await
        }
    };
    let Err(refused) = create("default", Alg::Unspecified).await else {
        panic!("RS256 is the default, and this issuer signs none");
    };
    assert!(
        matches!(
            refused,
            ProjectError::Metadata {
                field: "id_token_signed_response_alg",
                ..
            }
        ),
        "{refused:?}"
    );
    let created = create("eddsa", Alg::Eddsa)
        .await
        .expect("EdDSA agreed explicitly");
    let client = created
        .response
        .application
        .and_then(|app| app.client)
        .expect("the client role");
    assert_eq!(client.id_token_signed_response_alg, i32::from(Alg::Eddsa));

    // An OAuth client allowed no `openid` is never issued an ID token: the
    // RS256 default needs no signing key, so it is created all the same.
    let oauth_only = projects
        .create_application(
            &admin,
            operation(storage.as_ref(), "oauth-only").await,
            CreateApplicationRequest {
                project_id: project.clone(),
                name: "oauth-only".into(),
                client: Some(ClientRoleSettings {
                    allowed_scopes: vec!["orders.read".into()],
                    ..web_client(Alg::Unspecified)
                }),
                resource: None,
                org_id: None,
                operated_by_organization: false,
                pages: None,
            },
        )
        .await;
    let oauth_only = oauth_only
        .expect("an OAuth-only client is created")
        .response
        .application
        .and_then(|app| app.client)
        .expect("its client role");
    // Allowing it `openid` afterwards makes it an OpenID client of the RS256
    // default, refused on this issuer like a new one.
    let Err(edited) = projects
        .update_client_role(
            &admin,
            operation(storage.as_ref(), "add-openid").await,
            UpdateClientRoleRequest {
                client_id: oauth_only.client_id,
                allowed_scopes: vec!["openid".into(), "orders.read".into()],
                ..UpdateClientRoleRequest::default()
            },
        )
        .await
    else {
        panic!("openid added on an issuer that signs no RS256");
    };
    assert!(
        matches!(
            edited,
            ProjectError::Metadata {
                field: "id_token_signed_response_alg",
                ..
            }
        ),
        "{edited:?}"
    );

    let (projects, admin, project, storage) = installation_over(crate::test_support::keys()).await;
    let created = projects
        .create_application(
            &admin,
            operation(storage.as_ref(), "default").await,
            CreateApplicationRequest {
                operated_by_organization: false,
                pages: None,
                project_id: project,
                name: "default".into(),
                client: Some(web_client(Alg::Unspecified)),
                resource: None,
                org_id: None,
            },
        )
        .await
        .expect("RS256 on the default host");
    assert_eq!(
        created
            .response
            .application
            .and_then(|app| app.client)
            .unwrap()
            .id_token_signed_response_alg,
        i32::from(Alg::Rs256)
    );
}
