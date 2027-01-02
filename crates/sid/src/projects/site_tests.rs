// SPDX-License-Identifier: AGPL-3.0-only
//! Registering another organization's federation site at this installation:
//! installation B enrolls its site with the development platform of
//! `sid_fed::test_support` and signs its admission statement; installation A
//! registers B's site as a client from that statement alone.

use sid_core::models::{
    IssuerAuthority, LoginSettings, OfflineLimits, StatusPolicy, StatusRequirement,
};
use sid_fed::participant::Mount;
use sid_fed::recipient::{ClassicalVerdict, Recipient};
use sid_fed::test_support::{PARTICIPANT_SERIAL, enroll, hold_platform};
use uuid::Uuid;

use super::*;
use crate::federation_site::FederationSite;
use crate::test_support::{administrator, keys, operation, storage, stored_profile};

const A: &str = "https://a.sid.example.com";
const B: &str = "https://b.sid.example.com";

/// Installation B, enrolled as a site, entered at its issuer's URL.
struct SiteB {
    org: model::OrgId,
    mount: Mount,
    statement: Vec<u8>,
}

/// B's signed statement for its entry, its site certificate issued by the
/// development platform for `site`.
async fn site_b(site: Uuid) -> SiteB {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let keys = keys();
    // The organization, site key and address the participant fixtures
    // certify: B's base issuer at `B` itself.
    let mut fixed = model::Organization::implicit_community();
    fixed.id = model::OrgId::from_uuid(sid_fed::test_support::ORGANIZATIONS[1]).unwrap();
    storage
        .insert_instance_organization(
            &fixed,
            AuditEntry::system("organization.created", "test").into(),
        )
        .await
        .unwrap();
    sid_authn::instance_secret::load_or_create(
        storage.as_ref(),
        keys.as_ref(),
        model::InstanceSecret::FederationSiteKey,
        || {
            Ok::<_, std::convert::Infallible>(sid_fed::test_support::site_key(
                sid_fed::test_support::SITE_KEY,
            ))
        },
    )
    .await
    .unwrap();
    let org = sid_authn::instance_org::ensure(storage.as_ref())
        .await
        .unwrap();
    let issuer = sid_authn::issuer::ensure_base_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse(B).unwrap(),
        org.id,
    )
    .await
    .unwrap();
    let recipient = Arc::new(Recipient::new(storage.clone(), ClassicalVerdict));
    hold_platform(recipient.as_ref(), 1, &[]).await;
    let admin = administrator(stored_profile(storage.as_ref(), "b-admin").await);
    let federation = FederationSite::new(storage.clone(), keys, recipient, org.id);
    let request = federation.enrollment_request(&admin).await.unwrap();
    let certificate = enroll(
        org.id.into_uuid(),
        site,
        &request.public_key,
        &[issuer.canonical_url.as_str()],
    );
    federation.hold(&admin, certificate, vec![]).await.unwrap();
    let mount = Mount::parse(&issuer.canonical_url).unwrap();
    let statement = federation.admission(&admin, &mount).await.unwrap();
    SiteB {
        org: org.id,
        mount,
        statement,
    }
}

/// Installation A: its projects register sites with a recipient holding the
/// platform set.
struct InstallationA {
    storage: Arc<dyn StorageBackend>,
    recipient: Arc<Recipient>,
    projects: Projects,
    admin: Caller,
    project: Option<sid_ids_proto::ProjectId>,
}

async fn installation_a() -> InstallationA {
    installation_a_addressed(None).await
}

/// Installation A served by a host that addresses its issuers through
/// `addressing`.
async fn installation_a_addressed(addressing: Option<Arc<dyn IssuerAddressing>>) -> InstallationA {
    let storage: Arc<dyn StorageBackend> = storage().await;
    let keys = keys();
    let org = sid_authn::instance_org::ensure(storage.as_ref())
        .await
        .unwrap();
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse(A).unwrap(),
        org.id,
    )
    .await
    .unwrap();
    let recipient = Arc::new(Recipient::new(storage.clone(), ClassicalVerdict));
    hold_platform(recipient.as_ref(), 1, &[]).await;
    let signers = Arc::new(sid_authn::issuer::IssuerRegistry::new(
        storage.clone(),
        keys.clone(),
    ));
    let projects =
        Projects::new(storage.clone(), issuer, signers).with_site_registrar(SiteRegistrar {
            identities: recipient.clone(),
            keys,
            base: url::Url::parse(A).unwrap(),
            addressing,
        });
    let admin = administrator(stored_profile(storage.as_ref(), "a-admin").await);
    let created = projects
        .create_project(
            &admin,
            operation(storage.as_ref(), "project-1").await,
            CreateProjectRequest {
                name: "Partners".into(),
                description: String::new(),
                owner_profile_id: None,
            },
        )
        .await
        .unwrap();
    InstallationA {
        storage,
        recipient,
        projects,
        admin,
        project: created.id,
    }
}

/// The client settings of a federation site registered from `statement`.
fn site_settings(statement: &[u8]) -> ClientRoleSettings {
    ClientRoleSettings {
        r#type: v1::ApplicationType::Web as i32,
        participant_admission: Some(statement.to_vec()),
        ..ClientRoleSettings::default()
    }
}

impl InstallationA {
    async fn register(
        &self,
        key: &str,
        client: ClientRoleSettings,
        org_id: Option<model::OrgId>,
    ) -> Result<Issued<CreateApplicationResponse>, ProjectError> {
        self.projects
            .create_application(
                &self.admin,
                operation(self.storage.as_ref(), key).await,
                CreateApplicationRequest {
                    operated_by_organization: false,
                    pages: None,
                    project_id: self.project.clone(),
                    name: "Site B".into(),
                    client: Some(client),
                    resource: None,
                    org_id: org_id.map(Into::into),
                },
            )
            .await
    }
}

fn site_id(n: u128) -> Uuid {
    Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0000 | n)
}

// B's site registers at A from its statement alone: the client belongs to
// B, its one redirect URI is the shared callback at B's admitted mount, the
// statement is kept with it, B is held as a reference (never as A's
// instance) and A has its own issuer for B, which the client reports. A
// retry of the same call answers with the same application and creates no
// second client. Bug prevented: a site's client registered under A's own
// organization, with a typed callback, or twice on a lost answer.
#[tokio::test]
async fn a_site_is_registered_from_its_statement() {
    let b = site_b(site_id(1)).await;
    let a = installation_a().await;
    let issued = a
        .register("site-1", site_settings(&b.statement), None)
        .await
        .unwrap();
    let client = issued.response.application.unwrap().client.unwrap();
    assert_eq!(
        client.redirect_uris,
        [b.mount.at(sid_core::models::entry_connection::CALLBACK)]
    );
    let issuer = a
        .storage
        .oidc_issuer_for(IssuerAuthority::Local, b.org)
        .await
        .unwrap()
        .expect("A's issuer for B");
    assert_eq!(client.issuer, issuer.canonical_url);
    assert!(issuer.canonical_url.starts_with(&format!("{A}/i/")));
    let stored = a
        .storage
        .get_oauth2_client(&client.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.org_id, Some(b.org));
    assert_eq!(
        stored.participant_admission.as_deref(),
        Some(b.statement.as_slice())
    );
    assert_eq!(
        a.storage
            .organization_references()
            .await
            .unwrap()
            .iter()
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        [b.org]
    );

    let retried = a
        .register("site-1", site_settings(&b.statement), None)
        .await
        .unwrap();
    assert_eq!(
        retried
            .response
            .application
            .unwrap()
            .client
            .unwrap()
            .client_id,
        client.client_id
    );
}

// A federation site registers no pages, when created or later: its accounts
// are its own organization's. Bug prevented: another organization's frontend
// receiving the reset links of this installation's accounts.
#[tokio::test]
async fn a_site_registers_no_pages() {
    let b = site_b(site_id(7)).await;
    let a = installation_a().await;
    let pages = Some(v1::ApplicationPages {
        frontend_url: "https://b.example.com/".into(),
        password_reset_path: "/reset".into(),
        ..Default::default()
    });
    let create = CreateApplicationRequest {
        project_id: a.project.clone(),
        name: "Site B".into(),
        client: Some(site_settings(&b.statement)),
        pages: pages.clone(),
        ..Default::default()
    };
    let context = operation(a.storage.as_ref(), "with-pages").await;
    let refused = a.projects.create_application(&a.admin, context, create);
    assert!(matches!(
        refused.await,
        Err(ProjectError::InvalidField { field, .. }) if field == "pages"
    ));

    let registered = a
        .register("without-pages", site_settings(&b.statement), None)
        .await
        .unwrap();
    let edit = UpdateApplicationRequest {
        id: registered.response.application.unwrap().id,
        pages,
        ..Default::default()
    };
    let context = operation(a.storage.as_ref(), "add-pages").await;
    assert!(matches!(
        a.projects.update_application(&a.admin, context, edit).await,
        Err(ProjectError::InvalidField { field, .. }) if field == "pages"
    ));
}

// Two registrations for one organization are two clients under the one
// issuer A keeps for that organization. Bug prevented: a second registration
// replacing the first, or a second issuer and so a second subject for the
// same organization.
#[tokio::test]
async fn two_registrations_of_one_organization_share_its_issuer() {
    let first = site_b(site_id(2)).await;
    let a = installation_a().await;
    let one = a
        .register("site-2a", site_settings(&first.statement), None)
        .await
        .unwrap()
        .response
        .application
        .unwrap()
        .client
        .unwrap();
    let again = a
        .register("site-2b", site_settings(&first.statement), None)
        .await
        .unwrap()
        .response
        .application
        .unwrap()
        .client
        .unwrap();
    assert_ne!(one.client_id, again.client_id);
    assert_eq!(one.issuer, again.issuer);
    let issuers = a.storage.list_oidc_issuers().await.unwrap();
    assert_eq!(
        issuers
            .iter()
            .filter(|i| i.recipient_org == first.org)
            .count(),
        1
    );
}

// What the administrator types never pairs B with another callback or
// organization: a redirect URI, another organization, a public client type
// or a resource role beside the statement is refused, and so is a statement
// that does not verify. Nothing is created: no client, no reference, no
// issuer for B. Bug prevented: a real recipient organization paired with an
// attacker's callback reaching the Binding allocator.
#[tokio::test]
async fn what_the_statement_does_not_settle_is_refused() {
    let b = site_b(site_id(3)).await;
    let a = installation_a().await;
    let typed = ClientRoleSettings {
        redirect_uris: vec!["https://attacker.example.com/cb".into()],
        ..site_settings(&b.statement)
    };
    let public = ClientRoleSettings {
        r#type: v1::ApplicationType::Spa as i32,
        ..site_settings(&b.statement)
    };
    let mut forged = b.statement.clone();
    let last = forged.len() - 3;
    forged[last] ^= 0x01;
    let cases = [
        ("typed-callback", typed, None, "client.redirect_uris"),
        ("public", public, None, "client.participant_admission"),
        (
            "other-org",
            site_settings(&b.statement),
            Some(model::OrgId::generate()),
            "org_id",
        ),
        (
            "forged",
            site_settings(&forged),
            None,
            "client.participant_admission",
        ),
    ];
    for (key, settings, org, field) in cases {
        let refused = a.register(key, settings, org).await;
        assert!(
            matches!(&refused, Err(ProjectError::InvalidField { field: f, .. }) if *f == field),
            "{key}: {:?}",
            refused.err()
        );
    }
    let with_resource = a
        .projects
        .create_application(
            &a.admin,
            operation(a.storage.as_ref(), "with-resource").await,
            CreateApplicationRequest {
                operated_by_organization: false,
                pages: None,
                project_id: a.project.clone(),
                name: "Site B".into(),
                client: Some(site_settings(&b.statement)),
                resource: Some(ResourceRoleSettings {
                    indicator: "https://api.a.sid.example.com".into(),
                    scopes: vec!["read".into()],
                }),
                org_id: None,
            },
        )
        .await;
    assert!(matches!(
        with_resource,
        Err(ProjectError::InvalidField {
            field: "resource",
            ..
        })
    ));
    // No refusal left an application behind.
    let clients = a
        .storage
        .list_applications_by_project(wire_id(a.project.as_ref(), "project").unwrap(), 0, 10)
        .await
        .unwrap();
    assert!(clients.is_empty());
}

// Another organization's site is never stated to be operated by this one, at
// registration, by an edit, or by giving an operated application a site's
// client. Bug prevented: a partner's site reading profiles with no consent.
#[tokio::test]
async fn a_site_is_operated_by_its_own_organization() {
    let b = site_b(site_id(5)).await;
    let a = installation_a().await;
    let field = |refused: Result<(), ProjectError>| match refused {
        Err(ProjectError::InvalidField { field, .. }) => field,
        other => panic!("not refused: {other:?}"),
    };
    let create = |key: &'static str, client: Option<ClientRoleSettings>| {
        let request = CreateApplicationRequest {
            operated_by_organization: true,
            pages: None,
            project_id: a.project.clone(),
            name: "Site B".into(),
            resource: client.is_none().then(|| ResourceRoleSettings {
                indicator: "https://api.a.sid.example.com/".into(),
                scopes: vec!["read".into()],
            }),
            client,
            org_id: None,
        };
        let a = &a;
        async move {
            let operation = operation(a.storage.as_ref(), key).await;
            a.projects
                .create_application(&a.admin, operation, request)
                .await
                .map(|issued| issued.response.application.unwrap())
        }
    };
    let created = create("operated-site", Some(site_settings(&b.statement))).await;
    assert_eq!(field(created.map(drop)), "operated_by_organization");

    let site = a
        .register("site-5", site_settings(&b.statement), None)
        .await
        .unwrap()
        .response
        .application
        .unwrap();
    let edited = a
        .projects
        .update_application(
            &a.admin,
            operation(a.storage.as_ref(), "operate-site").await,
            UpdateApplicationRequest {
                id: site.id,
                name: None,
                operated_by_organization: Some(true),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(field(edited.map(drop)), "operated_by_organization");

    let own = create("own", None).await.unwrap();
    let added = a
        .projects
        .add_client_role(
            &a.admin,
            operation(a.storage.as_ref(), "add-site").await,
            AddClientRoleRequest {
                application_id: own.id,
                settings: Some(site_settings(&b.statement)),
            },
        )
        .await;
    assert_eq!(field(added.map(drop)), "settings.participant_admission");
}

// The site's callback is never retyped after registration. Bug prevented:
// a registered recipient later pointed at another callback by an edit.
#[tokio::test]
async fn a_sites_callback_is_not_edited() {
    let b = site_b(site_id(4)).await;
    let a = installation_a().await;
    let client = a
        .register("site-4", site_settings(&b.statement), None)
        .await
        .unwrap()
        .response
        .application
        .unwrap()
        .client
        .unwrap();
    let edited = a
        .projects
        .update_client_role(
            &a.admin,
            operation(a.storage.as_ref(), "edit-4").await,
            UpdateClientRoleRequest {
                client_id: client.client_id.clone(),
                redirect_uris: vec!["https://attacker.example.com/cb".into()],
                ..UpdateClientRoleRequest::default()
            },
        )
        .await;
    assert!(matches!(
        edited,
        Err(ProjectError::InvalidField {
            field: "redirect_uris",
            ..
        })
    ));
    let stored = a
        .storage
        .get_oauth2_client(&client.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.redirect_uris, client.redirect_uris);
}

/// The site the fixtures certify under two keys, at two entries and in two
/// organizations.
const RECERTIFIED: u128 = 0x0c0c;

/// The statement of the [`RECERTIFIED`] site of organization `org` for
/// `mount`, under its certificate for the key of `seed`.
fn statement_of(org: Uuid, seed: u8, mount: &str) -> Vec<u8> {
    sid_fed::test_support::site_statement(seed, org, site_id(RECERTIFIED), mount, 1)
}

/// `statement` of the [`RECERTIFIED`] site made for its second entry, under
/// its certificate listing both.
fn at_second_entry(statement: &[u8]) -> Vec<u8> {
    use sid_fed::test_support::{ORGANIZATIONS, SITE_KEY, site_key, site_public_key};
    const SECOND: &str = "https://b.sid.example.com/i/0123456789abcdef0123456789abcdef";
    let admission = Admission {
        mount: Mount::parse(SECOND).unwrap(),
        certificate: enroll(
            ORGANIZATIONS[1],
            site_id(RECERTIFIED),
            &site_public_key(SITE_KEY),
            &[B, SECOND],
        ),
        ..Admission::registered(statement).unwrap()
    };
    let key = sid_fed::site_key::SiteKey::read(&site_key(SITE_KEY)).unwrap();
    sid_fed::admission::sealed(&admission.payload(), |input| {
        Ok::<_, std::convert::Infallible>(key.sign(input))
    })
    .unwrap()
}

impl InstallationA {
    /// The stored client of the site registered from `statement`, and the
    /// secret issued with it.
    async fn registered(&self, key: &str, statement: &[u8]) -> (OAuth2Client, String) {
        let issued = self
            .register(key, site_settings(statement), None)
            .await
            .unwrap();
        let client_id = issued
            .response
            .application
            .unwrap()
            .client
            .unwrap()
            .client_id;
        let secret = issued.client_secret.unwrap().expose_secret().clone();
        (self.stored(&client_id).await, secret)
    }

    async fn stored(&self, client_id: &str) -> OAuth2Client {
        self.storage
            .get_oauth2_client(client_id)
            .await
            .unwrap()
            .unwrap()
    }

    /// Present `statement` as the current evidence of client `client_id`.
    async fn present(
        &self,
        key: &str,
        client_id: &str,
        statement: &[u8],
    ) -> Result<Application, ProjectError> {
        self.projects
            .update_client_role(
                &self.admin,
                operation(self.storage.as_ref(), key).await,
                UpdateClientRoleRequest {
                    client_id: client_id.to_owned(),
                    participant_admission: Some(statement.to_vec()),
                    ..UpdateClientRoleRequest::default()
                },
            )
            .await
    }
}

/// `client` without what an edit of its evidence changes.
fn apart_from_evidence(client: &OAuth2Client) -> OAuth2Client {
    OAuth2Client {
        participant_admission: None,
        revision: 0,
        ..client.clone()
    }
}

// A site that lost its key and got a new participant certificate keeps its
// client: the administrator presents its current statement, and the client
// then holds that evidence with the same identifier, organization, callback,
// secret and access. Bug prevented: the client bound for ever to the
// certificate it was registered with, so a recovered site could return only
// as another client.
#[tokio::test]
async fn a_recertified_site_keeps_its_client() {
    use sid_fed::test_support::{ORGANIZATIONS, OTHER_SITE_KEY, SITE_KEY};
    let a = installation_a().await;
    let first = statement_of(ORGANIZATIONS[1], SITE_KEY, B);
    let renewed = statement_of(ORGANIZATIONS[1], OTHER_SITE_KEY, B);
    let (before, secret) = a.registered("site-10", &first).await;

    a.present("renew-10", &before.client_id, &renewed)
        .await
        .expect("current evidence of the same site");
    let after = a.stored(&before.client_id).await;
    assert_eq!(
        after.participant_admission.as_deref(),
        Some(renewed.as_slice())
    );
    assert_eq!(apart_from_evidence(&after), apart_from_evidence(&before));
    assert!(sid_authn::oauth2::OAuth2Server::client_secret_matches(
        &after,
        &secret.into()
    ));
    let verifier: &dyn PresentedIdentities = a.recipient.as_ref();
    crate::oauth::site_admission_stands(a.storage.as_ref(), Some(verifier), &after)
        .await
        .expect("the renewed evidence stands");
}

// Evidence that is not of the very site a client is registered for changes
// nothing: another organization's, another site's, another entry's, a forged
// one, and any for a client that is no federation site's. Bug prevented: a
// client, with its issuer and its users' subjects, handed to another
// recipient or callback by an edit.
#[tokio::test]
async fn evidence_of_another_site_is_refused() {
    use sid_fed::test_support::{ORGANIZATIONS, SITE_KEY, site_statement};
    let a = installation_a().await;
    let own = statement_of(ORGANIZATIONS[1], SITE_KEY, B);
    let (before, _) = a.registered("site-11", &own).await;
    let mut forged = own.clone();
    let last = forged.len() - 3;
    forged[last] ^= 0x01;
    let cases = [
        (
            "other-org",
            statement_of(ORGANIZATIONS[0], SITE_KEY, B),
            "registered for",
        ),
        (
            "other-site",
            site_statement(SITE_KEY, ORGANIZATIONS[1], site_id(1), B, 1),
            "registered for",
        ),
        ("other-entry", at_second_entry(&own), "registered for"),
        ("forged", forged, ""),
    ];
    for (key, statement, why) in cases {
        let refused = a.present(key, &before.client_id, &statement).await;
        assert!(
            matches!(
                &refused,
                Err(ProjectError::InvalidField { field: "participant_admission", reason })
                    if reason.contains(why)
            ),
            "{key}: {refused:?}"
        );
        assert_eq!(a.stored(&before.client_id).await, before, "{key}");
    }

    let ordinary = a
        .register(
            "ordinary-11",
            ClientRoleSettings {
                r#type: v1::ApplicationType::Web as i32,
                redirect_uris: vec!["https://app.sid.example.com/callback".into()],
                ..ClientRoleSettings::default()
            },
            None,
        )
        .await
        .unwrap()
        .response
        .application
        .unwrap()
        .client
        .unwrap()
        .client_id;
    let before = a.stored(&ordinary).await;
    assert!(matches!(
        a.present("ordinary-evidence-11", &ordinary, &own).await,
        Err(ProjectError::InvalidField {
            field: "participant_admission",
            ..
        })
    ));
    assert_eq!(a.stored(&ordinary).await, before);
}

// Evidence whose certificate the platform revoked does not replace what the
// client holds. Bug prevented: a withdrawn member's evidence accepted
// because only the first registration checked its status.
#[tokio::test]
async fn revoked_evidence_replaces_nothing() {
    use sid_fed::test_support::{ORGANIZATIONS, OTHER_SITE_KEY, SITE_KEY};
    let a = installation_a().await;
    let (before, _) = a
        .registered("site-12", &statement_of(ORGANIZATIONS[1], SITE_KEY, B))
        .await;
    hold_platform(a.recipient.as_ref(), 2, &[PARTICIPANT_SERIAL]).await;
    let refused = a
        .present(
            "renew-12",
            &before.client_id,
            &statement_of(ORGANIZATIONS[1], OTHER_SITE_KEY, B),
        )
        .await;
    assert!(refused.is_err());
    assert_eq!(a.stored(&before.client_id).await, before);
}

// Replacing a site client's secret leaves its evidence, callback and
// organization as they were. Bug prevented: a rotation that quietly changes
// whom the client is bound to.
#[tokio::test]
async fn a_rotation_leaves_the_sites_evidence() {
    use sid_fed::test_support::{ORGANIZATIONS, SITE_KEY};
    let a = installation_a().await;
    let (before, _) = a
        .registered("site-13", &statement_of(ORGANIZATIONS[1], SITE_KEY, B))
        .await;
    a.projects
        .rotate_client_secret(
            &a.admin,
            operation(a.storage.as_ref(), "rotate-13").await,
            RotateClientSecretRequest {
                client_id: before.client_id.clone(),
            },
        )
        .await
        .unwrap();
    let after = a.stored(&before.client_id).await;
    assert_ne!(after.client_secret_hash, before.client_secret_hash);
    assert_eq!(
        OAuth2Client {
            client_secret_hash: before.client_secret_hash.clone(),
            revision: before.revision,
            ..after
        },
        before
    );
}

// A site whose certificate the platform revoked is not registered, under
// any status policy, and the refusal is final rather than a retry. Bug
// prevented: a withdrawn member registered as a recipient.
#[tokio::test]
async fn a_withdrawn_site_is_not_registered() {
    let b = site_b(site_id(5)).await;
    let a = installation_a().await;
    hold_platform(a.recipient.as_ref(), 2, &[PARTICIPANT_SERIAL]).await;
    let relaxed = LoginSettings {
        status_policy: StatusPolicy {
            issuer: StatusRequirement::Offline(OfflineLimits::ANY),
            authorities: StatusRequirement::Offline(OfflineLimits::ANY),
        },
        revision: 1,
        ..LoginSettings::default()
    };
    assert!(
        a.storage
            .set_login_settings(
                &relaxed,
                None,
                AuditEntry::system("test", "settings").into()
            )
            .await
            .unwrap()
    );
    let refused = a
        .register("site-5", site_settings(&b.statement), None)
        .await;
    assert!(matches!(
        refused,
        Err(ProjectError::InvalidField {
            field: "client.participant_admission",
            ..
        })
    ));
}

// A registered site's client stays usable only while its statement stands:
// once the platform revoked the site's certificate it is refused at its next
// use, under any status policy, and an installation verifying no federation
// evidence serves no such client. An ordinary client is not concerned. Bug
// prevented: a withdrawn member keeps receiving Bindings because it was
// registered while it stood.
#[tokio::test]
async fn a_site_client_is_usable_only_while_its_admission_stands() {
    use crate::oauth::{OAuthError, site_admission_stands};
    let b = site_b(site_id(7)).await;
    let a = installation_a().await;
    let client_id = a
        .register("site-7", site_settings(&b.statement), None)
        .await
        .unwrap()
        .response
        .application
        .unwrap()
        .client
        .unwrap()
        .client_id;
    let client = a
        .storage
        .get_oauth2_client(&client_id)
        .await
        .unwrap()
        .unwrap();
    let verifier: &dyn sid_fed::recipient::PresentedIdentities = a.recipient.as_ref();
    site_admission_stands(a.storage.as_ref(), Some(verifier), &client)
        .await
        .unwrap();
    assert!(matches!(
        site_admission_stands(a.storage.as_ref(), None, &client).await,
        Err(OAuthError::ClientRefused)
    ));
    let ordinary = OAuth2Client {
        participant_admission: None,
        ..client.clone()
    };
    site_admission_stands(a.storage.as_ref(), None, &ordinary)
        .await
        .unwrap();

    hold_platform(a.recipient.as_ref(), 2, &[PARTICIPANT_SERIAL]).await;
    let relaxed = LoginSettings {
        status_policy: StatusPolicy {
            issuer: StatusRequirement::Offline(OfflineLimits::ANY),
            authorities: StatusRequirement::Offline(OfflineLimits::ANY),
        },
        revision: 1,
        ..LoginSettings::default()
    };
    assert!(
        a.storage
            .set_login_settings(
                &relaxed,
                None,
                AuditEntry::system("test", "settings").into()
            )
            .await
            .unwrap()
    );
    assert!(matches!(
        site_admission_stands(a.storage.as_ref(), Some(verifier), &client).await,
        Err(OAuthError::ClientRefused)
    ));
}

// A registered site signs in as any OIDC client of the issuer A keeps for
// its organization: that issuer's UserInfo resource exists from the
// registration, the administrator gives the site access to it and makes it
// the site's default target, and the token target is then selected under
// that issuer. Access to A's own UserInfo is refused, and the system
// project listing shows the site issuer's resource. Bug prevented: a site
// registered but unable to complete any sign-in, or access that bridges
// A's own issuer.
#[tokio::test]
async fn a_registered_site_gets_the_sign_in_target_of_its_issuer() {
    let b = site_b(site_id(8)).await;
    let a = installation_a().await;
    let client_id = a
        .register("site-8", site_settings(&b.statement), None)
        .await
        .unwrap()
        .response
        .application
        .unwrap()
        .client
        .unwrap()
        .client_id;
    let issuer = a
        .storage
        .oidc_issuer_for(IssuerAuthority::Local, b.org)
        .await
        .unwrap()
        .unwrap();
    let userinfo = a
        .storage
        .protected_resource_by_indicator(
            issuer.id,
            &model::ResourceIndicator::parse(&sid_authn::issuer::userinfo_endpoint(
                &issuer.canonical_url,
            ))
            .unwrap(),
        )
        .await
        .unwrap()
        .expect("the site issuer's UserInfo resource");
    let grant = async |key: &str, resource: model::ResourceId| {
        a.projects
            .set_resource_access(
                &a.admin,
                operation(a.storage.as_ref(), key).await,
                SetResourceAccessRequest {
                    client_id: client_id.clone(),
                    resource_id: Some(resource.into()),
                    scopes: vec!["openid".into()],
                },
            )
            .await
    };
    grant("access-8", userinfo.id)
        .await
        .expect("access to its issuer's UserInfo");
    let own = sid_authn::issuer::ensure_userinfo_resource(a.storage.as_ref(), &a.projects.issuer)
        .await
        .unwrap();
    assert!(matches!(
        grant("access-8-own", own.id).await,
        Err(ProjectError::IssuerMismatch(_))
    ));

    let mut client = a
        .storage
        .get_oauth2_client(&client_id)
        .await
        .unwrap()
        .unwrap();
    client.default_resource = Some(userinfo.id);
    let target = sid_authn::target::select_target(a.storage.as_ref(), issuer.id, &client, None)
        .await
        .unwrap()
        .expect("a target under the site's issuer");
    assert_eq!(target.resource_id(), userinfo.id);

    a.projects
        .list_applications(
            &a.admin,
            ListApplicationsRequest {
                project_id: Some(model::ProjectId::SYSTEM.into()),
                ..ListApplicationsRequest::default()
            },
        )
        .await
        .expect("the system project lists the site issuer's resource");
}

/// A host recording the issuers it is asked to address, failing while
/// `unavailable` is set.
#[derive(Default)]
struct RecordedAddressing {
    addressed: std::sync::Mutex<Vec<String>>,
    unavailable: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl IssuerAddressing for RecordedAddressing {
    async fn address(&self, issuer: &model::OidcIssuer) -> Result<(), IssuerAddressingError> {
        if self.unavailable.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(IssuerAddressingError::Unavailable("catalog down".into()));
        }
        self.addressed
            .lock()
            .unwrap()
            .push(issuer.canonical_url.clone());
        Ok(())
    }
}

// On a host that routes its issuers, a site's registration has the host
// address the issuer A keeps for B before the client exists. While the host
// cannot record it the registration is refused as retryable and leaves no
// client; the retry addresses the issuer A already stored, creating no
// second one, and a later registration for B addresses it again. Bug
// prevented: a client of an issuer nobody serves, or an issuer created
// before a failed addressing never routed.
#[tokio::test]
async fn a_hosted_site_issuer_is_addressed_before_its_client() {
    // B's certified fixture of the first test; each test has its own store.
    let b = site_b(site_id(1)).await;
    let host = Arc::new(RecordedAddressing::default());
    let a = installation_a_addressed(Some(host.clone())).await;

    host.unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = a
        .register("site-9", site_settings(&b.statement), None)
        .await;
    assert!(
        matches!(refused, Err(ProjectError::IssuerAddressUnavailable(_))),
        "{:?}",
        refused.err()
    );
    let clients = a
        .storage
        .list_applications_by_project(wire_id(a.project.as_ref(), "project").unwrap(), 0, 10)
        .await
        .unwrap();
    assert!(clients.is_empty());

    host.unavailable
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let client = a
        .register("site-9", site_settings(&b.statement), None)
        .await
        .unwrap()
        .response
        .application
        .unwrap()
        .client
        .unwrap();
    let issuer = a
        .storage
        .oidc_issuer_for(IssuerAuthority::Local, b.org)
        .await
        .unwrap()
        .expect("A's issuer for B");
    assert_eq!(client.issuer, issuer.canonical_url);
    assert_eq!(
        *host.addressed.lock().unwrap(),
        std::slice::from_ref(&issuer.canonical_url)
    );

    a.register("site-9b", site_settings(&b.statement), None)
        .await
        .unwrap();
    assert_eq!(
        *host.addressed.lock().unwrap(),
        [issuer.canonical_url.clone(), issuer.canonical_url.clone()]
    );
    let issuers = a.storage.list_oidc_issuers().await.unwrap();
    assert_eq!(
        issuers.iter().filter(|i| i.recipient_org == b.org).count(),
        1
    );
}

// An installation that registers no sites refuses the statement instead of
// registering an ordinary client without it. Bug prevented: the evidence
// silently dropped and a typed client created under A's own organization.
#[tokio::test]
async fn an_installation_without_a_registrar_refuses_sites() {
    let b = site_b(site_id(6)).await;
    let a = installation_a().await;
    let plain = Projects::new(
        a.storage.clone(),
        a.storage
            .list_oidc_issuers()
            .await
            .unwrap()
            .into_iter()
            .next()
            .unwrap(),
        Arc::new(sid_authn::issuer::IssuerRegistry::new(
            a.storage.clone(),
            keys(),
        )),
    );
    let refused = plain
        .create_application(
            &a.admin,
            operation(a.storage.as_ref(), "plain").await,
            CreateApplicationRequest {
                operated_by_organization: false,
                pages: None,
                project_id: a.project.clone(),
                name: "Site B".into(),
                client: Some(site_settings(&b.statement)),
                resource: None,
                org_id: None,
            },
        )
        .await;
    assert!(matches!(
        refused,
        Err(ProjectError::InvalidField {
            field: "client.participant_admission",
            ..
        })
    ));
}
