// SPDX-License-Identifier: AGPL-3.0-only
//! The installation's site summary through SiteService: the organization the
//! installation serves, what its build is, what it holds now and the name an
//! administrator gives the site. The name is the site's label alone: it
//! changes neither the organization nor the addresses.

use crate::common;

use common::mock_storage::MockStorage;
use common::{issue_admin_token, issue_token, test_jwt, test_revocation};
use sid::site::{Site, SiteBuild};
use sid_core::models::{AuditEntry, Organization, Profile, ProfileId, ProfileType, Session};
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::admin::realm_service_server::RealmService;
use sid_proto::sid::v1::admin::site_service_server::SiteService;
use sid_proto::sid::v1::admin::{
    GetSiteInfoRequest, SiteInfo, UpdateInstallationAddressesRequest, UpdateSiteNameRequest,
};
use sid_server::grpc::realm_service::RealmServiceImpl;
use sid_server::grpc::site_service::SiteServiceImpl;
use std::sync::Arc;
use tonic::{Code, Request};

struct Services {
    site: SiteServiceImpl,
    realm: RealmServiceImpl,
    storage: Arc<MockStorage>,
    organization: Organization,
}

/// An installation with its organization, serving its summary and its
/// addresses over the same settings.
async fn services(admin_contact: Option<&str>) -> Services {
    let storage = Arc::new(MockStorage::new());
    let organization = match storage.instance_organization().await.unwrap() {
        Some(organization) => organization,
        None => {
            let mut organization = Organization::implicit_community();
            organization.canonical_domain = Some("sid.example.com".into());
            storage
                .insert_instance_organization(
                    &organization,
                    AuditEntry::system("test", "organization").into(),
                )
                .await
                .unwrap();
            organization
        }
    };
    let settings = common::test_web_settings(storage.clone());
    let site = SiteServiceImpl::new(
        test_jwt().shared_verifier(),
        test_revocation(),
        Arc::new(Site::new(
            storage.clone(),
            settings.clone(),
            SiteBuild {
                version: "9.8.7".to_string(),
                edition: "CE".to_string(),
                admin_contact: admin_contact.map(str::to_owned),
            },
        )),
    );
    let realm = RealmServiceImpl::new(
        storage.clone(),
        test_jwt().shared_verifier(),
        test_revocation(),
        common::test_mail_settings(storage.clone()),
        common::test_federation_site(storage.clone()),
        settings,
    );
    Services {
        site,
        realm,
        storage,
        organization,
    }
}

/// `msg` from the bearer of `token`, as a new command.
fn from<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    common::name_new_command(req.metadata_mut());
    req
}

fn admin_token() -> String {
    issue_admin_token(&test_jwt(), ProfileId::generate())
}

async fn read(s: &Services, token: &str) -> SiteInfo {
    s.site
        .get_site_info(from(GetSiteInfoRequest {}, token))
        .await
        .unwrap()
        .into_inner()
}

async fn rename(s: &Services, token: &str, name: &str) -> Result<SiteInfo, tonic::Status> {
    s.site
        .update_site_name(from(
            UpdateSiteNameRequest {
                site_name: name.to_string(),
            },
            token,
        ))
        .await
        .map(|r| r.into_inner())
}

// The summary reads this installation's own organization (its identifier
// and canonical domain), the build's version and edition, the configured
// administrator contact and what the installation holds now: every profile,
// the admitted external identities among them and the sessions in force,
// not the expired one. A site never named has no name, not its domain.
#[tokio::test]
async fn the_summary_reads_the_installation() {
    let s = services(Some("ops@sid.example.com")).await;
    let before = read(&s, &admin_token()).await;

    let local = Profile::new(Some("local_user"));
    let mut external = Profile::new(None::<&str>);
    external.profile_type = ProfileType::Federated;
    for profile in [&local, &external] {
        s.storage
            .create_profile(profile, AuditEntry::system("test", "profile").into())
            .await
            .unwrap();
    }
    let now = jiff::Timestamp::now();
    for expires in [
        now + jiff::SignedDuration::from_hours(1),
        now - jiff::SignedDuration::from_hours(1),
    ] {
        s.storage
            .create_session(
                &Session::new(local.id, None, expires),
                AuditEntry::system("test", "session").into(),
            )
            .await
            .unwrap();
    }

    let summary = read(&s, &admin_token()).await;
    assert_eq!(
        summary.organization_id,
        Some(s.organization.id.into()),
        "the installation's own organization"
    );
    // Empty for an organization that has proved no domain.
    assert_eq!(
        summary.primary_domain,
        s.organization.canonical_domain.unwrap_or_default()
    );
    assert_eq!(summary.version, "9.8.7");
    assert_eq!(summary.edition, "CE");
    assert_eq!(summary.admin_contact, "ops@sid.example.com");
    assert_eq!(summary.site_name, "", "never named");
    let (was, stats) = (before.stats.unwrap(), summary.stats.unwrap());
    assert_eq!(stats.total_users, was.total_users + 2);
    assert_eq!(stats.external_users, was.external_users + 1);
    assert_eq!(stats.active_sessions, was.active_sessions + 1);
    assert_eq!(stats.applications_count, was.applications_count);

    // An installation whose configuration names no contact has none.
    let unset = services(None).await;
    assert_eq!(read(&unset, &admin_token()).await.admin_contact, "");
}

// A saved name is what the next read shows; an empty name removes it. The
// organization, its identifier and its domain are not the site's name and
// stay as they were. Bug prevented: a name the page shows as saved but the
// installation never stored, or a rename that rewrites the organization.
#[tokio::test]
async fn a_saved_name_is_read_again() {
    let s = services(None).await;
    let token = admin_token();
    let before = read(&s, &token).await;

    let renamed = rename(&s, &token, "  Example site ").await.unwrap();
    assert_eq!(renamed.site_name, "Example site");
    let again = read(&s, &token).await;
    assert_eq!(again.site_name, "Example site");
    assert_eq!(again.organization_id, before.organization_id);
    assert_eq!(again.primary_domain, before.primary_domain);
    assert_eq!(
        s.storage.instance_organization().await.unwrap(),
        Some(s.organization.clone())
    );

    let cleared = rename(&s, &token, "").await.unwrap();
    assert_eq!(cleared.site_name, "");
    assert_eq!(read(&s, &token).await.site_name, "");
}

// A rename repeated after a lost answer is answered from its record: the
// answer it recorded, although the site was renamed again since and the
// counts can no longer be read. The name in force stays the later one.
// Bug prevented: the repeat reading the summary before it is recognized,
// so a failed read hid a rename that had been committed.
#[tokio::test]
async fn a_repeated_rename_answers_its_record() {
    let s = services(None).await;
    let token = admin_token();
    let named = |name: &str, key: &str| {
        let mut req = Request::new(UpdateSiteNameRequest {
            site_name: name.to_string(),
        });
        req.metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        common::name_command(req.metadata_mut(), key);
        req
    };
    let first = s
        .site
        .update_site_name(named("First name", "rename-a"))
        .await
        .unwrap()
        .into_inner();
    s.site
        .update_site_name(named("Second name", "rename-b"))
        .await
        .unwrap();

    s.storage.fail_site_counts();
    let repeated = s
        .site
        .update_site_name(named("First name", "rename-a"))
        .await
        .expect("the committed rename is answered from its record")
        .into_inner();
    assert_eq!(repeated, first);
    assert_eq!(
        s.storage
            .web_settings()
            .await
            .unwrap()
            .unwrap()
            .site_name
            .as_deref(),
        Some("Second name")
    );
}

// Renaming keeps the addresses, and changing the addresses keeps the name:
// both live in the installation's one settings record.
#[tokio::test]
async fn the_name_and_the_addresses_keep_each_other() {
    let s = services(None).await;
    let token = admin_token();
    let moved = s
        .realm
        .update_installation_addresses(from(
            UpdateInstallationAddressesRequest {
                public_url: None,
                console_url: Some("https://sid.example.com/console/".into()),
                served_domains: None,
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner();

    rename(&s, &token, "Example site").await.unwrap();
    let addresses = s
        .realm
        .get_installation_addresses(from((), &token))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(addresses, moved, "a rename keeps the addresses");

    s.realm
        .update_installation_addresses(from(
            UpdateInstallationAddressesRequest {
                public_url: None,
                console_url: Some(String::new()),
                served_domains: None,
            },
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(
        read(&s, &token).await.site_name,
        "Example site",
        "an address change keeps the name"
    );
}

// Only an administrator reads the summary or names the site, and a name
// that is no short label is refused with its field named, storing nothing.
#[tokio::test]
async fn only_an_administrator_and_only_a_label() {
    let s = services(None).await;
    let member = issue_token(
        &test_jwt(),
        &Profile::new(Some("member")),
        &["openid".to_string()],
    );
    let refused = s
        .site
        .get_site_info(from(GetSiteInfoRequest {}, &member))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied);
    assert_eq!(
        rename(&s, &member, "Mine").await.unwrap_err().code(),
        Code::PermissionDenied
    );
    let anonymous = s
        .site
        .get_site_info(Request::new(GetSiteInfoRequest {}))
        .await
        .unwrap_err();
    assert_eq!(anonymous.code(), Code::Unauthenticated);

    let token = admin_token();
    let refused = rename(&s, &token, "two\nlines").await.unwrap_err();
    assert_eq!(refused.code(), Code::InvalidArgument);
    let violations = tonic_types::StatusExt::get_details_bad_request(&refused)
        .expect("BadRequest")
        .field_violations;
    assert_eq!(violations[0].field, "site_name");
    assert_eq!(s.storage.web_settings().await.unwrap(), None);
}
