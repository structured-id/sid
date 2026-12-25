// SPDX-License-Identifier: AGPL-3.0-only
//! StartFederatedEntry chooses what an entry carries by the purpose the
//! issuer registered the connection's client for, over a real store, a real
//! site enrollment and an issuer answering its discovery: a federation
//! site's client carries the enrolled site's signed request, even for an
//! entry asking for nothing, and is not started at all while the site cannot
//! sign; an ordinary client carries no request and needs no site.

mod common;

use std::sync::Arc;

use common::{test_key_manager, test_revocation};
use sid::entry_connections::{EntryConnections, PlatformScope};
use sid::federation_site::FederationSite;
use sid_core::models::entry_connection::credential_context;
use sid_core::models::{
    AuditEntry, ClientCredential, ClientRegistration, ConnectionOwner, EntryConnection,
    EntryHandle, OidcIssuer,
};
use sid_fed::recipient::{ClassicalVerdict, Recipient};
use sid_fed::test_support::{enroll, hold_platform};
use sid_keys::KeyManager;
use sid_plugin::StorageBackend;
use sid_proto::sid::v1::StartFederatedEntryRequest;
use sid_proto::sid::v1::federated_entry_service_server::FederatedEntryService;
use sid_server::grpc::federated_entry_service::{FederatedEntryServiceImpl, HostContinuation};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tonic::Request;
use uuid::Uuid;

/// The host page an entry continues: `<issuer>/host?r=<value>`.
const HOST: HostContinuation = HostContinuation {
    path: "/host",
    parameter: "r",
};

/// An issuer answering only its discovery, at a local address.
async fn issuer() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}/i/source", listener.local_addr().unwrap());
    let discovery = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
        "token_endpoint": format!("{issuer}/oauth2/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "id_token_signing_alg_values_supported": ["ES256"],
    })
    .to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut head = [0u8; 4096];
            let _ = socket.read(&mut head).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{discovery}",
                discovery.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });
    issuer
}

/// An installation at `https://b.sid.example.com` with its federation
/// site, enrolled when `enrolled`, and its entry service.
struct Installed {
    storage: Arc<dyn StorageBackend>,
    keys: Arc<dyn KeyManager>,
    issuer: OidcIssuer,
    svc: FederatedEntryServiceImpl,
    /// The held site certificate and the participant it certifies, as an
    /// issuer reads them from the site's admission.
    enrollment: Option<(Vec<u8>, sid_fed::participant::Participant)>,
}

async fn installed(enrolled: bool) -> Installed {
    let storage: Arc<dyn StorageBackend> = Arc::new(
        sid_storage::sqlite::SqliteBackend::new_in_memory()
            .await
            .expect("in-memory SQLite"),
    );
    let keys = test_key_manager();
    // The organization, site key and address the participant fixtures
    // certify: the base issuer at `https://b.sid.example.com`.
    let mut fixed = sid_core::models::Organization::implicit_community();
    fixed.id = sid_core::models::OrgId::from_uuid(sid_fed::test_support::ORGANIZATIONS[1]).unwrap();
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
        sid_core::models::InstanceSecret::FederationSiteKey,
        || {
            Ok::<_, std::convert::Infallible>(sid_fed::test_support::site_key(
                sid_fed::test_support::SITE_KEY,
            ))
        },
    )
    .await
    .unwrap();
    let organization = sid_authn::instance_org::ensure(storage.as_ref())
        .await
        .unwrap();
    let issuer = sid_authn::issuer::ensure_base_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse("https://b.sid.example.com").unwrap(),
        organization.id,
    )
    .await
    .unwrap();
    let recipient = Arc::new(Recipient::new(storage.clone(), ClassicalVerdict));
    hold_platform(recipient.as_ref(), 1, &[]).await;
    let site = Arc::new(FederationSite::new(
        storage.clone(),
        keys.clone(),
        recipient.clone(),
        organization.id,
    ));
    let mut enrollment = None;
    if enrolled {
        let request = site.provisioned_request().await.unwrap();
        let mounts: Vec<String> = request.mounts.iter().map(ToString::to_string).collect();
        let mounts: Vec<&str> = mounts.iter().map(String::as_str).collect();
        let certificate = enroll(
            organization.id.into_uuid(),
            Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c),
            &request.public_key,
            &mounts,
        );
        let participant = site
            .hold_provisioned("test", certificate.clone(), vec![])
            .await
            .unwrap();
        enrollment = Some((certificate, participant));
    }
    // The site serves the base issuer's address its certificate names.
    drop(issuer);
    let auth = common::auth_service_with_sites(
        storage.clone(),
        Arc::new(sid_plugin::cache::NoCacheBackend),
        recipient.clone(),
    );
    // The installation issuer the entry route names, at its own path, which
    // the authentication service finds by its handle.
    storage
        .insert_organization_reference(
            &sid_core::models::OrganizationReference::new(common::test_org()),
            AuditEntry::system("test", "reference").into(),
        )
        .await
        .unwrap();
    let issuer = sid_authn::issuer::ensure_local_issuer(
        storage.as_ref(),
        keys.as_ref(),
        &url::Url::parse("https://sid.example.com").unwrap(),
        common::test_org(),
    )
    .await
    .unwrap();
    let connections = Arc::new(EntryConnections::new(
        storage.clone(),
        keys.clone(),
        Arc::new(
            sid_authn::issuer::IssuerRegistry::new(storage.clone(), keys.clone())
                .with_base_issuer(&issuer),
        ),
        PlatformScope::default(),
    ));
    // The client the composition builds, over the process's TLS provider
    // the server installs at start.
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        sid_crypto::tls::aws_lc::provider()
            .install_default()
            .expect("the test process's only TLS provider");
    });
    let http = sid_plugin::client_builder().unwrap().build().unwrap();
    let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = storage.clone();
    let entry_keys = keys.clone();
    let entries: sid_server::grpc::federated_entry_service::Entries =
        Arc::new(move |trusted, issuer| {
            sid_authn::federated_entry::FederatedEntry::new(
                trusted,
                http.clone(),
                ceremonies.clone(),
                entry_keys.clone(),
                sid_authn::browser_session::BrowserCookie::for_issuer(&issuer.handle),
            )
        });
    let svc =
        FederatedEntryServiceImpl::new(entries, connections, storage.clone(), auth, recipient)
            .with_host_continuations(vec![HOST])
            .with_site(site);
    let _ = test_revocation();
    Installed {
        storage,
        keys,
        issuer,
        svc,
        enrollment,
    }
}

impl Installed {
    /// A connection to `issuer` registered for `registration`: the
    /// installation's provisioned authority for a federation site's client,
    /// as a hosted installation is provisioned, an administrator's for an
    /// ordinary one.
    async fn connection(&self, issuer: &str, registration: ClientRegistration) -> EntryHandle {
        let owner = match registration {
            ClientRegistration::FederationSite => ConnectionOwner::Provisioning,
            ClientRegistration::Ordinary => ConnectionOwner::Administration,
        };
        let handle = EntryHandle::generate();
        let now =
            jiff::Timestamp::from_microsecond(jiff::Timestamp::now().as_microsecond()).unwrap();
        let credential = self
            .keys
            .encrypt(b"the-client-secret", &credential_context(handle))
            .await
            .unwrap();
        let connection = EntryConnection {
            handle,
            owner,
            name: "Source".into(),
            issuer: issuer.into(),
            source: None,
            recipient_issuer: self.issuer.id,
            // At the address the site's certificate names, which its signed
            // request binds the redirect to.
            callback: format!(
                "https://b.sid.example.com{}",
                sid_core::models::entry_connection::CALLBACK
            ),
            use_return: None,
            client_id: "b-client".into(),
            client_registration: registration,
            credential: ClientCredential::SecretBasic(credential),
            enabled: true,
            revision: 0,
            created_at: now,
            updated_at: now,
        };
        self.storage
            .create_entry_connection(&connection, AuditEntry::system("test", "connection").into())
            .await
            .unwrap();
        handle
    }

    /// Start an entry through `connection` continuing a host page: the
    /// authorization URL it redirects to, if it started.
    async fn start(&self, connection: EntryHandle) -> Option<url::Url> {
        let response = self
            .svc
            .start_federated_entry(Request::new(StartFederatedEntryRequest {
                issuer_handle: self.issuer.handle.to_string(),
                connection: connection.to_string(),
                rd: format!(
                    "{}{}?{}=next",
                    self.issuer.canonical_url, HOST.path, HOST.parameter
                ),
            }))
            .await
            .unwrap();
        let location = response
            .metadata()
            .get("location")
            .map(|location| url::Url::parse(location.to_str().unwrap()).unwrap());
        if location.is_none() {
            // The page answered instead, for the failure report.
            eprintln!(
                "not started: {}",
                String::from_utf8_lossy(&response.get_ref().data)
            );
        }
        location
    }
}

/// Whether the authorization request carries a site's signed request.
fn carries_site_request(url: &url::Url) -> bool {
    url.query_pairs().any(|(name, _)| name == "claims")
}

impl Installed {
    /// The site's request the authorization request `url` to `issuer`
    /// carries, read and verified as the issuer reads it: from the
    /// presentation claim of its `claims` parameter, under the held site
    /// certificate, for exactly this entry's client, redirect, nonce, state
    /// and PKCE challenge.
    fn read_site_request(
        &self,
        url: &url::Url,
        issuer: &str,
    ) -> sid_fed::disclosure_request::DisclosureRequest {
        use sid_fed::disclosure_request as signed;
        let param = |name: &str| {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
                .unwrap_or_else(|| panic!("{name} in {url}"))
        };
        let statement = signed::carried(
            &param("claims"),
            sid_core::models::claim_mapping::PRESENTATION_CLAIM,
        )
        .unwrap()
        .expect("the presentation claim carries the site's request");
        let (certificate, participant) = self.enrollment.as_ref().expect("the site is enrolled");
        let (client_id, redirect_uri, nonce, state, challenge) = (
            param("client_id"),
            param("redirect_uri"),
            param("nonce"),
            param("state"),
            param("code_challenge"),
        );
        signed::verify_disclosure_request(
            &statement,
            certificate,
            participant,
            &signed::EntryContext {
                issuer,
                client_id: &client_id,
                redirect_uri: &redirect_uri,
                nonce: &nonce,
                state: &state,
                code_challenge: &challenge,
            },
            std::time::SystemTime::now(),
        )
        .expect("the issuer accepts the site's request for this entry")
    }
}

// A federation site's client is served only with the site's signed
// request: an entry asking for no claims still carries it, and an ordinary
// client's entry through the same installation carries none. Bug
// prevented: the choice keyed on who wrote the connection, so a provisioned
// site client went out unsigned and an administrator's ordinary client
// went out signed, and the issuer served each as another client than the
// one it registered.
#[tokio::test]
async fn a_site_client_is_started_signed_and_an_ordinary_one_unsigned() {
    let i = installed(true).await;
    let issuer = issuer().await;
    let site = i
        .connection(&issuer, ClientRegistration::FederationSite)
        .await;
    let started = i.start(site).await.expect("the site's entry starts");
    assert!(started.as_str().starts_with(&issuer), "{started}");
    // A host page asks for nothing: the site still signs the empty request,
    // for exactly this entry, as the issuer verifies it.
    let request = i.read_site_request(&started, &issuer);
    assert!(request.claims.is_empty(), "{request:?}");
    assert_eq!(request.client_id, "b-client");
    assert_eq!(request.held_disclosure, None);

    let ordinary_issuer = self::issuer().await;
    let ordinary = i
        .connection(&ordinary_issuer, ClientRegistration::Ordinary)
        .await;
    let started = i.start(ordinary).await.expect("the ordinary entry starts");
    assert!(!carries_site_request(&started), "{started}");
}

// A federation site's client whose site holds no enrollment is not started,
// never as an unsigned entry; an ordinary client of the same installation
// starts without a site. Bug prevented: a site that could not sign falling
// back to an ordinary entry the issuer would refuse or serve as another
// client.
#[tokio::test]
async fn a_site_client_is_not_started_while_the_site_cannot_sign() {
    let i = installed(false).await;
    let issuer = issuer().await;
    let site = i
        .connection(&issuer, ClientRegistration::FederationSite)
        .await;
    assert_eq!(i.start(site).await, None);

    let ordinary_issuer = self::issuer().await;
    let ordinary = i
        .connection(&ordinary_issuer, ClientRegistration::Ordinary)
        .await;
    let started = i.start(ordinary).await.expect("the ordinary entry starts");
    assert!(!carries_site_request(&started), "{started}");
}
