// SPDX-License-Identifier: AGPL-3.0-only
//! StartFederatedEntry chooses what an entry carries by the purpose the
//! issuer registered the connection's client for, over a real store, a real
//! site enrollment and issuers answering their metadata: a federation
//! site's client carries the enrolled site's signed request, even for an
//! entry asking for nothing, and is not started at all while the site cannot
//! sign; an ordinary client carries no request and needs no site.

use crate::common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::{test_key_manager, test_revocation};
use sid::entry_connections::{EntryConnections, PlatformScope};
use sid::federation_site::FederationSite;
use sid_authn::federated_entry::{
    EntryCode, EntryIssuers, IssuerMetadata, Redemption, TrustedIssuer,
};
use sid_core::models::entry_connection::credential_context;
use sid_core::models::{
    AuditEntry, ClientCredential, ClientRegistration, ConnectionOwner, EntryConnection,
    EntryHandle, Invite, InviteCreator, InviteId, IssuerHandle, OidcIssuer, ProfileId,
    generate_invite_code,
};
use sid_fed::recipient::{ClassicalVerdict, Recipient};
use sid_fed::test_support::{enroll, hold_platform};
use sid_keys::KeyManager;
use sid_plugin::StorageBackend;
use sid_proto::google::api::HttpBody;
use sid_proto::sid::v1::federated_entry_service_server::FederatedEntryService;
use sid_proto::sid::v1::federation::OpenInvitationRequest;
use sid_proto::sid::v1::federation::invitation_return_service_server::InvitationReturnService;
use sid_proto::sid::v1::ids as pb;
use sid_proto::sid::v1::{CompleteFederatedEntryRequest, StartFederatedEntryRequest};
use sid_server::grpc::federated_entry_service::FederatedEntryServiceImpl;
use sid_server::grpc::invitation_return_service::InvitationReturnServiceImpl;
use tonic::{Request, Response};
use uuid::Uuid;

/// The issuers of other installations: each answers its metadata at its own
/// address, and a redemption with what the test set.
#[derive(Default)]
struct Sources {
    redemption: Mutex<Option<fn() -> Redemption>>,
    redeemed: AtomicUsize,
}

#[async_trait::async_trait]
impl EntryIssuers for Sources {
    async fn metadata(&self, issuer: &str) -> Result<IssuerMetadata, String> {
        Ok(IssuerMetadata {
            issuer: issuer.to_owned(),
            authorization_endpoint: format!("{issuer}/oauth2/authorize"),
            id_token_algorithms: vec!["EdDSA".into()],
        })
    }

    async fn keys(&self, _: &str) -> Result<jsonwebtoken::jwk::JwkSet, String> {
        Err("no token is answered here".into())
    }

    async fn redeem(&self, _: &TrustedIssuer, _: &EntryCode<'_>) -> Redemption {
        self.redeemed.fetch_add(1, Ordering::SeqCst);
        self.redemption.lock().unwrap().expect("a redemption")()
    }
}

/// An issuer of another installation, one of its own each time.
fn issuer() -> String {
    format!(
        "https://source.sid.example.com/i/{}",
        IssuerHandle::generate()
    )
}

/// An installation at `https://b.sid.example.com` with its federation
/// site, enrolled when `enrolled`, and its entry service.
struct Installed {
    storage: Arc<dyn StorageBackend>,
    keys: Arc<dyn KeyManager>,
    issuer: OidcIssuer,
    svc: FederatedEntryServiceImpl,
    /// Opens the invitations delivered elsewhere.
    invitations: InvitationReturnServiceImpl,
    /// The held site certificate and the participant it certifies, as an
    /// issuer reads them from the site's admission.
    enrollment: Option<(Vec<u8>, sid_fed::participant::Participant)>,
    sources: Arc<Sources>,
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
    let sources = Arc::new(Sources::default());
    let issuers: Arc<dyn EntryIssuers> = sources.clone();
    let ceremonies: Arc<dyn sid_plugin::CeremonyStateStore> = storage.clone();
    let entry_keys = keys.clone();
    let entries: sid_server::grpc::federated_entry_service::Entries =
        Arc::new(move |trusted, issuer| {
            sid_authn::federated_entry::FederatedEntry::new(
                trusted,
                issuers.clone(),
                ceremonies.clone(),
                entry_keys.clone(),
                sid_authn::browser_session::BrowserCookie::for_issuer(&issuer.handle),
            )
        });
    let invitations = InvitationReturnServiceImpl::new(
        storage.clone(),
        common::action_pages(storage.clone()),
        auth.clone(),
    );
    let svc =
        FederatedEntryServiceImpl::new(entries, connections, storage.clone(), auth, recipient)
            .with_site(site);
    let _ = test_revocation();
    Installed {
        storage,
        keys,
        issuer,
        svc,
        invitations,
        enrollment,
        sources,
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
    /// answer to the browser.
    async fn started(&self, connection: EntryHandle) -> Response<HttpBody> {
        self.started_with(connection, None).await
    }

    /// [`Self::started`] by a visitor who came with `invitation`.
    async fn started_with(
        &self,
        connection: EntryHandle,
        invitation: Option<pb::InviteId>,
    ) -> Response<HttpBody> {
        self.svc
            .start_federated_entry(Request::new(StartFederatedEntryRequest {
                issuer_handle: self.issuer.handle.to_string(),
                connection: connection.to_string(),
                rd: format!(
                    "{}{}?{}=next",
                    self.issuer.canonical_url,
                    common::HOST_PAGE.path,
                    common::HOST_PAGE.parameter
                ),
                invitation,
            }))
            .await
            .unwrap()
    }

    /// The answer to a browser opening `invitation` from its notice.
    async fn opened(&self, invitation: InviteId) -> Response<HttpBody> {
        self.invitations
            .open_invitation(Request::new(OpenInvitationRequest {
                issuer_handle: self.issuer.handle.to_string(),
                invitation: Some(invitation.into()),
            }))
            .await
            .unwrap()
    }

    /// A stored invitation to the installation's own page, changed by `with`.
    async fn invite(&self, with: impl FnOnce(&mut Invite)) -> Invite {
        let page = common::action_pages(self.storage.clone())
            .for_invite(None)
            .await
            .unwrap();
        let creator = sid_core::models::Profile {
            id: ProfileId::generate(),
            username: None,
            ..common::test_profile()
        };
        self.storage
            .create_profile(&creator, AuditEntry::system("test", "creator").into())
            .await
            .unwrap();
        let mut invite = Invite {
            id: InviteId::generate(),
            code: generate_invite_code(),
            created_by: InviteCreator::Profile(creator.id),
            created_by_name: "Admin".into(),
            metadata: std::collections::HashMap::new(),
            max_uses: 1,
            use_count: 0,
            expires_at: None,
            active: true,
            page,
            receiver: None,
            display: None,
            mailbox_confirmed_at: None,
            created_at: jiff::Timestamp::now(),
        };
        with(&mut invite);
        self.storage
            .create_invites(
                std::slice::from_ref(&invite),
                AuditEntry::system("test", "invite").into(),
            )
            .await
            .unwrap();
        invite
    }

    /// The authorization URL an entry through `connection` redirects to, if
    /// it started.
    async fn start(&self, connection: EntryHandle) -> Option<url::Url> {
        let response = self.started(connection).await;
        let location = location(&response);
        if location.is_none() {
            // The page answered instead, for the failure report.
            eprintln!(
                "not started: {}",
                String::from_utf8_lossy(&response.get_ref().data)
            );
        }
        location
    }

    /// The return of the entry `started`, from `issuer` with a code, in the
    /// browser that started it.
    async fn returned(&self, started: &Response<HttpBody>, issuer: &str) -> Response<HttpBody> {
        let mut request = Request::new(CompleteFederatedEntryRequest {
            issuer_handle: self.issuer.handle.to_string(),
            code: "the-code".into(),
            state: state_of(&location(started).expect("the entry started")),
            error: String::new(),
            iss: issuer.to_owned(),
        });
        let set = started.metadata().get("set-cookie").unwrap();
        let cookie = set.to_str().unwrap().split(';').next().unwrap();
        request
            .metadata_mut()
            .insert("cookie", cookie.parse().unwrap());
        self.svc.complete_federated_entry(request).await.unwrap()
    }
}

/// Where `response` sends the browser, if anywhere.
fn location(response: &Response<HttpBody>) -> Option<url::Url> {
    response
        .metadata()
        .get("location")
        .map(|location| url::Url::parse(location.to_str().unwrap()).unwrap())
}

fn state_of(authorization: &url::Url) -> String {
    authorization
        .query_pairs()
        .find(|(name, _)| name == "state")
        .map(|(_, state)| state.into_owned())
        .unwrap()
}

/// The HTTP status `response` is answered with, and whether it ends the
/// entry's correlation cookie.
fn page(response: &Response<HttpBody>) -> (&str, bool) {
    let metadata = response.metadata();
    (
        metadata.get("x-http-code").unwrap().to_str().unwrap(),
        metadata
            .get_all("set-cookie")
            .iter()
            .any(|set| set.to_str().unwrap().contains("Max-Age=0")),
    )
}

// A return tells the browser what became of its code. Unsent: the entry
// stays and the same return is tried again. Refused: the entry is over, not
// offered for a retry that could only find it gone. Of unknown outcome: the
// code is never redeemed again and a new authorization starts at once.
// Bug prevented: a refusal answered as an outage, keeping the cookie of an
// entry already removed; or a possibly spent code redeemed twice.
#[tokio::test]
async fn a_return_answers_by_what_became_of_its_code() {
    let i = installed(false).await;
    let issuer = issuer();
    let connection = i.connection(&issuer, ClientRegistration::Ordinary).await;
    let answers = |redemption: fn() -> Redemption| {
        *i.sources.redemption.lock().unwrap() = Some(redemption);
    };
    let redeemed = || i.sources.redeemed.load(Ordering::SeqCst);

    let started = i.started(connection).await;
    answers(|| Redemption::NotSent("no connection".into()));
    for _ in 0..2 {
        assert_eq!(page(&i.returned(&started, &issuer).await), ("503", false));
    }
    assert_eq!(redeemed(), 2);
    answers(|| Redemption::Refused("INVALID_FIELD_VALUE".into()));
    assert_eq!(page(&i.returned(&started, &issuer).await), ("403", true));
    assert_eq!(page(&i.returned(&started, &issuer).await), ("403", true));
    assert_eq!(redeemed(), 3);

    let started = i.started(connection).await;
    answers(|| Redemption::Unknown("no answer".into()));
    for _ in 0..2 {
        let anew = i.returned(&started, &issuer).await;
        assert_eq!(page(&anew), ("303", true));
        let anew = location(&anew).unwrap();
        assert!(anew.as_str().starts_with(&issuer), "{anew}");
        assert_ne!(state_of(&anew), state_of(&location(&started).unwrap()));
    }
    assert_eq!(redeemed(), 4);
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
    let issuer = issuer();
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

    let ordinary_issuer = self::issuer();
    let ordinary = i
        .connection(&ordinary_issuer, ClientRegistration::Ordinary)
        .await;
    let started = i.start(ordinary).await.expect("the ordinary entry starts");
    assert!(!carries_site_request(&started), "{started}");
}

// A browser arriving from a notice is sent to the invitation's page with
// its reference, which the page hands to the entry's start, and the site
// signs it into the request the issuer verifies. Neither address carries
// the code. An invitation that is unknown, revoked, used up or ended opens
// nothing, each answered alike, and a start naming a malformed reference is
// an ordinary one. Bug prevented: the code travelling through another
// installation, or the answer telling a stranger what became of an
// invitation.
#[tokio::test]
async fn a_noticed_invitation_reaches_the_signed_request() {
    use base64::Engine as _;
    let i = installed(true).await;
    let invite = i.invite(|_| {}).await;
    let opened = i.opened(invite.id).await;
    let page = location(&opened).expect("the invitation's page");
    let bound = invite.page.as_ref().unwrap();
    assert!(page.as_str().starts_with(bound.url.as_str()), "{page}");
    assert!(!page.as_str().contains(&invite.code), "{page}");
    let pairs: Vec<(String, String)> = page.query_pairs().into_owned().collect();
    let [(name, reference)] = pairs.as_slice() else {
        panic!("one parameter: {page}");
    };
    assert_eq!(name, "invitation");
    let value = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(reference)
        .unwrap();

    let issuer = issuer();
    let site = i
        .connection(&issuer, ClientRegistration::FederationSite)
        .await;
    let carried = async |value: Vec<u8>| {
        let started = i.started_with(site, Some(pb::InviteId { value })).await;
        let started = location(&started).expect("the entry starts");
        assert!(!started.as_str().contains(&invite.code), "{started}");
        i.read_site_request(&started, &issuer).invitation
    };
    assert_eq!(carried(value).await, Some(invite.id.into_uuid()));
    assert_eq!(carried(vec![1, 2, 3]).await, None);

    let ended = [
        InviteId::generate(),
        i.invite(|invite| invite.active = false).await.id,
        i.invite(|invite| invite.use_count = 1).await.id,
        i.invite(|invite| {
            invite.expires_at = Some(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1));
        })
        .await
        .id,
        i.invite(|invite| invite.page = None).await.id,
    ];
    let mut answers = Vec::new();
    for id in ended {
        let answer = i.opened(id).await;
        assert_eq!(self::page(&answer).0, "404");
        answers.push(answer.into_inner().data);
    }
    answers.dedup();
    assert_eq!(answers.len(), 1, "every refusal reads the same");
}

// A federation site's client whose site holds no enrollment is not started,
// never as an unsigned entry; an ordinary client of the same installation
// starts without a site. Bug prevented: a site that could not sign falling
// back to an ordinary entry the issuer would refuse or serve as another
// client.
#[tokio::test]
async fn a_site_client_is_not_started_while_the_site_cannot_sign() {
    let i = installed(false).await;
    let issuer = issuer();
    let site = i
        .connection(&issuer, ClientRegistration::FederationSite)
        .await;
    assert_eq!(i.start(site).await, None);

    let ordinary_issuer = self::issuer();
    let ordinary = i
        .connection(&ordinary_issuer, ClientRegistration::Ordinary)
        .await;
    let started = i.start(ordinary).await.expect("the ordinary entry starts");
    assert!(!carries_site_request(&started), "{started}");
}
