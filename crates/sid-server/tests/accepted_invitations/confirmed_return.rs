// SPDX-License-Identifier: AGPL-3.0-only
//! An invitation the platform delivered, followed by its holder from the
//! application to the platform and back: one run from the authorization
//! request to the application reading its data. The platform is the only part
//! played by the test: its token carries the Binding presentation and its
//! word on the invitation as its own tests state them.

use super::*;

use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::EncodePrivateKey;
use serde_json::json;
use sid::entry_connections::{EntryConnections, PlatformScope};
use sid::federation_site::FederationSite;
use sid_authn::federated_entry::{
    EntryCode, EntryIssuers, FederatedEntry, IssuerMetadata, Redemption, TrustedIssuer,
};
use sid_core::models::claim_mapping::{INVITATION_CONFIRMATION_CLAIM, PRESENTATION_CLAIM};
use sid_core::models::entry_connection::{CALLBACK, credential_context};
use sid_core::models::{
    ApplicationPayload, ClientCredential, ClientRegistration, ConnectionOwner, EnrollmentMode,
    EntryConnection, EntryHandle, InstanceSecret, InviteAddressee, InviteReceiver, LoginSettings,
    OrgId, Organization, SecurityPolicy, generate_invite_code,
};
use sid_fed::recipient::{ClassicalVerdict, Recipient};
use sid_fed::test_support::{
    BINDINGS, ORGANIZATIONS, SITE_KEY, enroll, hold_platform, personal, site_key,
};
use sid_proto::google::api::HttpBody;
use sid_proto::sid::v1::federated_entry_service_server::FederatedEntryService;
use sid_proto::sid::v1::{CompleteFederatedEntryRequest, StartFederatedEntryRequest};
use sid_server::grpc::federated_entry_service::{Entries, FederatedEntryServiceImpl};
use tonic::Response;

/// The address the site certificate fixture names.
const HOST: &str = "https://b.sid.example.com";
const PLATFORM: &str = "https://platform.sid.example.com";
/// No profile claim: what the platform's user discloses is not the subject.
const RETURN_SCOPE: &str = "openid enrollment.acceptance.read";

/// The platform's endpoints: its key set, and the token of its last sign-in.
struct Platform {
    key: jsonwebtoken::EncodingKey,
    keys: jsonwebtoken::jwk::JwkSet,
    id_token: Mutex<Option<String>>,
}

impl Platform {
    fn new() -> Self {
        let secret = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        let point = secret.public_key().to_sec1_point(false);
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        });
        Self {
            key: jsonwebtoken::EncodingKey::from_ec_der(secret.to_pkcs8_der().unwrap().as_bytes()),
            keys: serde_json::from_value(json!({ "keys": [jwk] })).unwrap(),
            id_token: Mutex::default(),
        }
    }

    /// Sign the holder of Binding `n` in for the authorization request
    /// `asked`, confirming `invitation` as delivered to them, if any.
    fn sign_in(&self, asked: &url::Url, n: usize, invitation: Option<InviteId>) {
        let param = |name: &str| {
            let found = asked.query_pairs().find(|(key, _)| key == name);
            found.unwrap_or_else(|| panic!("{name}: {asked}")).1
        };
        let presented = personal(BINDINGS[n], ORGANIZATIONS[1])
            .presentation(&param("nonce"), &param("redirect_uri"));
        let now = jsonwebtoken::get_current_timestamp();
        let mut claims = json!({
            "iss": PLATFORM,
            "sub": BINDINGS[n].to_string(),
            "aud": param("client_id"),
            "nonce": param("nonce"),
            "iat": now,
            "exp": now + 300,
            "auth_time": now - 5,
            "acr": "urn:sid:acr:standard",
            "amr": ["hwk"],
            PRESENTATION_CLAIM: serde_json::from_slice::<Value>(&presented).unwrap(),
        });
        if let Some(id) = invitation {
            claims[INVITATION_CONFIRMATION_CLAIM] =
                sid_core::models::InvitationConfirmation::Issuer(id)
                    .claim()
                    .unwrap();
        }
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some("k1".into());
        let token = jsonwebtoken::encode(&header, &claims, &self.key).unwrap();
        *self.id_token.lock().unwrap() = Some(token);
    }
}

#[async_trait::async_trait]
impl EntryIssuers for Platform {
    async fn metadata(&self, _: &str) -> Result<IssuerMetadata, String> {
        Ok(IssuerMetadata {
            issuer: PLATFORM.into(),
            authorization_endpoint: format!("{PLATFORM}/oauth2/authorize"),
            id_token_algorithms: vec!["ES256".into()],
        })
    }

    async fn keys(&self, _: &str) -> Result<jsonwebtoken::jwk::JwkSet, String> {
        Ok(self.keys.clone())
    }

    async fn redeem(&self, _: &TrustedIssuer, _: &EntryCode<'_>) -> Redemption {
        let token = self.id_token.lock().unwrap().take();
        Redemption::Answered(token.expect("a token not redeemed yet").into())
    }
}

/// The installation as a participant of the federation, closed to
/// registration without an invitation, with its entry through the platform.
struct Participant {
    i: Installation,
    platform: Arc<Platform>,
    entry: FederatedEntryServiceImpl,
    connection: EntryHandle,
}

async fn participant(
    storage: Arc<dyn StorageBackend>,
    history: Arc<dyn HistoryKeyStore>,
) -> Participant {
    let keys = common::test_key_manager();
    // The organization, site key and address the fixtures certify.
    let mut fixed = Organization::implicit_community();
    fixed.id = OrgId::from_uuid(ORGANIZATIONS[1]).unwrap();
    storage
        .insert_instance_organization(&fixed, audit())
        .await
        .unwrap();
    sid_authn::instance_secret::load_or_create(
        storage.as_ref(),
        keys.as_ref(),
        InstanceSecret::FederationSiteKey,
        || Ok::<_, std::convert::Infallible>(site_key(SITE_KEY)),
    )
    .await
    .unwrap();
    let host = url::Url::parse(HOST).unwrap();
    sid_authn::issuer::ensure_base_issuer(storage.as_ref(), keys.as_ref(), &host, fixed.id)
        .await
        .unwrap();
    let i = installation(storage.clone(), history).await;

    let recipient = Arc::new(Recipient::new(storage.clone(), ClassicalVerdict));
    hold_platform(recipient.as_ref(), 1, &[]).await;
    let site = FederationSite::new(storage.clone(), keys.clone(), recipient.clone(), fixed.id);
    let request = site.provisioned_request().await.unwrap();
    let certificate = enroll(
        ORGANIZATIONS[1],
        uuid::Uuid::from_u128(0x0192_f3a4_0000_7000_8000_0000_0000_0c0c),
        &request.public_key,
        &[HOST],
    );
    site.hold_provisioned("test", certificate, vec![])
        .await
        .unwrap();

    let settings = LoginSettings {
        allow_personal_profiles: true,
        allow_foreign_corporate_profiles: false,
        admitted_sources: Default::default(),
        status_policy: Default::default(),
        revision: 1,
        source_names: Default::default(),
        pending_comparison: None,
    };
    assert!(
        storage
            .set_login_settings(&settings, None, audit())
            .await
            .unwrap()
    );
    let mut policy = SecurityPolicy::ce_default().enrollment;
    policy.mode = EnrollmentMode::InviteOnly;
    storage
        .set_enrollment_policy(&policy, audit())
        .await
        .unwrap();

    let handle = EntryHandle::generate();
    let credential = keys
        .encrypt(b"the-client-secret", &credential_context(handle))
        .await
        .unwrap();
    // The store keeps microseconds.
    let now = jiff::Timestamp::from_microsecond(jiff::Timestamp::now().as_microsecond()).unwrap();
    let connection = EntryConnection {
        handle,
        owner: ConnectionOwner::Provisioning,
        name: "Platform".into(),
        issuer: PLATFORM.into(),
        source: None,
        recipient_issuer: i.served.issuer.id,
        callback: format!("{HOST}{CALLBACK}"),
        use_return: None,
        client_id: "b-client".into(),
        client_registration: ClientRegistration::FederationSite,
        credential: ClientCredential::SecretBasic(credential),
        enabled: true,
        revision: 0,
        created_at: now,
        updated_at: now,
    };
    storage
        .create_entry_connection(&connection, audit())
        .await
        .unwrap();
    let connections = EntryConnections::new(
        storage.clone(),
        keys.clone(),
        i.served.issuers.clone(),
        PlatformScope::default(),
    );
    let platform = Arc::new(Platform::new());
    let (issuers, ceremonies) = (platform.clone(), storage.clone());
    let entries: Entries = Arc::new(move |trusted, issuer| {
        FederatedEntry::new(
            trusted,
            issuers.clone(),
            ceremonies.clone(),
            keys.clone(),
            sid_authn::browser_session::BrowserCookie::for_issuer(&issuer.handle),
        )
    });
    let entry = FederatedEntryServiceImpl::new(
        entries,
        Arc::new(connections),
        storage,
        i.served.auth.clone(),
        recipient,
    )
    .with_site(Arc::new(site));
    Participant {
        i,
        platform,
        entry,
        connection: handle,
    }
}

fn location(response: &Response<HttpBody>) -> url::Url {
    let Some(location) = response.metadata().get("location") else {
        panic!("{}", String::from_utf8_lossy(&response.get_ref().data));
    };
    url::Url::parse(location.to_str().unwrap()).unwrap()
}

/// The cookies `response` sets, as the browser sends them back.
fn cookies(response: &Response<HttpBody>) -> String {
    let set = response.metadata().get_all("set-cookie").iter();
    set.map(|set| set.to_str().unwrap())
        .filter(|set| !set.contains("Max-Age=0"))
        .map(|set| set.split(';').next().unwrap())
        .collect::<Vec<_>>()
        .join("; ")
}

impl Participant {
    /// An invitation handed to the platform for a holder it knows, not yet
    /// delivered anywhere here.
    async fn invite(&self) -> Invite {
        let mut invite = self.i.invite(None, None).await;
        invite.id = InviteId::generate();
        invite.code = generate_invite_code();
        invite.addressee = Some(InviteAddressee::FederatedHolder);
        invite.receiver = Some(InviteReceiver::Platform);
        let data = ApplicationPayload::new(DATA.to_vec()).unwrap();
        self.i
            .storage()
            .create_invite_with_payload(&invite, &data, audit())
            .await
            .unwrap();
        invite
    }

    /// The return from the platform of a new browser the application sent
    /// with `invite`, the holder of Binding `n` signed in there and the
    /// invitation confirmed as theirs or not.
    async fn returned(&self, invite: &Invite, n: usize, confirmed: bool) -> Response<HttpBody> {
        let resource = ("resource", self.i.resource.indicator.as_str());
        let named = reference(invite);
        let sent = self
            .i
            .served
            .browse(RETURN_SCOPE, &[resource, ("invitation", &named)])
            .await;
        let (_, rd) = sent
            .query_pairs()
            .find(|(name, _)| name == "rd")
            .unwrap_or_else(|| panic!("no sign-in page: {sent}"));
        let started = self
            .entry
            .start_federated_entry(Request::new(StartFederatedEntryRequest {
                connection: self.connection.to_string(),
                rd: rd.into_owned(),
                ..Default::default()
            }))
            .await
            .unwrap();
        let asked = location(&started);
        assert!(!asked.as_str().contains(&invite.code), "{asked}");
        self.platform
            .sign_in(&asked, n, confirmed.then_some(invite.id));
        let state = asked.query_pairs().find(|(name, _)| name == "state");
        let mut request = Request::new(CompleteFederatedEntryRequest {
            code: "the-code".into(),
            state: state.unwrap().1.into_owned(),
            iss: PLATFORM.into(),
            ..Default::default()
        });
        request
            .metadata_mut()
            .insert("cookie", cookies(&started).parse().unwrap());
        self.entry.complete_federated_entry(request).await.unwrap()
    }

    /// The access token of the sign-in `returned` continues, the holder
    /// agreeing to whatever they are asked.
    async fn signed_in(&mut self, returned: &Response<HttpBody>) -> String {
        self.i.served.cookie = cookies(returned);
        let sent = self.i.served.follow(location(returned).as_str()).await;
        let code = match self.i.answered(sent).await {
            SignIn::Code(code) => code,
            SignIn::Review(review) => {
                // The platform asked about the invitation before it confirmed.
                assert!(review.details.invitation.is_none());
                self.i.approve(*review, false).await
            }
        };
        self.i.redeem(&code).await.access
    }
}

/// The subject `access` was issued for.
fn subject(access: &str) -> String {
    let payload = access.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    claims["sub"].as_str().unwrap().to_owned()
}

/// A visitor without an account here follows the application's invitation
/// through the platform, which confirms it was delivered to them: the
/// account is created although registration is closed, spending the one use,
/// and the application reads its exact bytes for the subject it signed in.
/// The same holder entering again from another browser, as after a lost
/// answer, reads the same for the same subject and spends nothing. Somebody
/// the platform does not confirm gets no account and spends nothing.
/// Bug prevented: the invitation lost between the application's request, the
/// entry, the session, the consent and the code; a forwarded notice opening
/// a closed installation; and a repeat counted as another guest.
async fn a_confirmed_return(mut p: Participant) {
    p.i.served.cookie = String::new();
    let invite = p.invite().await;

    let stranger = p.returned(&invite, 2, false).await;
    assert!(stranger.metadata().get("location").is_none());
    let page = String::from_utf8_lossy(&stranger.get_ref().data);
    assert!(page.contains("This account has no access here"), "{page}");
    assert_eq!(p.i.stored(invite.id).await.use_count, 0);

    let returned = p.returned(&invite, 1, true).await;
    let access = p.signed_in(&returned).await;
    let guest = subject(&access);
    assert_eq!(p.i.stored(invite.id).await.use_count, 1);
    assert_reads(&p.i, &access, &invite, &guest).await;

    p.i.served.cookie = String::new();
    let again = p.returned(&invite, 1, true).await;
    let again = p.signed_in(&again).await;
    assert_eq!(subject(&again), guest);
    assert_reads(&p.i, &again, &invite, &guest).await;
    assert_eq!(p.i.stored(invite.id).await.use_count, 1);
}

/// `access` reads the acceptance of `invite` by `guest` with the exact data.
async fn assert_reads(i: &Installation, access: &str, invite: &Invite, guest: &str) {
    let (status, body) = i.read(access).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["subject"], guest);
    i.assert_result(&body, invite, Some(DATA));
}

#[tokio::test]
async fn a_confirmed_return_on_sqlite() {
    let dir = tempfile::tempdir().expect("data directory");
    let path = dir.path().join("sid.db");
    let sqlite = SqliteBackend::new(path.to_str().expect("UTF-8 path"))
        .await
        .expect("SQLite store");
    let keys = Arc::new(sqlite.history_keys());
    a_confirmed_return(participant(Arc::new(sqlite), keys).await).await;
}

#[tokio::test]
async fn a_confirmed_return_on_postgres() {
    sid_storage::testing::in_isolated_postgres(|storage| async move {
        let keys = Arc::new(sid_storage::PgHistoryKeyStore::new(storage.pool().clone()));
        a_confirmed_return(participant(Arc::new(storage), keys).await).await;
    })
    .await;
}
